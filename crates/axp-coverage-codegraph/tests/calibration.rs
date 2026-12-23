//! 10-case mutation calibration suite validating `axp-coverage-codegraph`
//! against controlled synthetic repository changes (Codex review Section 6).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use axp_coverage::{ExposurePolicy, OperationStatus, compute_diff};
use axp_coverage_codegraph::{AnalyzeOptions, analyze_repository};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("axp-calib-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/ui")).unwrap();
        fs::create_dir_all(dir.join("src/axp")).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_base_fixture(repo: &TempRepo) {
    repo.write(
        "src/domain.rs",
        r#"
pub fn extrude(depth: f64, draft: f64) {}
pub fn fillet(radius: f64) {}
pub fn loft(guide_count: usize, tangent: bool) {}
pub fn dfm_check(min_wall: f64, min_draft: f64, max_aspect: f64) {}
pub fn reset_credentials(org_id: &str) {}
"#,
    );
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Extrude,
    Fillet,
}
"#,
    );
    repo.write(
        "src/axp/provider.rs",
        r#"
#[axp_capability("demo.feature.extrude")]
pub fn axp_extrude(depth: f64, draft: f64) {
    extrude(depth, draft);
}

#[axp_capability("demo.feature.fillet")]
pub fn axp_fillet(radius: f64) {
    fillet(radius);
}
"#,
    );
    repo.write(
        "src/ui/panel.rs",
        r#"
pub fn button_extrude() {
    extrude(10.0, 2.0);
}
"#,
    );
}

fn opts() -> AnalyzeOptions {
    AnalyzeOptions {
        app: Some("demo".into()),
        ..Default::default()
    }
}

/// Case 1: Add a CLI command without AXP -> Uncovered.
#[test]
fn calib_01_cli_command_without_axp_is_uncovered() {
    let repo = TempRepo::new("c01");
    write_base_fixture(&repo);
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Extrude,
    Fillet,
    Heal,
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let heal = rep.operations.iter().find(|o| o.id == "cli.heal").unwrap();
    assert_eq!(heal.status, OperationStatus::Uncovered);
}

/// Case 2: Add GUI button bypassing StudioAction/AXP -> Uncovered.
#[test]
fn calib_02_gui_button_bypassing_axp_is_uncovered() {
    let repo = TempRepo::new("c02");
    write_base_fixture(&repo);
    repo.write(
        "src/ui/panel.rs",
        r#"
pub fn button_extrude() {
    extrude(10.0, 2.0);
}
pub fn button_loft() {
    loft(2, true);
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let loft = rep.operations.iter().find(|o| o.id == "ui.loft").unwrap();
    assert_eq!(loft.status, OperationStatus::Uncovered);
}

/// Case 3: Remove an existing AXP registration -> coverage regression in diff.
#[test]
fn calib_03_remove_axp_registration_triggers_regression() {
    let repo = TempRepo::new("c03");
    write_base_fixture(&repo);
    let before = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();

    repo.write(
        "src/axp/provider.rs",
        r#"
#[axp_capability("demo.feature.extrude")]
pub fn axp_extrude(depth: f64, draft: f64) {
    extrude(depth, draft);
}
"#,
    );
    let after = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let diff = compute_diff("base", &before, &after);
    assert_eq!(diff.removed_mappings, 1);
    assert!(diff.new_uncovered.contains(&"cli.fillet".to_string()));
    assert!(diff.raw_coverage_delta_pct.unwrap() < 0.0);
}

/// Case 4: Rename an AXP capability while retaining its handler -> remains Covered.
#[test]
fn calib_04_rename_capability_same_handler_stays_covered() {
    let repo = TempRepo::new("c04");
    write_base_fixture(&repo);
    repo.write(
        "src/axp/provider.rs",
        r#"
#[axp_capability("demo.modeling.extrude_boss_v2")]
pub fn axp_extrude_boss_v2(depth: f64, draft: f64) {
    extrude(depth, draft);
}

#[axp_capability("demo.feature.fillet")]
pub fn axp_fillet(radius: f64) {
    fillet(radius);
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let ext = rep
        .operations
        .iter()
        .find(|o| o.id == "cli.extrude")
        .unwrap();
    assert_eq!(ext.status, OperationStatus::Covered);
    assert_eq!(ext.axp_capabilities, vec!["demo.modeling.extrude_boss_v2"]);
}

/// Case 5: Remove one supported input parameter in AXP wrapper -> Partial.
#[test]
fn calib_05_fewer_parameters_in_axp_wrapper_is_partial() {
    let repo = TempRepo::new("c05");
    write_base_fixture(&repo);
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Extrude,
    Fillet,
    DfmCheck,
}
"#,
    );
    repo.write(
        "src/axp/provider.rs",
        r#"
#[axp_capability("demo.feature.extrude")]
pub fn axp_extrude(depth: f64, draft: f64) {
    extrude(depth, draft);
}

#[axp_capability("demo.feature.fillet")]
pub fn axp_fillet(radius: f64) {
    fillet(radius);
}

#[axp_capability("demo.hygiene.audit")]
pub fn axp_hygiene_audit(min_wall: f64, min_draft: f64) {
    dfm_check(min_wall, min_draft, 10.0);
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let dfm = rep
        .operations
        .iter()
        .find(|o| o.id == "cli.dfm_check")
        .unwrap();
    assert_eq!(dfm.status, OperationStatus::Partial);
}

/// Case 6: Add an internal helper function -> no coverage or denominator change.
#[test]
fn calib_06_internal_helper_does_not_change_denominator() {
    let repo = TempRepo::new("c06");
    write_base_fixture(&repo);
    let before = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();

    repo.write(
        "src/math_helper.rs",
        r#"
pub fn nurbs_basis_eval(u: f64, p: usize) -> f64 {
    u * (p as f64)
}
"#,
    );
    let after = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    assert_eq!(
        before.summary.raw_denominator,
        after.summary.raw_denominator
    );
    assert_eq!(
        before.summary.raw_coverage_pct,
        after.summary.raw_coverage_pct
    );
}

/// Case 7: Add a duplicate keyboard shortcut for an existing handler -> no denominator increase.
#[test]
fn calib_07_duplicate_keyboard_shortcut_does_not_inflate_denominator() {
    let repo = TempRepo::new("c07");
    write_base_fixture(&repo);
    let before = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();

    repo.write(
        "src/ui/shortcuts.rs",
        r#"
pub fn shortcut_extrude_e() {
    extrude(10.0, 2.0);
}
"#,
    );
    let after = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    assert_eq!(
        before.summary.raw_denominator,
        after.summary.raw_denominator
    );
    let ext = after
        .operations
        .iter()
        .find(|o| o.id == "cli.extrude")
        .unwrap();
    assert!(ext.app_entry_points.len() >= 3);
}

/// Case 8: Mark an uncovered operation `human_only` -> intended coverage increases while raw stays same.
#[test]
fn calib_08_human_only_changes_intended_coverage() {
    let repo = TempRepo::new("c08");
    write_base_fixture(&repo);
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Extrude,
    Fillet,
    ResetCredentials,
}
"#,
    );
    let base = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    assert_eq!(base.summary.raw_coverage_pct, Some(66.7));
    assert_eq!(base.summary.intended_coverage_pct, Some(66.7));

    let pol = ExposurePolicy::from_toml_str(
        r#"
[coverage]
mode = "auto"

[[operations]]
match = "cli.reset_credentials"
policy = "human_only"
reason = "Requires direct administrator action"
"#,
    )
    .unwrap();
    let with_pol = analyze_repository(repo.path(), &pol, &opts()).unwrap();
    assert_eq!(with_pol.summary.raw_coverage_pct, Some(66.7));
    assert_eq!(with_pol.summary.intended_coverage_pct, Some(100.0));
}

/// Case 9: Expose a `human_only` operation via AXP -> PolicyViolation & `passed == false`.
#[test]
fn calib_09_exposed_human_only_triggers_policy_violation() {
    let repo = TempRepo::new("c09");
    write_base_fixture(&repo);
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Extrude,
    ResetCredentials,
}
"#,
    );
    repo.write(
        "src/axp/provider.rs",
        r#"
#[axp_capability("demo.feature.extrude")]
pub fn axp_extrude(depth: f64, draft: f64) {
    extrude(depth, draft);
}

#[axp_capability("demo.admin.reset_credentials")]
pub fn axp_reset(org_id: &str) {
    reset_credentials(org_id);
}
"#,
    );
    let pol = ExposurePolicy::from_toml_str(
        r#"
[coverage]
mode = "auto"
fail_on_policy_violation = true

[[operations]]
match = "cli.reset_credentials"
policy = "human_only"
reason = "Prohibited from agent access"
"#,
    )
    .unwrap();
    let rep = analyze_repository(repo.path(), &pol, &opts()).unwrap();
    assert!(!rep.passed);
    assert_eq!(rep.summary.policy_violations_count, 1);
    let op = rep
        .operations
        .iter()
        .find(|o| o.id == "cli.reset_credentials")
        .unwrap();
    assert_eq!(op.status, OperationStatus::PolicyViolation);
}

/// Case 10: Introduce unresolved dynamic dispatch -> Unknown.
/// Case 11: Wired `.capability_with_meta` handler clears expected_inventory; bare `CapSpec` stub stays Candidate/Uncovered.
#[test]
fn calib_11_wired_registration_vs_unwired_stub_with_expected_inventory() {
    let repo = TempRepo::new("c11");
    repo.write(
        "src/caps.rs",
        r#"
pub const DEMO_REAL_OP: &str = "demo.core.real_op";
pub const DEMO_STUB_OP: &str = "demo.core.stub_op";
"#,
    );
    repo.write(
        "src/engine.rs",
        r#"
pub fn handle_real_op(_params: &str) {}
"#,
    );
    repo.write(
        "src/axp/provider.rs",
        r#"
use crate::caps::{DEMO_REAL_OP, DEMO_STUB_OP};
use crate::engine::handle_real_op;

pub fn register(builder: &mut Builder) {
    builder.capability_with_meta(
        DEMO_REAL_OP,
        "Real operation",
        schema,
        None,
        None,
        |params, _| handle_real_op(params),
    );
    let _stub = CapSpec {
        name: DEMO_STUB_OP,
        description: "Unwired stub",
    };
}
"#,
    );
    repo.write(
        "inventory/core.toml",
        r#"
module = "core"

[[operations]]
id = "demo.core.real_op"
policy = "expose"

[[operations]]
id = "demo.core.stub_op"
policy = "expose"
"#,
    );
    let mut policy = ExposurePolicy::default();
    policy.coverage.expected_inventory = Some("inventory".into());
    let rep = analyze_repository(repo.path(), &policy, &opts()).unwrap();
    let real_op = rep
        .operations
        .iter()
        .find(|o| o.id == "demo.core.real_op")
        .unwrap();
    assert_eq!(real_op.status, OperationStatus::Covered);
    assert!(!real_op.domain_handlers.is_empty());

    assert_eq!(rep.summary.counts.covered, 1);
    assert_eq!(rep.summary.counts.uncovered, 1);
    assert_eq!(rep.summary.counts.missing, 1);
}

#[test]
fn calib_10_unresolved_dynamic_dispatch_is_unknown() {
    let repo = TempRepo::new("c10");
    write_base_fixture(&repo);
    repo.write(
        "src/plugin_dispatch.rs",
        r#"
pub fn dispatch_plugin(name: &str, handler_table: &std::collections::HashMap<String, Box<dyn Fn()>>) {
    if let Some(f) = handler_table.get(name) {
        f();
    }
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let dyn_op = rep
        .operations
        .iter()
        .find(|o| o.id.ends_with("dispatch_plugin"))
        .unwrap();
    assert_eq!(dyn_op.status, OperationStatus::Unknown);
    assert!(rep.summary.analysis_confidence_pct.unwrap() < 100.0);
}

/// Case 11: Content-based AXP file (`dev_server.rs`) + custom `<app>://` state URIs + Tauri commands
/// (including multi-byte UTF-8 doc comments and no attribute bleed across functions).
#[test]
fn calib_11_tauri_and_dev_server_and_utf8_headers() {
    let repo = TempRepo::new("c11");
    repo.write(
        "src/dev_server.rs",
        r#"
use axp_server::CapabilitySpec;
const STATE_URI_STATUS: &str = "demo://status";
const STATE_URI_TRACE: &str = "demo://trace";
// demo://commented_out_should_not_count
const CAPS: &[&str] = &["demo.provider_save", "demo.doctor"];
"#,
    );
    repo.write(
        "src/tauri_app.rs",
        r#"
#[tauri::command]
/// Save provider — with multi-byte UTF-8 em-dash and long doc comment padding:
/// ----------------------------------------------------------------------------
/// ----------------------------------------------------------------------------
pub async fn provider_save() {}

pub fn plain_helper_after_tauri() {}

#[tauri::command]
pub async fn export_logs() {}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    assert_eq!(rep.metrics.state_coverage.observable_via_axp, 2);
    let save = rep
        .operations
        .iter()
        .find(|o| o.id == "tauri.provider_save")
        .unwrap();
    assert_eq!(save.status, OperationStatus::Covered);
    let export = rep
        .operations
        .iter()
        .find(|o| o.id == "tauri.export_logs")
        .unwrap();
    assert_eq!(export.status, OperationStatus::Uncovered);
    assert!(
        !rep.operations
            .iter()
            .any(|o| o.id.contains("plain_helper_after_tauri")),
        "#[tauri::command] must not bleed into following plain function"
    );
}

/// Case 12: Multi-line JS UI `onclick` hooks discovered without duplicating `this.hooks.` as `hooks.`.
#[test]
fn calib_12_multiline_js_ui_hooks() {
    let repo = TempRepo::new("c12");
    repo.write(
        "src/editor/panels/inspector.js",
        r#"
const btn1 = { onclick: () => this.hooks.openExport() };
const btn2 = {
  onclick: () => {
    this.hooks.pathBoolean(a, b);
  }
};
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let exp = rep
        .operations
        .iter()
        .find(|o| o.id == "ui.open_export")
        .unwrap();
    assert_eq!(exp.status, OperationStatus::Uncovered);
    assert_eq!(exp.app_entry_points.len(), 1);
    let pb = rep
        .operations
        .iter()
        .find(|o| o.id == "ui.path_boolean")
        .unwrap();
    assert_eq!(pb.status, OperationStatus::Uncovered);
}

/// Case 13: `StudioAction` match-arm bindings reset cleanly on arm exit and do not leak to later methods.
#[test]
fn calib_13_studio_action_arm_scoping_does_not_leak() {
    let repo = TempRepo::new("c13");
    repo.write(
        "src/axp/controller.rs",
        r#"
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StudioAction {
    WorkspaceSet,
}
"#,
    );
    repo.write(
        "src/dispatch.rs",
        r#"
impl StudioState {
    pub fn dispatch(&mut self, action: &StudioAction) {
        match action {
            StudioAction::WorkspaceSet => {
                self.set_workspace();
            }
        }
    }
    pub fn unrelated_helper(&mut self) {
        self.add_cam_tool();
    }
}
"#,
    );
    repo.write(
        "src/components/panel.rs",
        r#"
pub fn render() {
    state.write().set_workspace();
    state.write().add_cam_tool();
}
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let cam = rep
        .operations
        .iter()
        .find(|o| o.id == "ui.add_cam_tool")
        .unwrap();
    assert_eq!(cam.status, OperationStatus::Uncovered);
}

/// Case 14: Domain-segment CLI match (`cli.cam` -> `demo.cam.generate`) is marked Partial, not full Covered.
#[test]
fn calib_14_cli_group_segment_match_is_partial() {
    let repo = TempRepo::new("c14");
    repo.write(
        "src/cli.rs",
        r#"
pub enum Command {
    Cam,
}
"#,
    );
    repo.write(
        "src/axp/provider.rs",
        r#"
const CAPS: &[&str] = &["demo.cam.generate"];
"#,
    );
    let rep = analyze_repository(repo.path(), &ExposurePolicy::default(), &opts()).unwrap();
    let cam = rep.operations.iter().find(|o| o.id == "cli.cam").unwrap();
    assert_eq!(cam.status, OperationStatus::Partial);
}
