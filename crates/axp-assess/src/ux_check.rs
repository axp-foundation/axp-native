//! Dev-loop UX check (`axp-assess check-ux`) with strict separation between
//! universal telemetry integrity (Layer 1) and user-defined UX rules (Layer 2).
//!
//! This module emits `scope: "dev_loop_ux_check"` reports. It is NOT Platinum certification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::probes::{AxpClient, SessionResourceSpec};

pub const DEFAULT_INTERACTIVE_ROLES: &[&str] = &[
    "button", "link", "input", "checkbox", "radio", "switch", "tab", "menuitem",
];

/// CLI/library execution options for `axp-assess check-ux`.
#[derive(Debug, Clone)]
pub struct UxCheckOptions {
    pub endpoint: Option<String>,
    pub profile: Option<String>,
    pub session_id: Option<String>,
    pub cap_token_file: Option<PathBuf>,
    pub cap_token_env: Option<String>,
    pub allow_empty_ui_tree: bool,
    pub ui_tree_path: Option<PathBuf>,
    pub ux_audit_path: Option<PathBuf>,
    pub state_path: Option<PathBuf>,
    pub ui_tree_uri: Option<String>,
    pub ux_audit_uri: Option<String>,
    pub rules_path: Option<PathBuf>,
    pub token: Option<String>,
    pub resources: SessionResourceSpec,
    pub timeout_secs: u64,
}

/// Optional user-defined UX rules loaded from `--rules <PATH>`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UxRules {
    pub schema_version: Option<u32>,
    pub disallow_blank_screen: Option<bool>,
    pub require_fonts_loaded: Option<bool>,
    pub max_horizontal_overflow_px: Option<f64>,
    pub max_clipped_elements: Option<usize>,
    #[serde(default)]
    pub ignore_clipped_ids: Vec<String>,
    pub max_overlapping_elements: Option<usize>,
    #[serde(default)]
    pub allowed_overlap_ids: Vec<String>,
    pub min_tap_target_px: Option<f64>,
    #[serde(default)]
    pub interactive_roles: Vec<String>,
    #[serde(default)]
    pub ignore_tap_target_ids: Vec<String>,
    pub max_contrast_warnings: Option<usize>,
    #[serde(default)]
    pub state_invariants: Vec<UiStateInvariant>,
}

impl UxRules {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(v) = self.schema_version
            && v != 1
        {
            return Err(format!("unsupported rules schema_version {v}: expected 1"));
        }
        if let Some(v) = self.max_horizontal_overflow_px
            && (!v.is_finite() || v < 0.0)
        {
            return Err(format!(
                "invalid max_horizontal_overflow_px ({v}): must be a finite number >= 0"
            ));
        }
        if let Some(v) = self.min_tap_target_px
            && (!v.is_finite() || v <= 0.0)
        {
            return Err(format!(
                "invalid min_tap_target_px ({v}): must be a finite number > 0"
            ));
        }
        for inv in &self.state_invariants {
            if inv.name.trim().is_empty() {
                return Err("state_invariants entry has empty name".to_string());
            }
            if inv.require_visible.is_none() && inv.forbid_visible.is_none() {
                return Err(format!(
                    "state invariant '{}' must set require_visible or forbid_visible",
                    inv.name
                ));
            }
            if let Some(cond) = &inv.when_state {
                if cond.uri.trim().is_empty() {
                    return Err(format!(
                        "state invariant '{}' has empty when_state.uri",
                        inv.name
                    ));
                }
                if !cond.pointer.is_empty() && !cond.pointer.starts_with('/') {
                    return Err(format!(
                        "state invariant '{}' has invalid when_state.pointer {:?}: non-empty JSON Pointer must start with '/'",
                        inv.name, cond.pointer
                    ));
                }
            }
            if let Some(m) = &inv.require_visible {
                m.validate(&inv.name, "require_visible")?;
            }
            if let Some(m) = &inv.forbid_visible {
                m.validate(&inv.name, "forbid_visible")?;
            }
        }
        Ok(())
    }

    fn effective_interactive_roles(&self) -> BTreeSet<String> {
        if self.interactive_roles.is_empty() {
            DEFAULT_INTERACTIVE_ROLES
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        } else {
            self.interactive_roles
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        }
    }
}

/// Conditional UI visibility invariant keyed on an AXP `state://` URI.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UiStateInvariant {
    pub name: String,
    pub when_state: Option<StateCondition>,
    pub require_visible: Option<UiNodeMatcher>,
    pub forbid_visible: Option<UiNodeMatcher>,
}

/// JSON pointer equality predicate evaluated against a `state://` document.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StateCondition {
    pub uri: String,
    pub pointer: String,
    pub equals: Value,
}

/// Matcher evaluated against visible nodes in a UI tree (all set fields must match).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UiNodeMatcher {
    pub id: Option<String>,
    pub role: Option<String>,
    pub label_contains: Option<String>,
}

impl UiNodeMatcher {
    fn validate(&self, invariant_name: &str, field: &str) -> Result<(), String> {
        let has_id = self.id.as_deref().is_some_and(|s| !s.is_empty());
        let has_role = self.role.as_deref().is_some_and(|s| !s.is_empty());
        let has_label = self
            .label_contains
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        if !has_id && !has_role && !has_label {
            return Err(format!(
                "state invariant '{invariant_name}' {field} must specify at least one non-empty field (id, role, or label_contains)"
            ));
        }
        Ok(())
    }

    fn matches(&self, node: &UiNode) -> bool {
        if let Some(id) = &self.id
            && node.id.as_deref() != Some(id.as_str())
        {
            return false;
        }
        if let Some(role) = &self.role
            && !node
                .role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case(role))
        {
            return false;
        }
        if let Some(needle) = &self.label_contains
            && !node
                .label
                .as_deref()
                .is_some_and(|l| l.contains(needle.as_str()))
        {
            return false;
        }
        true
    }

    fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(id) = &self.id {
            parts.push(format!("id={id}"));
        }
        if let Some(role) = &self.role {
            parts.push(format!("role={role}"));
        }
        if let Some(label) = &self.label_contains {
            parts.push(format!("label_contains={label:?}"));
        }
        parts.join(", ")
    }
}

/// Top-level output report for `axp-assess check-ux`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UxCheckReport {
    pub scope: String,
    pub status: String,
    pub session_mode: String,
    pub session_id: Option<String>,
    pub ui_tree_revision: Option<u64>,
    pub viewport_rev: Option<u64>,
    pub telemetry_integrity: TelemetryIntegrityReport,
    pub user_rules: UserRulesReport,
}

/// Layer 1 universal telemetry integrity findings (`HI-4` and `ANAS-20.05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIntegrityReport {
    pub status: String,
    pub total_boxes: usize,
    pub visible_boxes: usize,
    pub nonzero_visible_boxes: usize,
    pub all_identical_fixed: bool,
    pub violations: Vec<UxViolation>,
    pub contradictions: Vec<UxViolation>,
}

/// Outcome of evaluating a single `state_invariants` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateInvariantStatus {
    Pass,
    Fail,
    Inactive,
    Unresolved,
    Error,
}

/// Per-invariant evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateInvariantResult {
    pub name: String,
    pub status: StateInvariantStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Layer 2 user-defined rule evaluation summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRulesReport {
    pub applied: bool,
    pub source: Option<String>,
    pub passed: usize,
    pub failed: usize,
    pub inactive: usize,
    pub unresolved: usize,
    pub errors: usize,
    pub invariants: Vec<StateInvariantResult>,
    pub violations: Vec<UxViolation>,
}

/// Single integrity violation, contradiction, or rule violation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UxViolation {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// Axis-aligned bounding box extracted from a UI tree node.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl UiBox {
    fn quantized(self) -> (i64, i64, i64, i64) {
        (
            (self.x * 100.0).round() as i64,
            (self.y * 100.0).round() as i64,
            (self.width * 100.0).round() as i64,
            (self.height * 100.0).round() as i64,
        )
    }

    fn is_nonzero(self) -> bool {
        self.width > 0.0 && self.height > 0.0
    }
}

/// Normalized node extracted from an AXP UI tree payload.
#[derive(Debug, Clone)]
pub struct UiNode {
    pub id: Option<String>,
    pub role: Option<String>,
    pub label: Option<String>,
    pub visible: bool,
    pub bounds: Option<UiBox>,
}

impl UiNode {
    fn display_name(&self) -> String {
        if let Some(id) = &self.id {
            id.clone()
        } else if let Some(role) = &self.role {
            format!("<{role}>")
        } else {
            "<anonymous>".to_string()
        }
    }
}

/// Load and validate a `UxRules` JSON file from disk.
pub fn load_rules(path: &Path) -> Result<UxRules, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("read rules {}: {e}", path.display()))?;
    let rules: UxRules =
        serde_json::from_str(&raw).map_err(|e| format!("parse rules {}: {e}", path.display()))?;
    rules.validate()?;
    Ok(rules)
}

struct LoadedUxInputs {
    ui_tree: Value,
    ux_audit: Option<Value>,
    state_map: BTreeMap<String, Value>,
    state_read_errors: BTreeMap<String, String>,
    session_mode: String,
    session_id: Option<String>,
    ui_tree_revision: Option<u64>,
}

const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

fn redact_secret(msg: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => msg.replace(s, "[REDACTED]"),
        _ => msg.to_string(),
    }
}

fn read_regular_secret_file(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    use std::io::Read;

    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(format!(
            "refusing to read {label} through symlink {}",
            path.display()
        ));
    }
    if ft.is_dir() {
        return Err(format!(
            "refusing to read {label} directory {}",
            path.display()
        ));
    }
    if !ft.is_file() {
        return Err(format!(
            "refusing to read {label} non-regular file {}",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "refusing to read {label} {}: size {} exceeds limit of {max_bytes} bytes",
            path.display(),
            meta.len()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "refusing to read {label} {}: size exceeds limit of {max_bytes} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|_| format!("{label} {} is not valid UTF-8", path.display()))
}

#[derive(Deserialize)]
struct CliProfile {
    url: String,
    session_id: String,
    cap_token: String,
}

impl std::fmt::Debug for CliProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliProfile")
            .field("url", &self.url)
            .field("session_id", &self.session_id)
            .field("cap_token", &"<redacted>")
            .finish()
    }
}

fn validate_profile_name(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("profile name must not be empty".to_string());
    }
    if raw.len() > 64 {
        return Err("profile name must be at most 64 characters".to_string());
    }
    if raw.starts_with('.') || raw.starts_with('-') {
        return Err("profile name must not start with '.' or '-'".to_string());
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err("profile name must not contain path separators".to_string());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "profile name may only contain ASCII letters, digits, '.', '_', and '-'".to_string(),
        );
    }
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(format!(
            "profile name '{raw}' is a reserved Windows device name"
        ));
    }
    Ok(())
}

fn cli_state_base_dir_from_env(
    axp_state_dir: Option<std::ffi::OsString>,
    xdg_state_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    #[cfg(windows)] local_app_data: Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    if let Some(dir) = axp_state_dir
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }

    #[cfg(unix)]
    {
        let _ = &home;
        if let Some(xdg) = xdg_state_home
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("axp"));
        }
        let home = home.filter(|h| !h.is_empty()).ok_or_else(|| {
            "neither AXP_CLI_STATE_DIR, XDG_STATE_HOME, nor HOME is set".to_string()
        })?;
        #[cfg(target_os = "macos")]
        {
            Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("axp"))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(PathBuf::from(home).join(".local").join("state").join("axp"))
        }
    }

    #[cfg(windows)]
    {
        let _ = (xdg_state_home, home);
        let local_app_data = local_app_data
            .filter(|v| !v.is_empty())
            .ok_or_else(|| "neither AXP_CLI_STATE_DIR nor LOCALAPPDATA is set".to_string())?;
        Ok(PathBuf::from(local_app_data).join("axp"))
    }
}

fn cli_state_base_dir() -> Result<PathBuf, String> {
    cli_state_base_dir_from_env(
        std::env::var_os("AXP_CLI_STATE_DIR"),
        std::env::var_os("XDG_STATE_HOME"),
        std::env::var_os("HOME"),
        #[cfg(windows)]
        std::env::var_os("LOCALAPPDATA"),
    )
}

fn load_cli_profile_from_base(base: &Path, profile_name: &str) -> Result<CliProfile, String> {
    validate_profile_name(profile_name)?;
    let path = base.join("profiles").join(format!("{profile_name}.json"));
    let raw = read_regular_secret_file(
        &path,
        MAX_SECRET_FILE_BYTES,
        &format!("profile '{profile_name}'"),
    )?;
    // Do not propagate serde_json's error string verbatim in case it quotes cap_token.
    let profile: CliProfile = serde_json::from_str(&raw).map_err(|_| {
        format!(
            "parse profile '{profile_name}' at {}: expected JSON object with string fields 'url', 'session_id', and 'cap_token'",
            path.display()
        )
    })?;
    if profile.url.trim().is_empty() {
        return Err(format!(
            "profile '{profile_name}' at {} has empty 'url'",
            path.display()
        ));
    }
    if profile.session_id.trim().is_empty() {
        return Err(format!(
            "profile '{profile_name}' at {} has empty 'session_id'",
            path.display()
        ));
    }
    if profile.cap_token.trim().is_empty() {
        return Err(format!(
            "profile '{profile_name}' at {} has empty 'cap_token'",
            path.display()
        ));
    }
    Ok(profile)
}

fn load_cli_profile(profile_name: &str) -> Result<CliProfile, String> {
    let base = cli_state_base_dir()?;
    load_cli_profile_from_base(&base, profile_name)
}

fn load_cap_token(file: Option<&Path>, env_var: Option<&str>) -> Result<String, String> {
    if file.is_some() && env_var.is_some() {
        return Err("specify only one of --cap-token-file or --cap-token-env".to_string());
    }
    let raw = if let Some(path) = file {
        if path == Path::new("-") {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("read cap token from stdin: {e}"))?;
            buf
        } else {
            read_regular_secret_file(path, MAX_SECRET_FILE_BYTES, "cap token file")?
        }
    } else if let Some(var) = env_var {
        std::env::var(var)
            .map_err(|_| format!("missing cap token: env var `{var}` is not set or not UTF-8"))?
    } else {
        return Err(
            "--session-id requires either --cap-token-file <PATH|-> or --cap-token-env <VAR>"
                .to_string(),
        );
    };
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err("cap token must not be empty".to_string());
    }
    Ok(trimmed)
}

/// Run `axp-assess check-ux` in live ephemeral, live attached (`--profile` / `--session-id`), or offline file mode.
pub fn run_ux_check(opts: &UxCheckOptions) -> Result<UxCheckReport, String> {
    if let Some(raw_ep) = opts.endpoint.as_deref()
        && raw_ep.trim().is_empty()
    {
        return Err("positional <ENDPOINT> must not be empty".to_string());
    }
    let endpoint_opt = opts.endpoint.as_deref().map(str::trim);
    let has_endpoint = endpoint_opt.is_some();
    let has_profile = opts.profile.is_some();
    let has_session_id = opts.session_id.is_some();
    let has_cap_token_src = opts.cap_token_file.is_some() || opts.cap_token_env.is_some();
    let has_offline =
        opts.ui_tree_path.is_some() || opts.ux_audit_path.is_some() || opts.state_path.is_some();

    if has_profile {
        if has_endpoint || has_offline || has_session_id || has_cap_token_src {
            return Err(
                "cannot combine --profile with <ENDPOINT>, --session-id, --cap-token-file/--cap-token-env, or offline flags (--ui-tree, --ux-audit, --state)"
                    .to_string(),
            );
        }
        if opts.token.is_some() {
            return Err("cannot combine --profile with bootstrap --token".to_string());
        }
    } else if has_session_id {
        if has_offline {
            return Err(
                "cannot combine --session-id with offline flags (--ui-tree, --ux-audit, --state)"
                    .to_string(),
            );
        }
        if !has_endpoint {
            return Err("--session-id requires a live <ENDPOINT>".to_string());
        }
        if opts.token.is_some() {
            return Err("cannot combine --session-id with bootstrap --token".to_string());
        }
        if !has_cap_token_src {
            return Err(
                "--session-id requires either --cap-token-file <PATH|-> or --cap-token-env <VAR>"
                    .to_string(),
            );
        }
        if opts.cap_token_file.is_some() && opts.cap_token_env.is_some() {
            return Err("specify only one of --cap-token-file or --cap-token-env".to_string());
        }
    } else if has_cap_token_src {
        return Err("--cap-token-file and --cap-token-env require --session-id <ID>".to_string());
    } else {
        if has_endpoint && has_offline {
            return Err(
                "cannot combine positional <ENDPOINT> with offline flags (--ui-tree, --ux-audit, --state)"
                    .to_string(),
            );
        }
        if !has_endpoint && opts.ui_tree_path.is_none() {
            return Err(
                "provide a live <ENDPOINT>, --profile <NAME>, or offline --ui-tree <PATH>"
                    .to_string(),
            );
        }
    }

    let rules = match &opts.rules_path {
        Some(p) => Some(load_rules(p)?),
        None => None,
    };
    let rules_source = opts.rules_path.as_ref().map(|p| p.display().to_string());

    let loaded = if let Some(profile_name) = opts.profile.as_deref() {
        let profile = load_cli_profile(profile_name)?;
        let profile_url = profile.url.trim();
        load_attached_live_inputs(
            profile_url,
            &profile.session_id,
            &profile.cap_token,
            opts,
            rules.as_ref(),
        )?
    } else if let Some(session_id) = opts.session_id.as_deref() {
        let sid = session_id.trim();
        if sid.is_empty() {
            return Err("--session-id must not be empty".to_string());
        }
        let endpoint =
            endpoint_opt.ok_or_else(|| "--session-id requires a live <ENDPOINT>".to_string())?;
        let cap_token = load_cap_token(
            opts.cap_token_file.as_deref(),
            opts.cap_token_env.as_deref(),
        )?;
        load_attached_live_inputs(endpoint, sid, &cap_token, opts, rules.as_ref())?
    } else if let Some(endpoint) = endpoint_opt {
        load_live_inputs(endpoint, opts, rules.as_ref())?
    } else {
        load_offline_inputs(opts)?
    };

    evaluate_ux_check_inner(
        &loaded.ui_tree,
        loaded.ux_audit.as_ref(),
        &loaded.state_map,
        &loaded.state_read_errors,
        rules.as_ref(),
        rules_source,
        opts.allow_empty_ui_tree,
        &loaded.session_mode,
        loaded.session_id,
        loaded.ui_tree_revision,
    )
}

fn load_offline_inputs(opts: &UxCheckOptions) -> Result<LoadedUxInputs, String> {
    let ui_path = opts
        .ui_tree_path
        .as_deref()
        .ok_or_else(|| "offline mode requires --ui-tree <PATH>".to_string())?;
    let ui_raw = read_json_file(ui_path, "ui-tree")?;
    let mut ui_tree_revision = extract_entry_revision(&ui_raw);
    let ui_tree = unwrap_read_payload(&ui_raw);

    let ux_audit = match opts.ux_audit_path.as_deref() {
        Some(p) => {
            let raw = read_json_file(p, "ux-audit")?;
            Some(unwrap_read_payload(&raw))
        }
        None => None,
    };

    let (mut state_map, state_revisions) = match opts.state_path.as_deref() {
        Some(p) => {
            let raw = read_json_file(p, "state")?;
            parse_state_file_with_revisions(&raw)?
        }
        None => (BTreeMap::new(), BTreeMap::new()),
    };

    if ui_tree_revision.is_none()
        && let Some(uri) = &opts.ui_tree_uri
    {
        ui_tree_revision = state_revisions.get(uri).copied();
    }

    if let Some(uri) = &opts.ui_tree_uri {
        state_map
            .entry(uri.clone())
            .or_insert_with(|| ui_tree.clone());
    }
    if let (Some(uri), Some(audit)) = (&opts.ux_audit_uri, &ux_audit) {
        state_map
            .entry(uri.clone())
            .or_insert_with(|| audit.clone());
    }

    Ok(LoadedUxInputs {
        ui_tree,
        ux_audit,
        state_map,
        state_read_errors: BTreeMap::new(),
        session_mode: "offline".to_string(),
        session_id: None,
        ui_tree_revision,
    })
}

fn load_attached_live_inputs(
    endpoint: &str,
    session_id: &str,
    cap_token: &str,
    opts: &UxCheckOptions,
    rules: Option<&UxRules>,
) -> Result<LoadedUxInputs, String> {
    let mut client = AxpClient::new(endpoint, None, opts.timeout_secs)?;
    // Caller owns the attached session: never call session.close.
    let mut loaded =
        load_live_session_inputs(&mut client, endpoint, session_id, cap_token, opts, rules)?;
    loaded.session_mode = "attached".to_string();
    loaded.session_id = Some(session_id.to_string());
    Ok(loaded)
}

fn load_live_inputs(
    endpoint: &str,
    opts: &UxCheckOptions,
    rules: Option<&UxRules>,
) -> Result<LoadedUxInputs, String> {
    let mut client = AxpClient::new(endpoint, opts.token.as_deref(), opts.timeout_secs)?;
    let ((_, open_body), _) = client
        .open_session_negotiated_pub(&opts.resources, None, &[], true)
        .map_err(|e| redact_secret(&e, opts.token.as_deref()))?;
    if let Some(err) = rpc_error_message(&open_body) {
        return Err(redact_secret(
            &format!("session.open failed at {endpoint}: {err}"),
            opts.token.as_deref(),
        ));
    }
    let session_id = open_body["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "session.open response missing result.session_id".to_string())?
        .to_string();
    let cap_token = open_body["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "session.open response missing result.cap_token".to_string())?
        .to_string();

    let result =
        load_live_session_inputs(&mut client, endpoint, &session_id, &cap_token, opts, rules)
            .map(|mut loaded| {
                loaded.session_mode = "ephemeral".to_string();
                loaded.session_id = Some(session_id.clone());
                loaded
            })
            .map_err(|e| redact_secret(&e, Some(&cap_token)));

    let _ = client.rpc_call(
        "session.close",
        json!({ "session_id": session_id, "cap_token": cap_token }),
        Some(&cap_token),
        Some(&session_id),
        "2.0",
    );

    result
}

fn load_live_session_inputs(
    client: &mut AxpClient,
    endpoint: &str,
    session_id: &str,
    cap_token: &str,
    opts: &UxCheckOptions,
    rules: Option<&UxRules>,
) -> Result<LoadedUxInputs, String> {
    let (_, list_body) = client
        .rpc_call(
            "state.list",
            json!({ "session_id": session_id, "cap_token": cap_token }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        )
        .map_err(|e| redact_secret(&e, Some(cap_token)))?;
    if let Some(err) = rpc_error_message(&list_body) {
        return Err(redact_secret(
            &format!("state.list failed at {endpoint}: {err}"),
            Some(cap_token),
        ));
    }
    let discovered = extract_state_uris(&list_body);

    let ui_tree_uri = resolve_single_discovered_uri(
        opts.ui_tree_uri.as_deref(),
        &discovered,
        "/ui-tree",
        "state://ui-tree",
        "--ui-tree-uri",
        true,
    )?
    .ok_or_else(|| {
        format!(
            "no state://*/ui-tree URI found in state.list ({discovered:?}); pass --ui-tree-uri <URI>"
        )
    })?;

    let ux_audit_uri = resolve_single_discovered_uri(
        opts.ux_audit_uri.as_deref(),
        &discovered,
        "/ux-audit",
        "state://ux-audit",
        "--ux-audit-uri",
        false,
    )?;

    let mut required_uris: BTreeSet<String> = BTreeSet::new();
    required_uris.insert(ui_tree_uri.clone());
    if let Some(ref uri) = ux_audit_uri {
        required_uris.insert(uri.clone());
    }

    let mut uris_to_read: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push_uri = |u: &str| {
        if seen.insert(u.to_string()) {
            uris_to_read.push(u.to_string());
        }
    };
    push_uri(&ui_tree_uri);
    if let Some(ref uri) = ux_audit_uri {
        push_uri(uri);
    }
    if let Some(r) = rules {
        for inv in &r.state_invariants {
            if let Some(cond) = &inv.when_state {
                push_uri(&cond.uri);
            }
        }
    }

    let (state_map, revisions, state_read_errors) =
        read_state_uris_with_outcomes(client, session_id, cap_token, &uris_to_read, &required_uris)
            .map_err(|e| redact_secret(&e, Some(cap_token)))?;
    let ui_tree = state_map
        .get(&ui_tree_uri)
        .cloned()
        .ok_or_else(|| format!("state read missing required ui-tree URI '{ui_tree_uri}'"))?;
    let ui_tree_revision = revisions.get(&ui_tree_uri).copied();
    let ux_audit = match ux_audit_uri {
        Some(ref uri) => Some(
            state_map
                .get(uri)
                .cloned()
                .ok_or_else(|| format!("state read missing ux-audit URI '{uri}'"))?,
        ),
        None => None,
    };

    Ok(LoadedUxInputs {
        ui_tree,
        ux_audit,
        state_map,
        state_read_errors,
        session_mode: String::new(),
        session_id: None,
        ui_tree_revision,
    })
}

fn resolve_single_discovered_uri(
    explicit: Option<&str>,
    discovered: &[String],
    suffix: &str,
    bare: &str,
    flag: &str,
    required: bool,
) -> Result<Option<String>, String> {
    if let Some(uri) = explicit {
        return Ok(Some(uri.to_string()));
    }
    let matches: Vec<&str> = discovered
        .iter()
        .map(String::as_str)
        .filter(|u| u.ends_with(suffix) || *u == bare)
        .collect();
    match matches.as_slice() {
        [] if required => Err(format!(
            "no state://*{suffix} URI found in state.list ({discovered:?}); pass {flag} <URI>"
        )),
        [] => Ok(None),
        [only] => Ok(Some((*only).to_string())),
        many => Err(format!(
            "multiple state://*{suffix} URIs found in state.list ({many:?}); pass {flag} <URI> to disambiguate"
        )),
    }
}

const MAX_STATE_READ_BATCH_URIS: usize = 50;

#[cfg(test)]
fn read_state_uris(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    uris: &[String],
) -> Result<BTreeMap<String, Value>, String> {
    let required: BTreeSet<String> = uris.iter().cloned().collect();
    read_state_uris_with_outcomes(client, session_id, cap_token, uris, &required)
        .map(|(map, _, _)| map)
}

type ParsedStateMap = (BTreeMap<String, Value>, BTreeMap<String, u64>);
type StateReadOutcome = (
    BTreeMap<String, Value>,
    BTreeMap<String, u64>,
    BTreeMap<String, String>,
);

fn read_state_uris_with_outcomes(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    uris: &[String],
    required_uris: &BTreeSet<String>,
) -> Result<StateReadOutcome, String> {
    let mut state_map = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    let mut read_errors = BTreeMap::new();
    let mut batch_unsupported = false;

    for chunk in uris.chunks(MAX_STATE_READ_BATCH_URIS) {
        if !batch_unsupported {
            let (_, batch_body) = client
                .rpc_call(
                    "state.read_batch",
                    json!({ "session_id": session_id, "cap_token": cap_token, "uris": chunk }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .map_err(|e| redact_secret(&e, Some(cap_token)))?;
            if rpc_is_method_not_found(&batch_body) {
                batch_unsupported = true;
            } else if rpc_error_message(&batch_body).is_none() {
                let result = batch_body
                    .get("result")
                    .ok_or_else(|| "state.read_batch response missing result".to_string())?;
                let (chunk_map, chunk_revs) = parse_state_file_with_revisions(result)?;
                for uri in chunk {
                    if let Some(val) = chunk_map.get(uri) {
                        state_map.insert(uri.clone(), val.clone());
                        if let Some(rev) = chunk_revs.get(uri).copied() {
                            revisions.insert(uri.clone(), rev);
                        }
                    } else if required_uris.contains(uri) {
                        return Err(format!(
                            "state.read_batch response missing required URI '{uri}'"
                        ));
                    }
                    // Missing non-required invariant URIs stay absent so they resolve as Unresolved.
                }
                continue;
            }
            // Batch returned an error (e.g. a single missing/failing invariant URI):
            // fall through to per-URI state.read for this chunk.
        }
        for uri in chunk {
            let is_required = required_uris.contains(uri);
            match read_state_uri_outcome(client, session_id, cap_token, uri)? {
                SingleStateOutcome::Value(val, rev) => {
                    state_map.insert(uri.clone(), val);
                    if let Some(r) = rev {
                        revisions.insert(uri.clone(), r);
                    }
                }
                SingleStateOutcome::NotFound => {
                    if is_required {
                        return Err(format!("state.read '{uri}' failed: required URI not found"));
                    }
                    // Leave absent from state_map so invariant evaluates as Unresolved.
                }
                SingleStateOutcome::Error(msg) => {
                    let safe_msg = redact_secret(&msg, Some(cap_token));
                    if is_required {
                        return Err(safe_msg);
                    }
                    read_errors.insert(uri.clone(), safe_msg);
                }
            }
        }
    }
    Ok((state_map, revisions, read_errors))
}

enum SingleStateOutcome {
    Value(Value, Option<u64>),
    NotFound,
    Error(String),
}

fn rpc_is_not_found(body: &Value) -> bool {
    let Some(err) = body.get("error") else {
        return false;
    };
    err.get("code").and_then(Value::as_i64) == Some(-32001)
        || err.get("code").and_then(Value::as_str) == Some("NOT_FOUND")
        || err
            .get("data")
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            == Some("NOT_FOUND")
}

fn rpc_is_method_not_found(body: &Value) -> bool {
    let Some(err) = body.get("error") else {
        return false;
    };
    err.get("code").and_then(Value::as_i64) == Some(-32601)
        || err.get("code").and_then(Value::as_str) == Some("METHOD_NOT_FOUND")
        || err
            .get("data")
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            == Some("METHOD_NOT_FOUND")
}

fn read_state_uri_outcome(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    uri: &str,
) -> Result<SingleStateOutcome, String> {
    let (_, body) = match client.rpc_call(
        "state.read",
        json!({ "session_id": session_id, "cap_token": cap_token, "uri": uri }),
        Some(cap_token),
        Some(session_id),
        "2.0",
    ) {
        Ok(res) => res,
        Err(e) => {
            return Ok(SingleStateOutcome::Error(redact_secret(
                &format!("state.read '{uri}' failed: {e}"),
                Some(cap_token),
            )));
        }
    };
    if rpc_is_not_found(&body) {
        return Ok(SingleStateOutcome::NotFound);
    }
    if let Some(err) = rpc_error_message(&body) {
        return Ok(SingleStateOutcome::Error(redact_secret(
            &format!("state.read '{uri}' failed: {err}"),
            Some(cap_token),
        )));
    }
    let Some(result) = body.get("result") else {
        return Ok(SingleStateOutcome::Error(format!(
            "state.read '{uri}' response missing result"
        )));
    };
    let revision = result.get("revision").and_then(Value::as_u64);
    let value = result
        .get("value")
        .cloned()
        .unwrap_or_else(|| result.clone());
    Ok(SingleStateOutcome::Value(value, revision))
}

fn rpc_error_message(body: &Value) -> Option<String> {
    if let Some(pe) = body.get("_protocol_error").and_then(Value::as_str) {
        return Some(pe.to_string());
    }
    if let Some(err) = body.get("error") {
        if let Some(msg) = err.get("message").and_then(Value::as_str) {
            return Some(msg.to_string());
        }
        return Some(err.to_string());
    }
    None
}

fn extract_state_uris(list_body: &Value) -> Vec<String> {
    let mut uris = Vec::new();
    if let Some(arr) = list_body.get("result").and_then(|r| {
        r.get("entries")
            .or_else(|| r.get("resources"))
            .or_else(|| r.get("uris"))
            .and_then(Value::as_array)
    }) {
        for item in arr {
            if let Some(u) = item
                .as_str()
                .or_else(|| item.get("uri").and_then(Value::as_str))
            {
                uris.push(u.to_string());
            }
        }
    }
    uris
}

fn read_json_file(path: &Path, label: &str) -> Result<Value, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse {label} {}: {e}", path.display()))
}

fn unwrap_read_payload(val: &Value) -> Value {
    let inner = if let Some(obj) = val.as_object()
        && let Some(res) = obj.get("result")
        && (obj.contains_key("jsonrpc") || res.get("value").is_some())
    {
        res
    } else {
        val
    };
    unwrap_state_entry(inner)
}

fn unwrap_state_entry(val: &Value) -> Value {
    if let Some(obj) = val.as_object()
        && let Some(inner) = obj.get("value")
        && (obj.contains_key("revision") || obj.contains_key("uri"))
    {
        return inner.clone();
    }
    val.clone()
}

fn extract_entry_revision(val: &Value) -> Option<u64> {
    let inner = if let Some(obj) = val.as_object()
        && let Some(res) = obj.get("result")
        && (obj.contains_key("jsonrpc") || res.get("value").is_some())
    {
        res
    } else {
        val
    };
    let obj = inner.as_object()?;
    if obj.contains_key("value") && (obj.contains_key("revision") || obj.contains_key("uri")) {
        obj.get("revision").and_then(Value::as_u64)
    } else {
        None
    }
}

/// Parse an offline `--state` file supporting:
/// 1. `axp state snapshot`: `{ "schema_version": 1, "entries": { "<uri>": ... } }`
/// 2. `state.read_batch`: `{ "entries": { ... } }` or `{ "entries": [{ "uri": ..., "value": ... }] }` (optionally wrapped in `result`)
/// 3. Single `state.read`: `{ "uri": "<uri>", "value": ... }` (optionally wrapped in `result`)
pub fn parse_state_file(raw: &Value) -> Result<BTreeMap<String, Value>, String> {
    parse_state_file_with_revisions(raw).map(|(map, _)| map)
}

fn parse_state_file_with_revisions(raw: &Value) -> Result<ParsedStateMap, String> {
    let mut map = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    let root = raw.get("result").filter(|_| raw.is_object()).unwrap_or(raw);
    let Some(obj) = root.as_object() else {
        return Err("state file must be a JSON object".to_string());
    };

    if let Some(entries) = obj.get("entries") {
        if let Some(entries_obj) = entries.as_object() {
            for (uri, entry) in entries_obj {
                if let Some(rev) = extract_entry_revision(entry) {
                    revisions.insert(uri.clone(), rev);
                }
                map.insert(uri.clone(), unwrap_state_entry(entry));
            }
            return Ok((map, revisions));
        }
        if let Some(entries_arr) = entries.as_array() {
            for item in entries_arr {
                let uri = item.get("uri").and_then(Value::as_str).ok_or_else(|| {
                    "state.read_batch entries array item missing string 'uri'".to_string()
                })?;
                if let Some(rev) = extract_entry_revision(item) {
                    revisions.insert(uri.to_string(), rev);
                }
                map.insert(uri.to_string(), unwrap_state_entry(item));
            }
            return Ok((map, revisions));
        }
        return Err("state file 'entries' must be an object or array".to_string());
    }

    if let Some(uri) = obj.get("uri").and_then(Value::as_str) {
        if let Some(rev) = extract_entry_revision(root) {
            revisions.insert(uri.to_string(), rev);
        }
        map.insert(uri.to_string(), unwrap_state_entry(root));
        return Ok((map, revisions));
    }

    Err(
        "unrecognized state file format: expected axp state snapshot ('entries' map), state.read_batch, or single state.read with 'uri'"
            .to_string(),
    )
}

const MAX_UI_TREE_DEPTH: usize = 128;

/// Extract normalized UI nodes (with effective visibility propagated from ancestors).
/// Each node object produces at most one box, preferring direct `width`/`height` over
/// `bounds`/`rect`/`bbox`. Recursion stops past `MAX_UI_TREE_DEPTH`.
pub fn extract_ui_nodes(v: &Value) -> Vec<UiNode> {
    fn extract_box(map: &Map<String, Value>) -> Option<UiBox> {
        if let (Some(wv), Some(hv)) = (
            map.get("width").and_then(Value::as_f64),
            map.get("height").and_then(Value::as_f64),
        ) {
            let xv = map.get("x").and_then(Value::as_f64).unwrap_or(0.0);
            let yv = map.get("y").and_then(Value::as_f64).unwrap_or(0.0);
            if xv.is_finite() && yv.is_finite() && wv.is_finite() && hv.is_finite() {
                return Some(UiBox {
                    x: xv,
                    y: yv,
                    width: wv,
                    height: hv,
                });
            }
        }
        for key in ["bounds", "rect", "bbox"] {
            if let Some(val) = map.get(key) {
                if let Some(arr) = val.as_array()
                    && arr.len() == 4
                    && let (Some(xv), Some(yv), Some(wv), Some(hv)) = (
                        arr[0].as_f64(),
                        arr[1].as_f64(),
                        arr[2].as_f64(),
                        arr[3].as_f64(),
                    )
                    && xv.is_finite()
                    && yv.is_finite()
                    && wv.is_finite()
                    && hv.is_finite()
                {
                    return Some(UiBox {
                        x: xv,
                        y: yv,
                        width: wv,
                        height: hv,
                    });
                }
                if let Some(sub) = val.as_object()
                    && let (Some(wv), Some(hv)) = (
                        sub.get("width").and_then(Value::as_f64),
                        sub.get("height").and_then(Value::as_f64),
                    )
                {
                    let xv = sub.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                    let yv = sub.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                    if xv.is_finite() && yv.is_finite() && wv.is_finite() && hv.is_finite() {
                        return Some(UiBox {
                            x: xv,
                            y: yv,
                            width: wv,
                            height: hv,
                        });
                    }
                }
            }
        }
        None
    }

    fn walk(v: &Value, parent_visible: bool, depth: usize, nodes: &mut Vec<UiNode>) {
        if depth > MAX_UI_TREE_DEPTH {
            return;
        }
        match v {
            Value::Object(map) => {
                let effective_visible =
                    parent_visible && map.get("visible").and_then(Value::as_bool).unwrap_or(true);
                let bounds = extract_box(map);
                let id = map.get("id").and_then(Value::as_str).map(String::from);
                let role = map.get("role").and_then(Value::as_str).map(String::from);
                let label = map
                    .get("label")
                    .or_else(|| map.get("text"))
                    .or_else(|| map.get("aria_label"))
                    .or_else(|| map.get("title"))
                    .or_else(|| map.get("name"))
                    .and_then(Value::as_str)
                    .map(String::from);
                if bounds.is_some() || id.is_some() || role.is_some() || label.is_some() {
                    nodes.push(UiNode {
                        id,
                        role,
                        label,
                        visible: effective_visible,
                        bounds,
                    });
                }
                for (key, val) in map {
                    if bounds.is_some() && matches!(key.as_str(), "bounds" | "rect" | "bbox") {
                        continue;
                    }
                    // Skip viewport metadata objects that are not UI nodes.
                    if key == "viewport"
                        && val
                            .as_object()
                            .is_some_and(|o| !o.contains_key("id") && !o.contains_key("role"))
                    {
                        continue;
                    }
                    walk(val, effective_visible, depth + 1, nodes);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(item, parent_visible, depth + 1, nodes);
                }
            }
            _ => {}
        }
    }

    let mut nodes = Vec::new();
    walk(v, true, 0, &mut nodes);
    nodes
}

/// Evaluate Layer 1 (universal telemetry integrity) and optional Layer 2 (user rules).
pub fn evaluate_ux_check(
    ui_tree: &Value,
    ux_audit: Option<&Value>,
    state_map: &BTreeMap<String, Value>,
    rules: Option<&UxRules>,
    rules_source: Option<String>,
) -> Result<UxCheckReport, String> {
    let empty_errors = BTreeMap::new();
    evaluate_ux_check_inner(
        ui_tree,
        ux_audit,
        state_map,
        &empty_errors,
        rules,
        rules_source,
        false,
        "offline",
        None,
        None,
    )
}

/// Evaluate Layer 1 and optional Layer 2 with explicit empty-screen opt-in.
pub fn evaluate_ux_check_with_options(
    ui_tree: &Value,
    ux_audit: Option<&Value>,
    state_map: &BTreeMap<String, Value>,
    rules: Option<&UxRules>,
    rules_source: Option<String>,
    allow_empty_ui_tree: bool,
) -> Result<UxCheckReport, String> {
    let empty_errors = BTreeMap::new();
    evaluate_ux_check_inner(
        ui_tree,
        ux_audit,
        state_map,
        &empty_errors,
        rules,
        rules_source,
        allow_empty_ui_tree,
        "offline",
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_ux_check_inner(
    ui_tree: &Value,
    ux_audit: Option<&Value>,
    state_map: &BTreeMap<String, Value>,
    state_read_errors: &BTreeMap<String, String>,
    rules: Option<&UxRules>,
    rules_source: Option<String>,
    allow_empty_ui_tree: bool,
    session_mode: &str,
    session_id: Option<String>,
    ui_tree_revision: Option<u64>,
) -> Result<UxCheckReport, String> {
    if let Some(r) = rules {
        r.validate()?;
    }

    let nodes = extract_ui_nodes(ui_tree);
    let mut total_boxes = 0usize;
    let mut visible_boxes: Vec<UiBox> = Vec::new();
    let mut nonzero_visible_boxes = 0usize;
    let mut integrity_violations: Vec<UxViolation> = Vec::new();

    for node in &nodes {
        let Some(b) = node.bounds else {
            continue;
        };
        total_boxes += 1;
        if !node.visible {
            continue;
        }
        visible_boxes.push(b);
        if b.is_nonzero() {
            nonzero_visible_boxes += 1;
        } else {
            integrity_violations.push(UxViolation {
                code: "HI-4".to_string(),
                message: format!(
                    "visible node '{}' has zero/non-positive bounding box ({}, {}, {}, {})",
                    node.display_name(),
                    b.x,
                    b.y,
                    b.width,
                    b.height
                ),
                node_id: node.id.clone(),
                rule: None,
            });
        }
    }

    let all_identical_fixed = visible_boxes.len() >= 3 && {
        let first = visible_boxes[0].quantized();
        visible_boxes.iter().all(|b| b.quantized() == first)
    };
    if all_identical_fixed {
        let first = visible_boxes[0];
        integrity_violations.push(UxViolation {
            code: "HI-4".to_string(),
            message: format!(
                "all {} visible UI boxes report identical fixed bounds ({}, {}, {}, {})",
                visible_boxes.len(),
                first.x,
                first.y,
                first.width,
                first.height
            ),
            node_id: None,
            rule: None,
        });
    }

    let mut contradictions: Vec<UxViolation> = Vec::new();
    if let Some(audit) = ux_audit {
        // ANAS-20.05 #1: blank_screen == false while raw ui-tree has 0 visible non-zero boxes.
        if audit.get("blank_screen").and_then(Value::as_bool) == Some(false)
            && nonzero_visible_boxes == 0
        {
            contradictions.push(UxViolation {
                code: "ANAS-20.05".to_string(),
                message: "ux-audit claims blank_screen=false while ui-tree has 0 visible non-zero-area boxes".to_string(),
                node_id: None,
                rule: None,
            });
        }

        // ANAS-20.05 #2: viewport declared + clipped_elements: [] while raw ui-tree has off-screen visible nodes.
        if let Some((vw, vh)) = extract_viewport(audit)
            && audit
                .get("clipped_elements")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
        {
            for node in &nodes {
                if !node.visible {
                    continue;
                }
                let Some(b) = node.bounds else {
                    continue;
                };
                if !b.is_nonzero() {
                    continue;
                }
                if b.x + b.width <= 0.0 || b.y + b.height <= 0.0 || b.x >= vw || b.y >= vh {
                    contradictions.push(UxViolation {
                        code: "ANAS-20.05".to_string(),
                        message: format!(
                            "ux-audit claims clipped_elements=[] while visible node '{}' ({}, {}, {}, {}) is completely outside viewport ({vw}x{vh})",
                            node.display_name(),
                            b.x,
                            b.y,
                            b.width,
                            b.height
                        ),
                        node_id: node.id.clone(),
                        rule: None,
                    });
                }
            }
        }

        // ANAS-20.05 #3: ux-audit declares its own tap-target threshold and claims
        // tiny_tap_targets: [] while raw ui-tree has undersized visible interactive nodes.
        // Layer 1 integrity MUST ignore Layer 2 user rules (always use defaults).
        if let Some(audit_min_px) = extract_audit_min_tap_target_px(audit)
            && audit
                .get("tiny_tap_targets")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
        {
            let default_rules = UxRules::default();
            let offending = find_undersized_tap_targets(&nodes, &default_rules, audit_min_px);
            for (node, bounds) in offending {
                let message = match bounds {
                    Some(b) => format!(
                        "ux-audit claims tiny_tap_targets=[] while interactive node '{}' ({}x{}) is below ux-audit min_tap_target_px ({audit_min_px})",
                        node.display_name(),
                        b.width,
                        b.height
                    ),
                    None => format!(
                        "ux-audit claims tiny_tap_targets=[] while interactive visible node '{}' missing bounds (cannot check ux-audit min_tap_target_px {audit_min_px})",
                        node.display_name()
                    ),
                };
                contradictions.push(UxViolation {
                    code: "ANAS-20.05".to_string(),
                    message,
                    node_id: node.id.clone(),
                    rule: Some("min_tap_target_px".to_string()),
                });
            }
        }
    }

    let telemetry_status = if !integrity_violations.is_empty() || !contradictions.is_empty() {
        "fail"
    } else if visible_boxes.is_empty() && !allow_empty_ui_tree {
        "insufficient_evidence"
    } else {
        "pass"
    };

    let user_rules = match rules {
        None => UserRulesReport {
            applied: false,
            source: None,
            passed: 0,
            failed: 0,
            inactive: 0,
            unresolved: 0,
            errors: 0,
            invariants: Vec::new(),
            violations: Vec::new(),
        },
        Some(r) => evaluate_user_rules(
            r,
            rules_source,
            &nodes,
            nonzero_visible_boxes,
            ux_audit,
            state_map,
            state_read_errors,
        ),
    };

    let overall_status = if telemetry_status == "fail"
        || user_rules.failed > 0
        || user_rules.unresolved > 0
        || user_rules.errors > 0
    {
        "fail"
    } else if telemetry_status == "insufficient_evidence" {
        "insufficient_evidence"
    } else {
        "pass"
    };

    let viewport_rev = ux_audit.and_then(|a| a.get("viewport_rev").and_then(Value::as_u64));

    Ok(UxCheckReport {
        scope: "dev_loop_ux_check".to_string(),
        status: overall_status.to_string(),
        session_mode: session_mode.to_string(),
        session_id,
        ui_tree_revision,
        viewport_rev,
        telemetry_integrity: TelemetryIntegrityReport {
            status: telemetry_status.to_string(),
            total_boxes,
            visible_boxes: visible_boxes.len(),
            nonzero_visible_boxes,
            all_identical_fixed,
            violations: integrity_violations,
            contradictions,
        },
        user_rules,
    })
}

fn extract_viewport(audit: &Value) -> Option<(f64, f64)> {
    let vp = audit.get("viewport")?;
    let w = vp.get("width").and_then(Value::as_f64)?;
    let h = vp.get("height").and_then(Value::as_f64)?;
    if w.is_finite() && h.is_finite() && w > 0.0 && h > 0.0 {
        Some((w, h))
    } else {
        None
    }
}

fn extract_audit_min_tap_target_px(audit: &Value) -> Option<f64> {
    let val = audit
        .get("min_tap_target_px")
        .or_else(|| audit.get("tap_target_min_px"))
        .and_then(Value::as_f64)?;
    if val.is_finite() && val > 0.0 {
        Some(val)
    } else {
        None
    }
}

fn find_undersized_tap_targets<'a>(
    nodes: &'a [UiNode],
    rules: &UxRules,
    min_px: f64,
) -> Vec<(&'a UiNode, Option<UiBox>)> {
    let roles = rules.effective_interactive_roles();
    let ignored: BTreeSet<&str> = rules
        .ignore_tap_target_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut offending = Vec::new();
    for node in nodes {
        if !node.visible {
            continue;
        }
        if let Some(id) = node.id.as_deref()
            && ignored.contains(id)
        {
            continue;
        }
        let is_interactive = node
            .role
            .as_deref()
            .is_some_and(|role| roles.contains(&role.to_ascii_lowercase()));
        if !is_interactive {
            continue;
        }
        match node.bounds {
            Some(b) if b.width < min_px || b.height < min_px => {
                offending.push((node, Some(b)));
            }
            None => {
                offending.push((node, None));
            }
            Some(_) => {}
        }
    }
    offending
}

fn entry_matches_ignored_id(item: &Value, ignored: &BTreeSet<&str>) -> bool {
    if let Some(id) = item.as_str() {
        return ignored.contains(id);
    }
    if let Some(obj) = item.as_object() {
        for key in ["id", "element_id"] {
            if let Some(id) = obj.get(key).and_then(Value::as_str)
                && ignored.contains(id)
            {
                return true;
            }
        }
    }
    false
}

fn overlap_entry_is_allowed(item: &Value, allowed: &BTreeSet<&str>) -> bool {
    if allowed.is_empty() {
        return false;
    }
    if let Some(id) = item.as_str() {
        return allowed.contains(id);
    }
    if let Some(obj) = item.as_object() {
        for key in ["id", "a", "b", "a_id", "b_id", "first", "second"] {
            if let Some(id) = obj.get(key).and_then(Value::as_str)
                && allowed.contains(id)
            {
                return true;
            }
        }
        for key in ["ids", "pair", "elements"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array)
                && arr
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|id| allowed.contains(id))
            {
                return true;
            }
        }
    }
    false
}

fn evaluate_user_rules(
    rules: &UxRules,
    source: Option<String>,
    nodes: &[UiNode],
    nonzero_visible_boxes: usize,
    ux_audit: Option<&Value>,
    state_map: &BTreeMap<String, Value>,
    state_read_errors: &BTreeMap<String, String>,
) -> UserRulesReport {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut inactive = 0usize;
    let mut unresolved = 0usize;
    let mut errors = 0usize;
    let mut invariants = Vec::new();
    let mut violations = Vec::new();

    // disallow_blank_screen
    if rules.disallow_blank_screen == Some(true) {
        let audit_blank =
            ux_audit.and_then(|a| a.get("blank_screen").and_then(Value::as_bool)) == Some(true);
        if audit_blank || nonzero_visible_boxes == 0 {
            failed += 1;
            violations.push(UxViolation {
                code: "USER_RULE".to_string(),
                message: format!(
                    "blank screen disallowed (ux-audit.blank_screen={audit_blank}, nonzero_visible_boxes={nonzero_visible_boxes})"
                ),
                node_id: None,
                rule: Some("disallow_blank_screen".to_string()),
            });
        } else {
            passed += 1;
        }
    }

    // require_fonts_loaded
    if rules.require_fonts_loaded == Some(true) {
        match ux_audit.and_then(|a| a.get("fonts_loaded").and_then(Value::as_bool)) {
            Some(true) => passed += 1,
            Some(false) => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: "ux-audit reports fonts_loaded=false".to_string(),
                    node_id: None,
                    rule: Some("require_fonts_loaded".to_string()),
                });
            }
            None => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: "require_fonts_loaded requires ux-audit.fonts_loaded boolean"
                        .to_string(),
                    node_id: None,
                    rule: Some("require_fonts_loaded".to_string()),
                });
            }
        }
    }

    // max_horizontal_overflow_px
    if let Some(max_px) = rules.max_horizontal_overflow_px {
        let overflow = ux_audit.and_then(|a| {
            a.get("horizontal_overflow_px")
                .or_else(|| a.get("horizontal_overflow"))
                .and_then(Value::as_f64)
        });
        match overflow {
            Some(actual) if actual <= max_px => passed += 1,
            Some(actual) => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: format!(
                        "horizontal_overflow_px {actual} exceeds max_horizontal_overflow_px {max_px}"
                    ),
                    node_id: None,
                    rule: Some("max_horizontal_overflow_px".to_string()),
                });
            }
            None => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message:
                        "max_horizontal_overflow_px requires ux-audit.horizontal_overflow_px number"
                            .to_string(),
                    node_id: None,
                    rule: Some("max_horizontal_overflow_px".to_string()),
                });
            }
        }
    }

    // max_clipped_elements
    if let Some(max_clipped) = rules.max_clipped_elements {
        match ux_audit.and_then(|a| a.get("clipped_elements").and_then(Value::as_array)) {
            Some(items) => {
                let ignored: BTreeSet<&str> = rules
                    .ignore_clipped_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                let count = items
                    .iter()
                    .filter(|item| !entry_matches_ignored_id(item, &ignored))
                    .count();
                if count <= max_clipped {
                    passed += 1;
                } else {
                    failed += 1;
                    violations.push(UxViolation {
                        code: "USER_RULE".to_string(),
                        message: format!(
                            "{count} non-ignored clipped element(s) exceed max_clipped_elements ({max_clipped})"
                        ),
                        node_id: None,
                        rule: Some("max_clipped_elements".to_string()),
                    });
                }
            }
            None => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: "max_clipped_elements requires ux-audit.clipped_elements array"
                        .to_string(),
                    node_id: None,
                    rule: Some("max_clipped_elements".to_string()),
                });
            }
        }
    }

    // max_overlapping_elements
    if let Some(max_overlaps) = rules.max_overlapping_elements {
        match ux_audit.and_then(|a| a.get("overlapping_elements").and_then(Value::as_array)) {
            Some(items) => {
                let allowed: BTreeSet<&str> = rules
                    .allowed_overlap_ids
                    .iter()
                    .map(String::as_str)
                    .collect();
                let count = items
                    .iter()
                    .filter(|item| !overlap_entry_is_allowed(item, &allowed))
                    .count();
                if count <= max_overlaps {
                    passed += 1;
                } else {
                    failed += 1;
                    violations.push(UxViolation {
                        code: "USER_RULE".to_string(),
                        message: format!(
                            "{count} unallowed overlapping element(s) exceed max_overlapping_elements ({max_overlaps})"
                        ),
                        node_id: None,
                        rule: Some("max_overlapping_elements".to_string()),
                    });
                }
            }
            None => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message:
                        "max_overlapping_elements requires ux-audit.overlapping_elements array"
                            .to_string(),
                    node_id: None,
                    rule: Some("max_overlapping_elements".to_string()),
                });
            }
        }
    }

    // min_tap_target_px (evaluated against raw ui-tree visible interactive nodes)
    if let Some(min_px) = rules.min_tap_target_px {
        let offending = find_undersized_tap_targets(nodes, rules, min_px);
        if offending.is_empty() {
            passed += 1;
        } else {
            failed += 1;
            for (node, bounds) in offending {
                let message = match bounds {
                    Some(b) => format!(
                        "interactive node '{}' ({}x{}) is smaller than min_tap_target_px ({min_px})",
                        node.display_name(),
                        b.width,
                        b.height
                    ),
                    None => format!(
                        "interactive visible node '{}' missing bounds (cannot check min_tap_target_px {min_px})",
                        node.display_name()
                    ),
                };
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message,
                    node_id: node.id.clone(),
                    rule: Some("min_tap_target_px".to_string()),
                });
            }
        }
    }

    // max_contrast_warnings
    if let Some(max_warnings) = rules.max_contrast_warnings {
        let count = ux_audit.and_then(|a| {
            let v = a.get("contrast_warnings")?;
            v.as_u64()
                .map(|n| n as usize)
                .or_else(|| v.as_array().map(Vec::len))
        });
        match count {
            Some(actual) if actual <= max_warnings => passed += 1,
            Some(actual) => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: format!(
                        "{actual} contrast warning(s) exceed max_contrast_warnings ({max_warnings})"
                    ),
                    node_id: None,
                    rule: Some("max_contrast_warnings".to_string()),
                });
            }
            None => {
                failed += 1;
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message:
                        "max_contrast_warnings requires ux-audit.contrast_warnings count or array"
                            .to_string(),
                    node_id: None,
                    rule: Some("max_contrast_warnings".to_string()),
                });
            }
        }
    }

    // state_invariants (5-state outcome: pass, fail, inactive, unresolved, error)
    for inv in &rules.state_invariants {
        if let Some(cond) = &inv.when_state {
            if let Some(err_msg) = state_read_errors.get(&cond.uri) {
                errors += 1;
                let msg = format!(
                    "state invariant '{}': error reading state URI '{}': {err_msg}",
                    inv.name, cond.uri
                );
                invariants.push(StateInvariantResult {
                    name: inv.name.clone(),
                    status: StateInvariantStatus::Error,
                    message: Some(msg.clone()),
                });
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: msg,
                    node_id: None,
                    rule: Some(format!("state_invariant:{}", inv.name)),
                });
                continue;
            }
            let Some(doc) = state_map.get(&cond.uri) else {
                unresolved += 1;
                let msg = format!(
                    "state invariant '{}': required state URI '{}' is unavailable",
                    inv.name, cond.uri
                );
                invariants.push(StateInvariantResult {
                    name: inv.name.clone(),
                    status: StateInvariantStatus::Unresolved,
                    message: Some(msg.clone()),
                });
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: msg,
                    node_id: None,
                    rule: Some(format!("state_invariant:{}", inv.name)),
                });
                continue;
            };
            match doc.pointer(&cond.pointer) {
                None => {
                    unresolved += 1;
                    let msg = format!(
                        "state invariant '{}': pointer {:?} did not resolve in state URI '{}'",
                        inv.name, cond.pointer, cond.uri
                    );
                    invariants.push(StateInvariantResult {
                        name: inv.name.clone(),
                        status: StateInvariantStatus::Unresolved,
                        message: Some(msg.clone()),
                    });
                    violations.push(UxViolation {
                        code: "USER_RULE".to_string(),
                        message: msg,
                        node_id: None,
                        rule: Some(format!("state_invariant:{}", inv.name)),
                    });
                    continue;
                }
                Some(actual) if actual != &cond.equals => {
                    inactive += 1;
                    invariants.push(StateInvariantResult {
                        name: inv.name.clone(),
                        status: StateInvariantStatus::Inactive,
                        message: Some(format!(
                            "condition inactive: '{}' pointer {:?} = {actual}, expected {}",
                            cond.uri, cond.pointer, cond.equals
                        )),
                    });
                    continue;
                }
                Some(_) => {}
            }
        }

        let mut inv_ok = true;
        let mut inv_messages = Vec::new();
        if let Some(matcher) = &inv.require_visible {
            let found = nodes.iter().any(|n| n.visible && matcher.matches(n));
            if !found {
                inv_ok = false;
                let msg = format!(
                    "state invariant '{}': required visible node ({}) not found",
                    inv.name,
                    matcher.describe()
                );
                inv_messages.push(msg.clone());
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: msg,
                    node_id: matcher.id.clone(),
                    rule: Some(format!("state_invariant:{}", inv.name)),
                });
            }
        }
        if let Some(matcher) = &inv.forbid_visible {
            for node in nodes.iter().filter(|n| n.visible && matcher.matches(n)) {
                inv_ok = false;
                let msg = format!(
                    "state invariant '{}': forbidden visible node '{}' matched ({})",
                    inv.name,
                    node.display_name(),
                    matcher.describe()
                );
                inv_messages.push(msg.clone());
                violations.push(UxViolation {
                    code: "USER_RULE".to_string(),
                    message: msg,
                    node_id: node.id.clone(),
                    rule: Some(format!("state_invariant:{}", inv.name)),
                });
            }
        }
        if inv_ok {
            passed += 1;
            invariants.push(StateInvariantResult {
                name: inv.name.clone(),
                status: StateInvariantStatus::Pass,
                message: None,
            });
        } else {
            failed += 1;
            invariants.push(StateInvariantResult {
                name: inv.name.clone(),
                status: StateInvariantStatus::Fail,
                message: Some(inv_messages.join("; ")),
            });
        }
    }

    UserRulesReport {
        applied: true,
        source,
        passed,
        failed,
        inactive,
        unresolved,
        errors,
        invariants,
        violations,
    }
}

/// Format a concise human-readable summary for `axp-assess check-ux`.
pub fn render_ux_check_summary(report: &UxCheckReport) -> String {
    let mut out = String::new();
    let ti = &report.telemetry_integrity;
    let ur = &report.user_rules;

    out.push_str(&format!(
        "AXP Dev-Loop UX Check ({}, NOT Platinum certification)\n",
        report.scope
    ));
    out.push_str(&format!("Status:             {}\n", report.status));
    out.push_str(&format!("Session mode:       {}\n", report.session_mode));
    if let Some(sid) = &report.session_id {
        out.push_str(&format!("Session ID:         {sid}\n"));
    }
    if let Some(rev) = report.ui_tree_revision {
        out.push_str(&format!("UI tree revision:   {rev}\n"));
    }
    if let Some(vrev) = report.viewport_rev {
        out.push_str(&format!("Viewport rev:       {vrev}\n"));
    }
    out.push_str(&format!(
        "Telemetry integrity: {} (boxes: {} total, {} visible, {} nonzero, all_identical_fixed: {})\n",
        ti.status, ti.total_boxes, ti.visible_boxes, ti.nonzero_visible_boxes, ti.all_identical_fixed
    ));
    for v in &ti.violations {
        out.push_str(&format!("  [{}] {}\n", v.code, v.message));
    }
    for c in &ti.contradictions {
        out.push_str(&format!("  [{}] {}\n", c.code, c.message));
    }
    if ur.applied {
        out.push_str(&format!(
            "User rules:         {} passed, {} failed, {} inactive, {} unresolved, {} errors (source: {})\n",
            ur.passed,
            ur.failed,
            ur.inactive,
            ur.unresolved,
            ur.errors,
            ur.source.as_deref().unwrap_or("<inline>")
        ));
        for v in &ur.violations {
            let rule_tag = v.rule.as_deref().unwrap_or("rule");
            out.push_str(&format!("  [{rule_tag}] {}\n", v.message));
        }
    } else {
        out.push_str("User rules:         not applied (Layer 1 integrity only)\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn sample_clean_ui_tree() -> Value {
        json!({
            "viewport": { "width": 1280, "height": 800 },
            "controls": [
                { "id": "save-btn", "role": "button", "label": "Save", "x": 16, "y": 16, "width": 120, "height": 48 },
                { "id": "title-input", "role": "input", "label": "Title", "bounds": [150, 16, 240, 44] },
                { "id": "nav-home", "role": "link", "label": "Home", "rect": [16, 80, 96, 44] }
            ]
        })
    }

    #[test]
    fn no_rules_passes_clean_ui_tree_even_with_ux_audit_issues() {
        let tree = sample_clean_ui_tree();
        let audit = json!({
            "blank_screen": false,
            "fonts_loaded": false,
            "horizontal_overflow_px": 140.0,
            "clipped_elements": ["nav-home"],
            "overlapping_elements": [{ "a": "save-btn", "b": "title-input" }],
            "contrast_warnings": 12
        });
        let rep = evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep.scope, "dev_loop_ux_check");
        assert_eq!(rep.status, "pass");
        assert_eq!(rep.telemetry_integrity.status, "pass");
        assert_eq!(rep.telemetry_integrity.total_boxes, 3);
        assert_eq!(rep.telemetry_integrity.visible_boxes, 3);
        assert_eq!(rep.telemetry_integrity.nonzero_visible_boxes, 3);
        assert!(!rep.user_rules.applied);
        assert_eq!(rep.user_rules.passed, 0);
        assert_eq!(rep.user_rules.failed, 0);
    }

    #[test]
    fn no_rules_flags_zero_area_and_identical_fixed_bounds_and_ignores_hidden() {
        let zero_visible = json!({
            "controls": [
                { "id": "broken-btn", "role": "button", "width": 0, "height": 0 },
                { "id": "ok-btn", "role": "button", "width": 100, "height": 40 }
            ]
        });
        let rep = evaluate_ux_check(&zero_visible, None, &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep.status, "fail");
        assert_eq!(rep.telemetry_integrity.status, "fail");
        assert_eq!(rep.telemetry_integrity.violations.len(), 1);
        assert_eq!(rep.telemetry_integrity.violations[0].code, "HI-4");
        assert_eq!(
            rep.telemetry_integrity.violations[0].node_id.as_deref(),
            Some("broken-btn")
        );

        let fixed_fallback = json!({
            "controls": [
                { "id": "a", "bounds": [0, 0, 1280, 800] },
                { "id": "b", "bounds": [0, 0, 1280, 800] },
                { "id": "c", "bounds": [0, 0, 1280, 800] }
            ]
        });
        let rep = evaluate_ux_check(&fixed_fallback, None, &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep.status, "fail");
        assert!(rep.telemetry_integrity.all_identical_fixed);
        assert!(
            rep.telemetry_integrity
                .violations
                .iter()
                .any(|v| v.code == "HI-4" && v.message.contains("identical fixed"))
        );

        let hidden_zero = json!({
            "controls": [
                { "id": "hidden-node", "visible": false, "width": 0, "height": 0 },
                {
                    "id": "hidden-container",
                    "visible": false,
                    "children": [{ "id": "nested-zero", "bounds": [0, 0, 0, 0] }]
                },
                { "id": "visible-ok", "width": 120, "height": 44 }
            ]
        });
        let rep = evaluate_ux_check(&hidden_zero, None, &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep.status, "pass");
        assert_eq!(rep.telemetry_integrity.total_boxes, 3);
        assert_eq!(rep.telemetry_integrity.visible_boxes, 1);
        assert_eq!(rep.telemetry_integrity.nonzero_visible_boxes, 1);
        assert!(rep.telemetry_integrity.violations.is_empty());
    }

    #[test]
    fn contradiction_detection_catches_blank_screen_and_offscreen_lies() {
        // Blank screen lie: viewport metadata must not count as a rendered UI box.
        let empty_tree = json!({
            "viewport": { "width": 1280, "height": 800 },
            "controls": []
        });
        let audit_not_blank = json!({ "blank_screen": false });
        let rep = evaluate_ux_check(
            &empty_tree,
            Some(&audit_not_blank),
            &BTreeMap::new(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(rep.status, "fail");
        assert_eq!(rep.telemetry_integrity.nonzero_visible_boxes, 0);
        assert!(
            rep.telemetry_integrity
                .contradictions
                .iter()
                .any(|c| c.code == "ANAS-20.05" && c.message.contains("blank_screen=false"))
        );

        // Off-screen clipped element lie.
        let offscreen_tree = json!({
            "controls": [
                { "id": "on-screen", "bounds": [10, 10, 100, 40] },
                { "id": "off-right", "bounds": [1400, 20, 80, 32] }
            ]
        });
        let audit_no_clips = json!({
            "blank_screen": false,
            "viewport": { "width": 1280, "height": 800 },
            "clipped_elements": []
        });
        let rep = evaluate_ux_check(
            &offscreen_tree,
            Some(&audit_no_clips),
            &BTreeMap::new(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(rep.status, "fail");
        assert!(rep.telemetry_integrity.contradictions.iter().any(|c| {
            c.code == "ANAS-20.05"
                && c.node_id.as_deref() == Some("off-right")
                && c.message.contains("clipped_elements=[]")
        }));
    }

    #[test]
    fn user_rules_evaluate_all_thresholds_ignores_and_tap_target_contradiction() {
        let tree = json!({
            "controls": [
                { "id": "small-btn", "role": "button", "label": "X", "x": 10, "y": 10, "width": 20, "height": 20 },
                { "id": "ignored-icon", "role": "button", "label": "?", "x": 40, "y": 10, "width": 18, "height": 18 },
                { "id": "save-btn", "role": "button", "label": "Save", "x": 80, "y": 10, "width": 100, "height": 48 }
            ]
        });
        let audit = json!({
            "blank_screen": false,
            "fonts_loaded": true,
            "horizontal_overflow_px": 0.0,
            "clipped_elements": ["corner-badge"],
            "overlapping_elements": [{ "a": "toast-banner", "b": "save-btn" }],
            "min_tap_target_px": 44,
            "tiny_tap_targets": [],
            "contrast_warnings": 1
        });
        let rules: UxRules = serde_json::from_value(json!({
            "schema_version": 1,
            "disallow_blank_screen": true,
            "require_fonts_loaded": true,
            "max_horizontal_overflow_px": 0,
            "max_clipped_elements": 0,
            "ignore_clipped_ids": ["corner-badge"],
            "max_overlapping_elements": 0,
            "allowed_overlap_ids": ["toast-banner"],
            "min_tap_target_px": 44,
            "ignore_tap_target_ids": ["ignored-icon"],
            "max_contrast_warnings": 2
        }))
        .unwrap();

        let rep = evaluate_ux_check(
            &tree,
            Some(&audit),
            &BTreeMap::new(),
            Some(&rules),
            Some("ux-rules.json".to_string()),
        )
        .unwrap();

        assert_eq!(rep.status, "fail");
        assert!(rep.user_rules.applied);
        assert_eq!(rep.user_rules.source.as_deref(), Some("ux-rules.json"));
        assert_eq!(rep.user_rules.passed, 6);
        assert_eq!(rep.user_rules.failed, 1);
        assert_eq!(rep.user_rules.violations.len(), 1);
        assert_eq!(
            rep.user_rules.violations[0].node_id.as_deref(),
            Some("small-btn")
        );
        // Layer 1 ignores Layer 2 ignore_tap_target_ids: BOTH small-btn and ignored-icon
        // contradict ux-audit claiming tiny_tap_targets: [].
        assert_eq!(rep.telemetry_integrity.contradictions.len(), 2);
        assert!(
            rep.telemetry_integrity
                .contradictions
                .iter()
                .all(|c| c.code == "ANAS-20.05")
        );
        let contradiction_ids: BTreeSet<&str> = rep
            .telemetry_integrity
            .contradictions
            .iter()
            .filter_map(|c| c.node_id.as_deref())
            .collect();
        assert_eq!(
            contradiction_ids,
            BTreeSet::from(["ignored-icon", "small-btn"])
        );

        // Ignoring small-btn too makes Layer 2 pass, while Layer 1 still reports both contradictions.
        let mut relaxed = rules;
        relaxed.ignore_tap_target_ids.push("small-btn".to_string());
        let rep_ok = evaluate_ux_check(
            &tree,
            Some(&audit),
            &BTreeMap::new(),
            Some(&relaxed),
            Some("ux-rules.json".to_string()),
        )
        .unwrap();
        assert_eq!(rep_ok.user_rules.passed, 7);
        assert_eq!(rep_ok.user_rules.failed, 0);
        assert_eq!(rep_ok.telemetry_integrity.status, "fail");
        assert_eq!(rep_ok.status, "fail");
        assert_eq!(rep_ok.telemetry_integrity, rep.telemetry_integrity);
    }

    #[test]
    fn user_rules_fail_thresholds_when_exceeded() {
        let tree = sample_clean_ui_tree();
        let audit = json!({
            "blank_screen": true,
            "fonts_loaded": false,
            "horizontal_overflow_px": 25.5,
            "clipped_elements": ["a", "b"],
            "overlapping_elements": [{ "ids": ["x", "y"] }],
            "contrast_warnings": ["low contrast on footer", "low contrast on badge"]
        });
        let rules: UxRules = serde_json::from_value(json!({
            "disallow_blank_screen": true,
            "require_fonts_loaded": true,
            "max_horizontal_overflow_px": 4,
            "max_clipped_elements": 1,
            "max_overlapping_elements": 0,
            "max_contrast_warnings": 1
        }))
        .unwrap();

        let rep =
            evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), Some(&rules), None).unwrap();
        assert_eq!(rep.status, "fail");
        assert_eq!(rep.user_rules.passed, 0);
        assert_eq!(rep.user_rules.failed, 6);
    }

    #[test]
    fn state_invariants_check_when_state_require_and_forbid() {
        let tree = json!({
            "controls": [
                { "id": "save-dialog", "role": "dialog", "label": "Confirm Save", "bounds": [200, 150, 400, 220] },
                { "id": "loading-spinner", "role": "status", "label": "Saving...", "bounds": [300, 200, 32, 32] }
            ]
        });
        let mut state = BTreeMap::new();
        state.insert(
            "state://studio/state".to_string(),
            json!({ "dirty": true, "saving": false, "mode": "edit" }),
        );
        let rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [
                {
                    "name": "dirty_shows_confirm_dialog",
                    "when_state": { "uri": "state://studio/state", "pointer": "/dirty", "equals": true },
                    "require_visible": { "id": "save-dialog", "label_contains": "Confirm" }
                },
                {
                    "name": "export_mode_requires_banner",
                    "when_state": { "uri": "state://studio/state", "pointer": "/mode", "equals": "export" },
                    "require_visible": { "id": "export-banner" }
                },
                {
                    "name": "idle_forbids_spinner",
                    "when_state": { "uri": "state://studio/state", "pointer": "/saving", "equals": false },
                    "forbid_visible": { "id": "loading-spinner" }
                }
            ]
        }))
        .unwrap();

        let rep = evaluate_ux_check(&tree, None, &state, Some(&rules), None).unwrap();
        assert_eq!(rep.status, "fail");
        assert_eq!(rep.user_rules.passed, 1);
        assert_eq!(rep.user_rules.failed, 1);
        assert_eq!(rep.user_rules.inactive, 1);
        assert_eq!(rep.user_rules.unresolved, 0);
        assert_eq!(rep.user_rules.invariants.len(), 3);
        assert_eq!(
            rep.user_rules.invariants[0].status,
            StateInvariantStatus::Pass
        );
        assert_eq!(
            rep.user_rules.invariants[1].status,
            StateInvariantStatus::Inactive
        );
        assert_eq!(
            rep.user_rules.invariants[2].status,
            StateInvariantStatus::Fail
        );
        assert_eq!(rep.user_rules.violations.len(), 1);
        assert_eq!(
            rep.user_rules.violations[0].rule.as_deref(),
            Some("state_invariant:idle_forbids_spinner")
        );

        // When missing required visible node while condition is true, invariant fails.
        let rules_missing: UxRules = serde_json::from_value(json!({
            "state_invariants": [
                {
                    "name": "dirty_requires_toast",
                    "when_state": { "uri": "state://studio/state", "pointer": "/dirty", "equals": true },
                    "require_visible": { "id": "missing-toast" }
                }
            ]
        }))
        .unwrap();
        let rep2 = evaluate_ux_check(&tree, None, &state, Some(&rules_missing), None).unwrap();
        assert_eq!(rep2.status, "fail");
        assert_eq!(rep2.user_rules.failed, 1);
    }

    #[test]
    fn parse_state_file_supports_snapshot_batch_and_single_read() {
        let snapshot = json!({
            "schema_version": 1,
            "entries": {
                "state://app/a": { "revision": 3, "value": { "open": true } },
                "state://app/b": { "mode": "view" }
            }
        });
        let m1 = parse_state_file(&snapshot).unwrap();
        assert_eq!(m1["state://app/a"], json!({ "open": true }));
        assert_eq!(m1["state://app/b"], json!({ "mode": "view" }));

        let batch = json!({
            "result": {
                "entries": [
                    { "uri": "state://app/c", "revision": 1, "value": { "count": 2 } }
                ]
            }
        });
        let m2 = parse_state_file(&batch).unwrap();
        assert_eq!(m2["state://app/c"], json!({ "count": 2 }));

        let single = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "uri": "state://app/d", "revision": 7, "value": { "ready": true } }
        });
        let m3 = parse_state_file(&single).unwrap();
        assert_eq!(m3["state://app/d"], json!({ "ready": true }));
    }

    #[test]
    fn live_loopback_axp_check_ux_end_to_end() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let calls_bg = Arc::clone(&calls);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let params = req.get("params").cloned().unwrap_or(json!({}));
                calls_bg.lock().unwrap().push(method.to_string());

                let resp = match method {
                    "session.open" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "session_id": "sess-ux-1",
                            "cap_token": "tok-ux-1",
                            "protocol_version": "1.0.0"
                        }
                    }),
                    "session.close" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "closed": true }
                    }),
                    "state.list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "uris": [
                                "state://studio/ui-tree",
                                "state://studio/ux-audit",
                                "state://studio/state"
                            ]
                        }
                    }),
                    "state.read_batch" => {
                        let uris = params
                            .get("uris")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let mut entries = serde_json::Map::new();
                        for u in uris {
                            let Some(uri) = u.as_str() else {
                                continue;
                            };
                            let val = match uri {
                                "state://studio/ui-tree" => json!({
                                    "revision": 4,
                                    "value": {
                                        "viewport": { "width": 1280, "height": 800 },
                                        "controls": [
                                            { "id": "save-btn", "role": "button", "label": "Save", "x": 16, "y": 16, "width": 120, "height": 48 },
                                            { "id": "dirty-badge", "role": "status", "label": "Unsaved", "bounds": [150, 16, 80, 28] }
                                        ]
                                    }
                                }),
                                "state://studio/ux-audit" => json!({
                                    "revision": 4,
                                    "value": {
                                        "blank_screen": false,
                                        "fonts_loaded": true,
                                        "horizontal_overflow_px": 0,
                                        "viewport": { "width": 1280, "height": 800 },
                                        "clipped_elements": [],
                                        "overlapping_elements": [],
                                        "tiny_tap_targets": [],
                                        "contrast_warnings": 0
                                    }
                                }),
                                "state://studio/state" => json!({
                                    "revision": 4,
                                    "value": { "dirty": true }
                                }),
                                _ => continue,
                            };
                            entries.insert(uri.to_string(), val);
                        }
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "entries": entries }
                        })
                    }
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unknown method {method}") }
                    }),
                };
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });

        let rules_path = std::env::temp_dir().join(format!(
            "axp-ux-rules-live-{}-{}.json",
            std::process::id(),
            addr.port()
        ));
        let rules_json = json!({
            "schema_version": 1,
            "disallow_blank_screen": true,
            "require_fonts_loaded": true,
            "max_horizontal_overflow_px": 0,
            "max_clipped_elements": 0,
            "max_overlapping_elements": 0,
            "min_tap_target_px": 44,
            "max_contrast_warnings": 0,
            "state_invariants": [
                {
                    "name": "dirty_shows_badge",
                    "when_state": { "uri": "state://studio/state", "pointer": "/dirty", "equals": true },
                    "require_visible": { "id": "dirty-badge", "label_contains": "Unsaved" }
                }
            ]
        });
        fs::write(
            &rules_path,
            serde_json::to_string_pretty(&rules_json).unwrap(),
        )
        .unwrap();

        let opts = UxCheckOptions {
            endpoint: Some(format!("http://{addr}")),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: Some(rules_path.clone()),
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        };
        let rep = run_ux_check(&opts).expect("live check-ux");
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_file(&rules_path);

        let recorded = calls.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|m| m == "state.read_batch"),
            "expected state.read_batch call, got {recorded:?}"
        );
        assert!(
            !recorded.iter().any(|m| m == "state.read"),
            "expected no individual state.read calls when batch succeeds, got {recorded:?}"
        );
        assert_eq!(
            recorded.last().map(String::as_str),
            Some("session.close"),
            "expected session.close on exit, got {recorded:?}"
        );

        assert_eq!(rep.scope, "dev_loop_ux_check");
        assert_eq!(rep.status, "pass");
        assert_eq!(rep.session_mode, "ephemeral");
        assert_eq!(rep.session_id.as_deref(), Some("sess-ux-1"));
        assert_eq!(rep.ui_tree_revision, Some(4));
        assert_eq!(rep.telemetry_integrity.status, "pass");
        assert_eq!(rep.telemetry_integrity.nonzero_visible_boxes, 2);
        assert!(rep.user_rules.applied);
        assert_eq!(rep.user_rules.passed, 8);
        assert_eq!(rep.user_rules.failed, 0);
    }

    #[test]
    fn live_loopback_falls_back_to_state_read_and_closes_on_error() {
        use std::sync::Mutex;

        let spawn = |list_uris: Vec<&'static str>, batch_not_found: bool| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
            let addr = listener.local_addr().expect("addr");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let calls = Arc::new(Mutex::new(Vec::<String>::new()));
            let calls_bg = Arc::clone(&calls);

            let handle = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(mut stream) = stream else {
                        continue;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut hline = String::new();
                        if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = hline.trim();
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    calls_bg.lock().unwrap().push(method.to_string());

                    let resp = match method {
                        "session.open" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "session_id": "s1", "cap_token": "t1", "protocol_version": "1.0.0" }
                        }),
                        "session.close" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "closed": true }
                        }),
                        "state.list" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "uris": list_uris }
                        }),
                        "state.read_batch" if batch_not_found => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "METHOD_NOT_FOUND" }
                        }),
                        "state.read" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "revision": 1,
                                "value": {
                                    "controls": [
                                        { "id": "ok", "role": "button", "x": 0, "y": 0, "width": 80, "height": 48 }
                                    ]
                                }
                            }
                        }),
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("unknown {method}") }
                        }),
                    };
                    let resp_bytes = serde_json::to_vec(&resp).unwrap();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&resp_bytes);
                    let _ = stream.flush();
                }
            });
            (addr, stop, calls, handle)
        };

        // Fallback to state.read on -32601 and still close session.
        let (addr, stop, calls, handle) = spawn(vec!["state://app/ui-tree"], true);
        let rep = run_ux_check(&UxCheckOptions {
            endpoint: Some(format!("http://{addr}")),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .expect("fallback should succeed");
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
        assert_eq!(rep.status, "pass");
        assert_eq!(rep.session_mode, "ephemeral");
        assert_eq!(rep.session_id.as_deref(), Some("s1"));
        assert_eq!(rep.ui_tree_revision, Some(1));
        let rec = calls.lock().unwrap().clone();
        assert!(rec.iter().any(|m| m == "state.read_batch"));
        assert!(rec.iter().any(|m| m == "state.read"));
        assert_eq!(rec.last().map(String::as_str), Some("session.close"));

        // Early error (ambiguous ui-tree URIs) must still close session.
        let (addr2, stop2, calls2, handle2) =
            spawn(vec!["state://win1/ui-tree", "state://win2/ui-tree"], false);
        let err = run_ux_check(&UxCheckOptions {
            endpoint: Some(format!("http://{addr2}")),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();
        stop2.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr2);
        let _ = handle2.join();
        assert!(err.contains("state://win1/ui-tree"), "{err}");
        assert!(err.contains("state://win2/ui-tree"), "{err}");
        assert!(err.contains("--ui-tree-uri"), "{err}");
        let rec2 = calls2.lock().unwrap().clone();
        assert_eq!(rec2.last().map(String::as_str), Some("session.close"));
    }

    #[test]
    fn allowed_overlap_ids_match_a_id_and_b_id_schema_fields() {
        let tree = sample_clean_ui_tree();
        let audit = json!({
            "overlapping_elements": [
                { "a_id": "badge-1", "b_id": "card-1", "overlap_px": 4 }
            ]
        });
        let rules: UxRules = serde_json::from_value(json!({
            "max_overlapping_elements": 0,
            "allowed_overlap_ids": ["badge-1"]
        }))
        .unwrap();
        let rep =
            evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), Some(&rules), None).unwrap();
        assert_eq!(rep.status, "pass");
        assert_eq!(rep.user_rules.passed, 1);
        assert_eq!(rep.user_rules.failed, 0);

        let rules_b: UxRules = serde_json::from_value(json!({
            "max_overlapping_elements": 0,
            "allowed_overlap_ids": ["card-1"]
        }))
        .unwrap();
        let rep_b =
            evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), Some(&rules_b), None).unwrap();
        assert_eq!(rep_b.status, "pass");
        assert_eq!(rep_b.user_rules.failed, 0);
    }

    #[test]
    fn rules_reject_invalid_when_state_pointer_without_leading_slash() {
        let bad: UxRules = serde_json::from_value(json!({
            "state_invariants": [
                {
                    "name": "paused_shows_banner",
                    "when_state": { "uri": "state://app/state", "pointer": "paused", "equals": true },
                    "require_visible": { "id": "paused-banner" }
                }
            ]
        }))
        .unwrap();
        let err = bad.validate().unwrap_err();
        assert!(err.contains("paused_shows_banner"), "{err}");
        assert!(err.contains("paused"), "{err}");

        let eval_err = evaluate_ux_check(
            &sample_clean_ui_tree(),
            None,
            &BTreeMap::new(),
            Some(&bad),
            None,
        )
        .unwrap_err();
        assert!(eval_err.contains("paused_shows_banner"), "{eval_err}");
        assert!(eval_err.contains("paused"), "{eval_err}");

        // Empty pointer refers to the root JSON document (valid RFC 6901).
        let root_ptr: UxRules = serde_json::from_value(json!({
            "state_invariants": [
                {
                    "name": "root_flag",
                    "when_state": { "uri": "state://app/flag", "pointer": "", "equals": true },
                    "require_visible": { "id": "save-btn" }
                }
            ]
        }))
        .unwrap();
        root_ptr.validate().unwrap();
    }

    #[test]
    fn tap_target_contradiction_requires_audit_declared_threshold() {
        let tree = json!({
            "controls": [
                { "id": "small-btn", "role": "button", "label": "X", "x": 10, "y": 10, "width": 20, "height": 20 }
            ]
        });
        let rules: UxRules = serde_json::from_value(json!({
            "min_tap_target_px": 44
        }))
        .unwrap();

        // (a) App without declared threshold + stricter caller --rules:
        // USER_RULE fails, ZERO ANAS-20.05 contradictions.
        let audit_no_threshold = json!({
            "blank_screen": false,
            "tiny_tap_targets": []
        });
        let rep_a = evaluate_ux_check(
            &tree,
            Some(&audit_no_threshold),
            &BTreeMap::new(),
            Some(&rules),
            None,
        )
        .unwrap();
        assert_eq!(rep_a.status, "fail");
        assert_eq!(rep_a.user_rules.failed, 1);
        assert_eq!(rep_a.user_rules.violations[0].code, "USER_RULE");
        assert!(
            rep_a.telemetry_integrity.contradictions.is_empty(),
            "unexpected contradiction: {:?}",
            rep_a.telemetry_integrity.contradictions
        );

        // (b) App declaring min_tap_target_px: 44 + tiny_tap_targets: [] with 20x20 button:
        // ANAS-20.05 contradiction MUST fire.
        let audit_with_threshold = json!({
            "blank_screen": false,
            "min_tap_target_px": 44,
            "tiny_tap_targets": []
        });
        let rep_b = evaluate_ux_check(
            &tree,
            Some(&audit_with_threshold),
            &BTreeMap::new(),
            Some(&rules),
            None,
        )
        .unwrap();
        assert_eq!(rep_b.status, "fail");
        assert_eq!(rep_b.telemetry_integrity.contradictions.len(), 1);
        assert_eq!(
            rep_b.telemetry_integrity.contradictions[0].code,
            "ANAS-20.05"
        );
        assert_eq!(
            rep_b.telemetry_integrity.contradictions[0]
                .node_id
                .as_deref(),
            Some("small-btn")
        );

        // Alternate key tap_target_min_px also triggers ANAS-20.05 even without caller rules.
        let audit_alt = json!({
            "blank_screen": false,
            "tap_target_min_px": 40,
            "tiny_tap_targets": []
        });
        let rep_alt =
            evaluate_ux_check(&tree, Some(&audit_alt), &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep_alt.telemetry_integrity.contradictions.len(), 1);
        assert_eq!(
            rep_alt.telemetry_integrity.contradictions[0].code,
            "ANAS-20.05"
        );
    }

    #[test]
    fn resolve_single_discovered_uri_rejects_ambiguity() {
        let discovered = vec![
            "state://win1/ui-tree".to_string(),
            "state://win2/ui-tree".to_string(),
            "state://win1/ux-audit".to_string(),
            "state://win2/ux-audit".to_string(),
        ];
        let err_ui = resolve_single_discovered_uri(
            None,
            &discovered,
            "/ui-tree",
            "state://ui-tree",
            "--ui-tree-uri",
            true,
        )
        .unwrap_err();
        assert!(err_ui.contains("state://win1/ui-tree"), "{err_ui}");
        assert!(err_ui.contains("state://win2/ui-tree"), "{err_ui}");
        assert!(err_ui.contains("--ui-tree-uri"), "{err_ui}");

        let err_audit = resolve_single_discovered_uri(
            None,
            &discovered,
            "/ux-audit",
            "state://ux-audit",
            "--ux-audit-uri",
            false,
        )
        .unwrap_err();
        assert!(err_audit.contains("state://win1/ux-audit"), "{err_audit}");
        assert!(err_audit.contains("state://win2/ux-audit"), "{err_audit}");
        assert!(err_audit.contains("--ux-audit-uri"), "{err_audit}");

        // Explicit flag resolves ambiguity.
        let resolved = resolve_single_discovered_uri(
            Some("state://win2/ux-audit"),
            &discovered,
            "/ux-audit",
            "state://ux-audit",
            "--ux-audit-uri",
            false,
        )
        .unwrap();
        assert_eq!(resolved.as_deref(), Some("state://win2/ux-audit"));
    }

    #[test]
    fn extract_ui_nodes_caps_recursion_depth_at_max() {
        let mut node = json!({ "id": "node-139" });
        for i in (0..139).rev() {
            node = json!({
                "id": format!("node-{i}"),
                "child": node
            });
        }
        let nodes = extract_ui_nodes(&node);
        assert_eq!(nodes.len(), MAX_UI_TREE_DEPTH + 1);
        assert_eq!(nodes.first().and_then(|n| n.id.as_deref()), Some("node-0"));
        assert_eq!(nodes.last().and_then(|n| n.id.as_deref()), Some("node-128"));
        assert!(!nodes.iter().any(|n| n.id.as_deref() == Some("node-139")));
    }

    #[test]
    fn min_tap_target_px_flags_visible_interactive_node_missing_bounds() {
        let tree = json!({
            "controls": [
                { "id": "boundless-btn", "role": "button", "label": "Go" },
                { "id": "ignored-boundless", "role": "button", "label": "Skip" },
                { "id": "hidden-boundless", "role": "button", "visible": false },
                { "id": "static-label", "role": "text", "label": "Hello" },
                { "id": "ok-btn", "role": "button", "x": 0, "y": 0, "width": 64, "height": 48 }
            ]
        });
        let rules: UxRules = serde_json::from_value(json!({
            "min_tap_target_px": 44,
            "ignore_tap_target_ids": ["ignored-boundless"]
        }))
        .unwrap();
        let rep = evaluate_ux_check(&tree, None, &BTreeMap::new(), Some(&rules), None).unwrap();
        assert_eq!(rep.status, "fail");
        assert_eq!(rep.user_rules.failed, 1);
        assert_eq!(rep.user_rules.violations.len(), 1);
        assert_eq!(
            rep.user_rules.violations[0].node_id.as_deref(),
            Some("boundless-btn")
        );
        assert!(
            rep.user_rules.violations[0]
                .message
                .contains("missing bounds"),
            "{}",
            rep.user_rules.violations[0].message
        );
    }

    #[test]
    fn offline_and_live_mode_mutually_exclusive() {
        let err = run_ux_check(&UxCheckOptions {
            endpoint: Some("http://127.0.0.1:9999".to_string()),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: Some(PathBuf::from("ui.json")),
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();
        assert!(err.contains("cannot combine"));

        let err2 = run_ux_check(&UxCheckOptions {
            endpoint: None,
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();
        assert!(err2.contains("provide"));
    }

    #[test]
    fn rules_reject_unknown_fields() {
        let bad = serde_json::from_value::<UxRules>(json!({ "unknown_rule": true }));
        assert!(bad.is_err());
    }

    #[test]
    fn read_state_uris_chunks_batches_at_50_and_merges() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let batch_sizes = Arc::new(Mutex::new(Vec::<usize>::new()));
        let sizes_bg = Arc::clone(&batch_sizes);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let uris = req["params"]["uris"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                sizes_bg.lock().unwrap().push(uris.len());
                let mut entries = serde_json::Map::new();
                for u in uris {
                    if let Some(uri) = u.as_str() {
                        entries.insert(
                            uri.to_string(),
                            json!({ "revision": 1, "value": { "uri": uri } }),
                        );
                    }
                }
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "entries": entries }
                });
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });

        let mut client = AxpClient::new(&format!("http://{addr}"), None, 5).expect("client");
        let uris: Vec<String> = (0..52).map(|i| format!("state://app/item-{i}")).collect();
        let merged = read_state_uris(&mut client, "s1", "t1", &uris).expect("chunked read");
        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();

        assert_eq!(*batch_sizes.lock().unwrap(), vec![50, 2]);
        assert_eq!(merged.len(), 52);
        assert_eq!(
            merged["state://app/item-51"],
            json!({ "uri": "state://app/item-51" })
        );
    }

    #[test]
    fn layer1_telemetry_integrity_is_invariant_under_user_rules() {
        let tree = json!({
            "controls": [
                { "id": "tiny-btn", "role": "button", "label": "X", "x": 10, "y": 10, "width": 20, "height": 20 },
                { "id": "custom-chip", "role": "chip", "label": "Tag", "x": 40, "y": 10, "width": 16, "height": 16 },
                { "id": "ok-btn", "role": "button", "label": "Save", "x": 80, "y": 10, "width": 120, "height": 48 }
            ]
        });
        let audit = json!({
            "blank_screen": false,
            "viewport": { "width": 1280, "height": 800 },
            "clipped_elements": [],
            "min_tap_target_px": 44,
            "tiny_tap_targets": []
        });
        let rules: UxRules = serde_json::from_value(json!({
            "min_tap_target_px": 44,
            "ignore_tap_target_ids": ["tiny-btn"],
            "interactive_roles": ["chip"]
        }))
        .unwrap();

        let report_no_rules =
            evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), None, None).unwrap();
        let report_with_ignore_rules =
            evaluate_ux_check(&tree, Some(&audit), &BTreeMap::new(), Some(&rules), None).unwrap();

        assert_eq!(
            report_no_rules.telemetry_integrity,
            report_with_ignore_rules.telemetry_integrity
        );
        assert_eq!(report_no_rules.telemetry_integrity.contradictions.len(), 1);
        assert_eq!(
            report_no_rules.telemetry_integrity.contradictions[0]
                .node_id
                .as_deref(),
            Some("tiny-btn")
        );
        // Layer 2 still respects ignore_tap_target_ids + custom interactive_roles.
        assert_eq!(report_with_ignore_rules.user_rules.failed, 1);
        assert_eq!(
            report_with_ignore_rules.user_rules.violations[0]
                .node_id
                .as_deref(),
            Some("custom-chip")
        );
    }

    #[test]
    fn state_invariants_five_state_outcomes_never_count_inactive_or_unresolved_as_passed() {
        let tree = json!({
            "controls": [
                { "id": "save-dialog", "role": "dialog", "label": "Confirm Save", "bounds": [200, 150, 400, 220] }
            ]
        });
        let mut state = BTreeMap::new();
        state.insert(
            "state://studio/state".to_string(),
            json!({ "dirty": true, "mode": "edit" }),
        );

        // pass: condition true + required visible node present
        let pass_rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [{
                "name": "dirty_dialog",
                "when_state": { "uri": "state://studio/state", "pointer": "/dirty", "equals": true },
                "require_visible": { "id": "save-dialog" }
            }]
        }))
        .unwrap();
        let r_pass = evaluate_ux_check(&tree, None, &state, Some(&pass_rules), None).unwrap();
        assert_eq!(r_pass.status, "pass");
        assert_eq!(r_pass.user_rules.passed, 1);
        assert_eq!(r_pass.user_rules.failed, 0);
        assert_eq!(r_pass.user_rules.inactive, 0);
        assert_eq!(r_pass.user_rules.unresolved, 0);
        assert_eq!(
            r_pass.user_rules.invariants[0].status,
            StateInvariantStatus::Pass
        );

        // fail: condition true + required visible node missing
        let fail_rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [{
                "name": "missing_toast",
                "when_state": { "uri": "state://studio/state", "pointer": "/dirty", "equals": true },
                "require_visible": { "id": "no-such-toast" }
            }]
        }))
        .unwrap();
        let r_fail = evaluate_ux_check(&tree, None, &state, Some(&fail_rules), None).unwrap();
        assert_eq!(r_fail.status, "fail");
        assert_eq!(r_fail.user_rules.passed, 0);
        assert_eq!(r_fail.user_rules.failed, 1);
        assert_eq!(r_fail.user_rules.inactive, 0);
        assert_eq!(r_fail.user_rules.unresolved, 0);
        assert_eq!(
            r_fail.user_rules.invariants[0].status,
            StateInvariantStatus::Fail
        );

        // inactive: condition resolves false -> inactive == 1, passed == 0, status == "pass"
        let inactive_rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [{
                "name": "export_banner",
                "when_state": { "uri": "state://studio/state", "pointer": "/mode", "equals": "export" },
                "require_visible": { "id": "no-banner" }
            }]
        }))
        .unwrap();
        let r_inactive =
            evaluate_ux_check(&tree, None, &state, Some(&inactive_rules), None).unwrap();
        assert_eq!(r_inactive.status, "pass");
        assert_eq!(r_inactive.user_rules.passed, 0);
        assert_eq!(r_inactive.user_rules.failed, 0);
        assert_eq!(r_inactive.user_rules.inactive, 1);
        assert_eq!(r_inactive.user_rules.unresolved, 0);
        assert_eq!(
            r_inactive.user_rules.invariants[0].status,
            StateInvariantStatus::Inactive
        );
        assert!(r_inactive.user_rules.violations.is_empty());

        // unresolved: missing pointer -> unresolved == 1, passed == 0, status == "fail"
        let missing_ptr_rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [{
                "name": "missing_ptr_inv",
                "when_state": { "uri": "state://studio/state", "pointer": "/does_not_exist", "equals": true },
                "require_visible": { "id": "save-dialog" }
            }]
        }))
        .unwrap();
        let r_ptr = evaluate_ux_check(&tree, None, &state, Some(&missing_ptr_rules), None).unwrap();
        assert_eq!(r_ptr.status, "fail");
        assert_eq!(r_ptr.user_rules.passed, 0);
        assert_eq!(r_ptr.user_rules.failed, 0);
        assert_eq!(r_ptr.user_rules.inactive, 0);
        assert_eq!(r_ptr.user_rules.unresolved, 1);
        assert_eq!(
            r_ptr.user_rules.invariants[0].status,
            StateInvariantStatus::Unresolved
        );
        let ptr_msg = r_ptr.user_rules.violations[0].message.as_str();
        assert!(ptr_msg.contains("missing_ptr_inv"), "{ptr_msg}");
        assert!(ptr_msg.contains("state://studio/state"), "{ptr_msg}");
        assert!(ptr_msg.contains("/does_not_exist"), "{ptr_msg}");

        // unresolved: missing URI -> unresolved == 1, passed == 0, status == "fail"
        let missing_uri_rules: UxRules = serde_json::from_value(json!({
            "state_invariants": [{
                "name": "missing_uri_inv",
                "when_state": { "uri": "state://studio/unknown", "pointer": "/ready", "equals": true },
                "require_visible": { "id": "save-dialog" }
            }]
        }))
        .unwrap();
        let r_uri = evaluate_ux_check(&tree, None, &state, Some(&missing_uri_rules), None).unwrap();
        assert_eq!(r_uri.status, "fail");
        assert_eq!(r_uri.user_rules.passed, 0);
        assert_eq!(r_uri.user_rules.failed, 0);
        assert_eq!(r_uri.user_rules.inactive, 0);
        assert_eq!(r_uri.user_rules.unresolved, 1);
        assert_eq!(
            r_uri.user_rules.invariants[0].status,
            StateInvariantStatus::Unresolved
        );
        assert_eq!(
            serde_json::to_value(StateInvariantStatus::Unresolved).unwrap(),
            json!("unresolved")
        );
        assert_eq!(
            serde_json::to_value(StateInvariantStatus::Error).unwrap(),
            json!("error")
        );
    }

    #[test]
    fn empty_ui_tree_reports_insufficient_evidence_unless_allowed() {
        let empty = json!({ "controls": [] });

        let rep_default = evaluate_ux_check(&empty, None, &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep_default.telemetry_integrity.visible_boxes, 0);
        assert!(rep_default.telemetry_integrity.violations.is_empty());
        assert!(rep_default.telemetry_integrity.contradictions.is_empty());
        assert_eq!(
            rep_default.telemetry_integrity.status,
            "insufficient_evidence"
        );
        assert_eq!(rep_default.status, "insufficient_evidence");

        let rep_allowed =
            evaluate_ux_check_with_options(&empty, None, &BTreeMap::new(), None, None, true)
                .unwrap();
        assert_eq!(rep_allowed.telemetry_integrity.status, "pass");
        assert_eq!(rep_allowed.status, "pass");

        // Contradiction still escalates empty ui-tree to "fail".
        let audit_claim = json!({ "blank_screen": false });
        let rep_contradicted =
            evaluate_ux_check(&empty, Some(&audit_claim), &BTreeMap::new(), None, None).unwrap();
        assert_eq!(rep_contradicted.telemetry_integrity.status, "fail");
        assert_eq!(rep_contradicted.status, "fail");
    }

    #[test]
    fn offline_state_read_wrapper_captures_ui_tree_revision_and_viewport_rev() {
        let dir = std::env::temp_dir().join(format!(
            "axp-assess-offline-rev-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ui_path = dir.join("ui-tree.json");
        fs::write(
            &ui_path,
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "uri": "state://studio/ui-tree",
                    "revision": 42,
                    "value": {
                        "controls": [
                            { "id": "ok-btn", "role": "button", "x": 0, "y": 0, "width": 100, "height": 48 }
                        ]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let audit_path = dir.join("ux-audit.json");
        fs::write(
            &audit_path,
            serde_json::to_string(&json!({
                "viewport_rev": 9,
                "blank_screen": false
            }))
            .unwrap(),
        )
        .unwrap();

        let rep = run_ux_check(&UxCheckOptions {
            endpoint: None,
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: Some(ui_path),
            ux_audit_path: Some(audit_path),
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(rep.status, "pass");
        assert_eq!(rep.session_mode, "offline");
        assert_eq!(rep.session_id, None);
        assert_eq!(rep.ui_tree_revision, Some(42));
        assert_eq!(rep.viewport_rev, Some(9));
    }

    #[test]
    fn cli_state_base_dir_matches_axp_cli_precedence_and_profile_redacts_errors() {
        let b1 = cli_state_base_dir_from_env(
            Some("/custom/axp".into()),
            Some("/xdg/state".into()),
            Some("/home/user".into()),
            #[cfg(windows)]
            Some("C:\\Local".into()),
        )
        .unwrap();
        assert_eq!(b1, PathBuf::from("/custom/axp"));

        #[cfg(unix)]
        {
            let b2 = cli_state_base_dir_from_env(
                None,
                Some("/xdg/state".into()),
                Some("/home/user".into()),
            )
            .unwrap();
            assert_eq!(b2, PathBuf::from("/xdg/state/axp"));

            let b3 = cli_state_base_dir_from_env(None, None, Some("/home/user".into())).unwrap();
            #[cfg(target_os = "macos")]
            assert_eq!(
                b3,
                PathBuf::from("/home/user/Library/Application Support/axp")
            );
            #[cfg(not(target_os = "macos"))]
            assert_eq!(b3, PathBuf::from("/home/user/.local/state/axp"));
        }

        let dir = std::env::temp_dir().join(format!(
            "axp-assess-profile-redact-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("profiles")).unwrap();
        let secret = "super-secret-cap-token-value";
        fs::write(
            dir.join("profiles/bad.json"),
            format!(r#"{{"url": 123, "session_id": "s1", "cap_token": "{secret}"}}"#),
        )
        .unwrap();
        let err = load_cli_profile_from_base(&dir, "bad").unwrap_err();
        assert!(!err.contains(secret), "error leaked cap_token: {err}");
        let traversal = load_cli_profile_from_base(&dir, "../escape").unwrap_err();
        assert!(traversal.contains("profile name"), "{traversal}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_loopback_attached_session_by_id_and_token_file_never_opens_or_closes() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let calls = Arc::new(Mutex::new(
            Vec::<(String, Option<String>, Option<String>)>::new(),
        ));
        let calls_bg = Arc::clone(&calls);
        let expected_token = "attached-secret-tok-99";

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                let mut auth_hdr = None;
                let mut sid_hdr = None;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        let key = k.trim();
                        let val = v.trim().to_string();
                        if key.eq_ignore_ascii_case("content-length") {
                            content_len = val.parse().unwrap_or(0);
                        } else if key.eq_ignore_ascii_case("authorization") {
                            auth_hdr = Some(val);
                        } else if key.eq_ignore_ascii_case("x-axp-session-id") {
                            sid_hdr = Some(val);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                calls_bg
                    .lock()
                    .unwrap()
                    .push((method.to_string(), auth_hdr, sid_hdr));

                let resp = match method {
                    "state.list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "uris": ["state://actor/ui-tree", "state://actor/ux-audit"] }
                    }),
                    "state.read_batch" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "entries": {
                                "state://actor/ui-tree": {
                                    "revision": 17,
                                    "value": {
                                        "controls": [
                                            { "id": "ok-btn", "role": "button", "x": 0, "y": 0, "width": 120, "height": 48 }
                                        ]
                                    }
                                },
                                "state://actor/ux-audit": {
                                    "revision": 17,
                                    "value": {
                                        "viewport_rev": 5,
                                        "blank_screen": false
                                    }
                                }
                            }
                        }
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unexpected {method}") }
                    }),
                };
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });

        let tok_path = std::env::temp_dir().join(format!(
            "axp-assess-cap-tok-{}-{}.txt",
            std::process::id(),
            addr.port()
        ));
        fs::write(&tok_path, format!("{expected_token}\n")).unwrap();

        let rep = run_ux_check(&UxCheckOptions {
            endpoint: Some(format!("http://{addr}")),
            profile: None,
            session_id: Some("actor-sess-7".to_string()),
            cap_token_file: Some(tok_path.clone()),
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .expect("attached check-ux");

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_file(&tok_path);

        let rec = calls.lock().unwrap().clone();
        assert!(!rec.iter().any(|(m, _, _)| m == "session.open"), "{rec:?}");
        assert!(!rec.iter().any(|(m, _, _)| m == "session.close"), "{rec:?}");
        for (_, auth, sid) in &rec {
            assert_eq!(auth.as_deref(), Some("Bearer attached-secret-tok-99"));
            assert_eq!(sid.as_deref(), Some("actor-sess-7"));
        }

        assert_eq!(rep.status, "pass");
        assert_eq!(rep.session_mode, "attached");
        assert_eq!(rep.session_id.as_deref(), Some("actor-sess-7"));
        assert_eq!(rep.ui_tree_revision, Some(17));
        assert_eq!(rep.viewport_rev, Some(5));
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(!serialized.contains(expected_token));
    }

    #[test]
    fn redact_secret_replaces_cap_token_and_redacts_live_rpc_errors() {
        assert_eq!(
            redact_secret("bearer tok-xyz rejected: tok-xyz", Some("tok-xyz")),
            "bearer [REDACTED] rejected: [REDACTED]"
        );
        assert_eq!(redact_secret("unchanged", Some("")), "unchanged");
        assert_eq!(redact_secret("unchanged", None), "unchanged");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let secret = "echoed-secret-token-777";

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": format!("bad token {secret}") }
                });
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });

        let tok_path = std::env::temp_dir().join(format!(
            "axp-assess-redact-err-{}-{}.txt",
            std::process::id(),
            addr.port()
        ));
        fs::write(&tok_path, secret).unwrap();

        let err = run_ux_check(&UxCheckOptions {
            endpoint: Some(format!("http://{addr}")),
            profile: None,
            session_id: Some("s-err".to_string()),
            cap_token_file: Some(tok_path.clone()),
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_file(&tok_path);

        assert!(!err.contains(secret), "error leaked cap_token: {err}");
        assert!(err.contains("[REDACTED]"), "expected [REDACTED] in {err}");
    }

    #[test]
    fn read_regular_secret_file_rejects_symlinks_dirs_and_oversize_files() {
        let dir = std::env::temp_dir().join(format!(
            "axp-assess-secret-file-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let regular = dir.join("tok.txt");
        fs::write(&regular, "valid-tok").unwrap();
        assert_eq!(
            read_regular_secret_file(&regular, 64, "cap token file").unwrap(),
            "valid-tok"
        );

        let dir_err = read_regular_secret_file(&dir, 64, "cap token file").unwrap_err();
        assert!(dir_err.contains("directory"), "{dir_err}");

        let big = dir.join("big.txt");
        fs::write(&big, vec![b'x'; 65]).unwrap();
        let big_err = read_regular_secret_file(&big, 64, "cap token file").unwrap_err();
        assert!(big_err.contains("exceeds limit"), "{big_err}");

        #[cfg(unix)]
        {
            let link = dir.join("tok-link.txt");
            std::os::unix::fs::symlink(&regular, &link).unwrap();
            let link_err = read_regular_secret_file(&link, 64, "cap token file").unwrap_err();
            assert!(link_err.contains("symlink"), "{link_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_when_state_not_found_is_unresolved_and_rpc_error_is_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let uri = req["params"]["uri"].as_str().unwrap_or("");

                let resp = match method {
                    "state.list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "uris": ["state://app/ui-tree"] }
                    }),
                    "state.read_batch" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32001, "message": "batch contains missing URI" }
                    }),
                    "state.read" => match uri {
                        "state://app/ui-tree" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "revision": 3,
                                "value": {
                                    "controls": [
                                        { "id": "ok-btn", "role": "button", "x": 0, "y": 0, "width": 100, "height": 48 }
                                    ]
                                }
                            }
                        }),
                        "state://app/missing" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32001, "message": "NOT_FOUND" }
                        }),
                        "state://app/broken" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "backend timeout for tok-secret-42" }
                        }),
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32001, "message": "NOT_FOUND" }
                        }),
                    },
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unexpected {method}") }
                    }),
                };
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "axp-assess-inv-errors-{}-{}",
            std::process::id(),
            addr.port()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rules_path = dir.join("rules.json");
        fs::write(
            &rules_path,
            serde_json::to_string(&json!({
                "state_invariants": [
                    {
                        "name": "missing_uri_inv",
                        "when_state": { "uri": "state://app/missing", "pointer": "/flag", "equals": true },
                        "require_visible": { "id": "ok-btn" }
                    },
                    {
                        "name": "broken_uri_inv",
                        "when_state": { "uri": "state://app/broken", "pointer": "/flag", "equals": true },
                        "require_visible": { "id": "ok-btn" }
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let tok_path = dir.join("tok.txt");
        fs::write(&tok_path, "tok-secret-42").unwrap();

        let rep = run_ux_check(&UxCheckOptions {
            endpoint: Some(format!("http://{addr}")),
            profile: None,
            session_id: Some("sess-inv".to_string()),
            cap_token_file: Some(tok_path),
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: Some(rules_path),
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .expect("check-ux should return structured report");

        stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(addr);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(rep.status, "fail");
        assert_eq!(rep.user_rules.passed, 0);
        assert_eq!(rep.user_rules.failed, 0);
        assert_eq!(rep.user_rules.inactive, 0);
        assert_eq!(rep.user_rules.unresolved, 1);
        assert_eq!(rep.user_rules.errors, 1);
        assert_eq!(rep.user_rules.invariants.len(), 2);
        assert_eq!(
            rep.user_rules.invariants[0].status,
            StateInvariantStatus::Unresolved
        );
        assert_eq!(
            rep.user_rules.invariants[1].status,
            StateInvariantStatus::Error
        );
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(
            !serialized.contains("tok-secret-42"),
            "report leaked cap_token: {serialized}"
        );
        assert!(serialized.contains("[REDACTED]"), "{serialized}");
    }

    #[test]
    fn empty_or_whitespace_endpoint_is_rejected() {
        let err_alone = run_ux_check(&UxCheckOptions {
            endpoint: Some("   ".to_string()),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: None,
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();
        assert!(err_alone.contains("must not be empty"), "{err_alone}");

        let err_with_offline = run_ux_check(&UxCheckOptions {
            endpoint: Some(String::new()),
            profile: None,
            session_id: None,
            cap_token_file: None,
            cap_token_env: None,
            allow_empty_ui_tree: false,
            ui_tree_path: Some(PathBuf::from("ui.json")),
            ux_audit_path: None,
            state_path: None,
            ui_tree_uri: None,
            ux_audit_uri: None,
            rules_path: None,
            token: None,
            resources: SessionResourceSpec::ResourceFree,
            timeout_secs: 5,
        })
        .unwrap_err();
        assert!(
            err_with_offline.contains("must not be empty"),
            "{err_with_offline}"
        );
    }
}
