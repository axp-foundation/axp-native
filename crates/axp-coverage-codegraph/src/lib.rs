//! `code2graph`-backed parallel static analyzer for AXP Coverage 1.0.
//!
//! Independently discovers:
//! - Action/command enums (`StudioAction`, `Command`, etc.)
//! - HTTP route handlers (`code2graph::EntryPoint::HttpRoute`)
//! - UI direct mutations & UI callbacks bypassing AXP (`state.write().<method>(...)`, `on_*`/`button_*`/`shortcut_*`)
//! - AXP capability registrations, handler bindings, parameter-subset (partial) coverage, and `state://` URIs
//! - Unresolved dynamic dispatch (`dyn Fn` / `dynamic_dispatch` / handler-table lookups)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_coverage::{
    AnalysisMode, AnalyzerInfo, AppInfo, CoverageReport, DiscoveredOperation, EvaluationInput,
    EvidenceConfidence, ExposurePolicy, ManifestSection, SourceLocation, compute_diff,
    evaluate_coverage, load_expected_inventory,
};
use code2graph::{EntryPoint, Language, SymbolKind, extract_path};
use rayon::prelude::*;
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum AnalyzeError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("repository path does not exist: {0}")]
    MissingRoot(PathBuf),
    #[error("failed to parse manifest {path}: {source}")]
    ManifestParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("git diff failed for ref `{git_ref}`: {message}")]
    GitDiff { git_ref: String, message: String },
}

#[derive(Debug, Clone, Default)]
pub struct AnalyzeOptions {
    pub org: Option<String>,
    pub app: Option<String>,
    pub policy_path: Option<String>,
    pub include_internal: bool,
}

const ACTION_ENUM_NAMES: &[&str] = &[
    "StudioAction",
    "Command",
    "Commands",
    "AppAction",
    "UiAction",
    "CliCommand",
    "SubCommand",
    "EditorAction",
];

/// Pure UI-ephemeral or standard collection methods on `state.write()` that are not domain operations.
const IGNORED_STATE_METHODS: &[&str] = &[
    "clone",
    "default",
    "drop",
    "len",
    "is_empty",
    "clear",
    "push",
    "pop",
    "insert",
    "remove",
    "get",
    "get_mut",
    "iter",
    "iter_mut",
    "as_ref",
    "as_mut",
    "unwrap",
    "expect",
    "to_owned",
    "to_string",
    "fmt",
    "eq",
    "ne",
    "borrow",
    "borrow_mut",
    "deref",
    "deref_mut",
    "take",
    "replace",
    "swap",
    "ok_or_else",
    "contains",
    "all",
    "any",
    "new",
    "dispatch_action",
    "dispatch_human_action",
    "dispatch_action_as",
];

#[derive(Debug, Clone)]
struct RawEntryPoint {
    enum_name: String,
    snake_name: String,
    location: SourceLocation,
    is_axp_action_enum: bool,
}

#[derive(Debug, Clone)]
struct DomainFnInfo {
    name: String,
    location: SourceLocation,
    param_count: usize,
}

#[derive(Debug, Clone)]
struct AxpHandlerBinding {
    cap_id: String,
    target_handler: String,
    exposed_param_count: Option<usize>,
    has_schema: bool,
}

#[derive(Debug, Clone)]
struct UiDirectCall {
    target_handler: String,
    location: SourceLocation,
}

#[derive(Debug, Clone)]
struct DynamicDispatchSite {
    id: String,
    module: String,
    location: SourceLocation,
}

#[derive(Debug, Clone)]
struct RawRegistration {
    arg: String,
    location: SourceLocation,
    has_schema: bool,
    target_handler: Option<String>,
}

#[derive(Default)]
struct FileScanResult {
    file_path: String,
    language: Option<&'static str>,
    raw_entries: Vec<RawEntryPoint>,
    annotated_ops: Vec<(String, SourceLocation)>,
    schema_branches: BTreeSet<String>,
    registered_caps: BTreeSet<String>,
    string_consts: Vec<(String, String)>,
    raw_registrations: Vec<RawRegistration>,
    state_uris: BTreeSet<String>,
    ui_action_cap: Option<String>,
    has_studio_action_tagged_schema: bool,
    domain_fns: Vec<DomainFnInfo>,
    axp_bindings: Vec<AxpHandlerBinding>,
    ui_direct_calls: Vec<UiDirectCall>,
    dynamic_sites: Vec<DynamicDispatchSite>,
    fn_callees: Vec<(String, BTreeSet<String>)>,
    fn_cap_refs: Vec<(String, BTreeSet<String>)>,
    enum_arm_callees: Vec<(String, String, String, BTreeSet<String>)>,
    enum_arm_cap_refs: Vec<(String, String, BTreeSet<String>)>,
    module_refs: BTreeSet<String>,
}

/// Analyze a repository on disk using `code2graph` in parallel and produce a schema-valid [`CoverageReport`].
pub fn analyze_repository(
    root: &Path,
    policy: &ExposurePolicy,
    options: &AnalyzeOptions,
) -> Result<CoverageReport, AnalyzeError> {
    if !root.exists() {
        return Err(AnalyzeError::MissingRoot(root.to_path_buf()));
    }

    let app_name = options.app.clone().unwrap_or_else(|| {
        root.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_lowercase()
    });
    let org_name = options
        .org
        .clone()
        .unwrap_or_else(|| "axp-foundation".to_string());

    let mut languages_seen: BTreeSet<String> = BTreeSet::new();
    let mut raw_entries: Vec<RawEntryPoint> = Vec::new();
    let mut annotated_ops: Vec<(String, SourceLocation)> = Vec::new();
    let mut schema_branches: BTreeSet<String> = BTreeSet::new();
    let mut registered_caps: BTreeSet<String> = BTreeSet::new();
    let mut workspace_consts: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut raw_registrations: Vec<RawRegistration> = Vec::new();
    let mut state_uris: BTreeSet<String> = BTreeSet::new();
    let mut ui_action_cap: Option<String> = None;
    let mut has_studio_action_tagged_schema = false;
    let mut domain_fns: BTreeMap<String, DomainFnInfo> = BTreeMap::new();
    let mut domain_fns_by_file: BTreeMap<(String, String), DomainFnInfo> = BTreeMap::new();
    let mut name_to_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut file_module_refs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut axp_bindings: Vec<AxpHandlerBinding> = Vec::new();
    let mut ui_direct_calls: Vec<UiDirectCall> = Vec::new();
    let mut dynamic_sites: Vec<DynamicDispatchSite> = Vec::new();
    let mut fn_graph: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut fn_raw_cap_refs: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    type EnumArmEntry = (String, BTreeSet<String>);
    let mut enum_arm_callees: BTreeMap<(String, String), Vec<EnumArmEntry>> = BTreeMap::new();
    let mut enum_arm_raw_cap_refs: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

    let mut detectors: Vec<String> = Vec::new();

    if policy.coverage.mode != AnalysisMode::Manifest {
        detectors.extend([
            "action_enums".into(),
            "cli_commands".into(),
            "http_routes".into(),
            "tauri_commands".into(),
            "ui_direct_calls".into(),
            "js_ui_hooks".into(),
            "handler_bindings".into(),
            "axp_annotations".into(),
            "schema_branches".into(),
            "state_uris".into(),
            "dynamic_dispatch".into(),
        ]);

        let scan_roots: Vec<PathBuf> = if policy.coverage.source.is_empty() {
            vec![root.to_path_buf()]
        } else {
            policy
                .coverage
                .source
                .iter()
                .map(|s| root.join(s))
                .filter(|p| p.exists())
                .collect()
        };

        let excluded_dir_prefixes: Vec<(String, String)> = policy
            .coverage
            .exclude_paths
            .iter()
            .filter_map(|p| p.strip_suffix("/**"))
            .filter(|p| !p.contains('*') && !p.contains('?'))
            .map(|p| {
                let clean = p.trim_end_matches('/').to_string();
                let with_slash = format!("{clean}/");
                (clean, with_slash)
            })
            .collect();

        let mut candidate_files: Vec<(PathBuf, String)> = Vec::new();
        for scan_root in &scan_roots {
            for entry in WalkDir::new(scan_root)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_string_lossy();
                    if name.starts_with('.') && e.depth() > 0 {
                        return false;
                    }
                    if name == "target" || name == "node_modules" || name == "vendor" {
                        return false;
                    }
                    if e.file_type().is_dir() && e.depth() > 0 {
                        let rel = e
                            .path()
                            .strip_prefix(root)
                            .unwrap_or(e.path())
                            .to_string_lossy()
                            .replace('\\', "/");
                        if excluded_dir_prefixes
                            .iter()
                            .any(|(clean, with_slash)| rel == *clean || rel.starts_with(with_slash))
                        {
                            return false;
                        }
                    }
                    true
                })
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if policy.is_path_excluded(&rel) {
                    continue;
                }
                let is_js_ui =
                    (rel.ends_with(".js") || rel.ends_with(".jsx")) && is_ui_file_path(&rel);
                if !is_js_ui {
                    let Some(lang) = Language::from_path(&rel) else {
                        continue;
                    };
                    if !matches!(
                        lang,
                        Language::Rust | Language::TypeScript | Language::Python
                    ) {
                        continue;
                    }
                }
                candidate_files.push((path.to_path_buf(), rel));
            }
        }

        candidate_files.sort_by(|a, b| a.1.cmp(&b.1));
        let cap_prefix = format!("\"{app_name}.");
        let per_file: Vec<FileScanResult> = candidate_files
            .par_iter()
            .filter_map(|(path, rel)| scan_single_file(path, rel, &app_name, &cap_prefix))
            .collect();

        for res in per_file {
            if let Some(l) = res.language {
                languages_seen.insert(l.to_string());
            }
            raw_entries.extend(res.raw_entries);
            annotated_ops.extend(res.annotated_ops);
            schema_branches.extend(res.schema_branches);
            registered_caps.extend(res.registered_caps);
            for (ident, value) in res.string_consts {
                match workspace_consts.get(&ident) {
                    None => {
                        workspace_consts.insert(ident, Some(value));
                    }
                    Some(Some(existing)) if existing == &value => {}
                    Some(_) => {
                        // Conflicting values across files: mark ambiguous.
                        workspace_consts.insert(ident, None);
                    }
                }
            }
            raw_registrations.extend(res.raw_registrations);
            state_uris.extend(res.state_uris);
            if let Some(cap) = res.ui_action_cap
                && ui_action_cap.as_ref().is_none_or(|cur| cap < *cur)
            {
                ui_action_cap = Some(cap);
            }
            has_studio_action_tagged_schema |= res.has_studio_action_tagged_schema;
            let file_path = res.file_path;
            if !res.module_refs.is_empty() {
                file_module_refs
                    .entry(file_path.clone())
                    .or_default()
                    .extend(res.module_refs);
            }
            for dfn in res.domain_fns {
                name_to_files
                    .entry(dfn.name.clone())
                    .or_default()
                    .insert(file_path.clone());
                domain_fns_by_file
                    .entry((file_path.clone(), dfn.name.clone()))
                    .or_insert_with(|| dfn.clone());
                domain_fns.entry(dfn.name.clone()).or_insert(dfn);
            }
            axp_bindings.extend(res.axp_bindings);
            ui_direct_calls.extend(res.ui_direct_calls);
            dynamic_sites.extend(res.dynamic_sites);
            for (fname, callees) in res.fn_callees {
                fn_graph
                    .entry((file_path.clone(), fname))
                    .or_default()
                    .extend(callees);
            }
            for (fname, tokens) in res.fn_cap_refs {
                fn_raw_cap_refs
                    .entry((file_path.clone(), fname))
                    .or_default()
                    .extend(tokens);
            }
            for (enum_name, variant_snake, arm_file, callees) in res.enum_arm_callees {
                enum_arm_callees
                    .entry((enum_name, variant_snake))
                    .or_default()
                    .push((arm_file, callees));
            }
            for (enum_name, variant_snake, tokens) in res.enum_arm_cap_refs {
                enum_arm_raw_cap_refs
                    .entry((enum_name, variant_snake))
                    .or_default()
                    .extend(tokens);
            }
        }
    }

    let mut resolved_registrations: Vec<(String, SourceLocation, bool, Option<String>)> =
        Vec::new();
    for reg in raw_registrations {
        if let Some(cap_id) = resolve_registration_arg(&reg.arg, &workspace_consts) {
            registered_caps.insert(cap_id.clone());
            resolved_registrations.push((cap_id, reg.location, reg.has_schema, reg.target_handler));
        }
    }
    if !resolved_registrations.is_empty() {
        detectors.push("axp_registrations".into());
    }

    // Resolve raw capability tokens from function bodies against `workspace_consts`
    // and keep only capabilities actually present in `registered_caps`.
    let mut fn_direct_caps: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (fn_key, tokens) in fn_raw_cap_refs {
        let mut resolved = BTreeSet::new();
        for tok in tokens {
            if let Some(cap_id) = resolve_registration_arg(&tok, &workspace_consts)
                && registered_caps.contains(&cap_id)
            {
                resolved.insert(cap_id);
            }
        }
        if !resolved.is_empty() {
            fn_direct_caps.insert(fn_key, resolved);
        }
    }

    let mut callgraph_linked_any = false;

    let ui_cap_name = ui_action_cap.unwrap_or_else(|| format!("{app_name}.ui.action"));

    // Resolve placeholder `ui.action:<variant>` bindings to the discovered `ui_cap_name`
    // and index by target domain handler name for O(1) lookup.
    let mut handler_to_axp: BTreeMap<String, Vec<AxpHandlerBinding>> = BTreeMap::new();
    let mut cap_to_domain_handlers: BTreeMap<String, Vec<SourceLocation>> = BTreeMap::new();
    for mut b in axp_bindings {
        if let Some(action) = b.cap_id.strip_prefix("ui.action:") {
            b.cap_id = format!("{ui_cap_name}:{action}");
        }
        if let Some(dfn) = domain_fns.get(&b.target_handler) {
            cap_to_domain_handlers
                .entry(b.cap_id.clone())
                .or_default()
                .push(dfn.location.clone());
        }
        handler_to_axp
            .entry(b.target_handler.clone())
            .or_default()
            .push(b);
    }

    let mut ops_map: BTreeMap<String, DiscoveredOperation> = BTreeMap::new();
    let mut cap_to_op: BTreeMap<String, String> = BTreeMap::new();

    // 1. Enum-based entry points (`StudioAction`, `Command`, etc.).
    for entry in raw_entries {
        let (module, op_id) =
            derive_op_id(&entry.enum_name, &entry.snake_name, &entry.location.file);

        let (axp_caps, has_schema, is_partial, confidence, domain_handlers) =
            if entry.is_axp_action_enum {
                let in_schema =
                    schema_branches.contains(&entry.snake_name) || has_studio_action_tagged_schema;
                let cap_id = format!("{ui_cap_name}:{}", entry.snake_name);
                if in_schema {
                    (
                        vec![cap_id],
                        true,
                        false,
                        EvidenceConfidence::Confirmed,
                        Vec::new(),
                    )
                } else {
                    (
                        vec![cap_id],
                        false,
                        false,
                        EvidenceConfidence::StructurallyConfirmed,
                        Vec::new(),
                    )
                }
            } else if let Some(bindings) = handler_to_axp.get(&entry.snake_name) {
                let caps: Vec<String> = bindings.iter().map(|b| b.cap_id.clone()).collect();
                let has_sch = bindings.iter().any(|b| b.has_schema);
                let partial = is_binding_partial(&entry.snake_name, bindings, &domain_fns);
                let handlers = domain_fns
                    .get(&entry.snake_name)
                    .map(|d| vec![d.location.clone()])
                    .unwrap_or_default();
                (
                    caps,
                    has_sch,
                    partial,
                    EvidenceConfidence::Confirmed,
                    handlers,
                )
            } else if let Some((cap, has_sch, partial)) = match_capability(
                &entry.snake_name,
                &registered_caps,
                &schema_branches,
                &ui_cap_name,
            ) {
                (
                    vec![cap],
                    has_sch,
                    partial,
                    EvidenceConfidence::StructurallyConfirmed,
                    Vec::new(),
                )
            } else {
                let arm_key = (entry.enum_name.clone(), entry.snake_name.clone());
                let start_arms = enum_arm_callees.get(&arm_key);
                let mut inline_caps = BTreeSet::new();
                if let Some(raw_tokens) = enum_arm_raw_cap_refs.get(&arm_key) {
                    for tok in raw_tokens {
                        if let Some(cap_id) = resolve_registration_arg(tok, &workspace_consts)
                            && registered_caps.contains(&cap_id)
                        {
                            inline_caps.insert(cap_id);
                        }
                    }
                }
                if start_arms.is_some() || !inline_caps.is_empty() {
                    let empty: [(String, BTreeSet<String>); 0] = [];
                    let (caps, handlers) = trace_reachable_caps(
                        start_arms.map_or(&empty[..], Vec::as_slice),
                        &inline_caps,
                        &fn_graph,
                        &fn_direct_caps,
                        &domain_fns_by_file,
                        &name_to_files,
                        &file_module_refs,
                    );
                    if !caps.is_empty() {
                        callgraph_linked_any = true;
                        (
                            caps,
                            true,
                            false,
                            EvidenceConfidence::StructurallyConfirmed,
                            handlers,
                        )
                    } else {
                        (
                            Vec::new(),
                            false,
                            false,
                            EvidenceConfidence::Candidate,
                            Vec::new(),
                        )
                    }
                } else {
                    (
                        Vec::new(),
                        false,
                        false,
                        EvidenceConfidence::Candidate,
                        Vec::new(),
                    )
                }
            };

        upsert_op(
            &mut ops_map,
            &mut cap_to_op,
            op_id,
            module,
            entry.location,
            domain_handlers,
            axp_caps,
            has_schema,
            is_partial,
            confidence,
        );
    }

    if callgraph_linked_any {
        detectors.push("callgraph_capability_links".into());
    }

    // 2. Independent UI direct calls (deduplicated by domain handler in O(1)!).
    for call in ui_direct_calls {
        let handler = &call.target_handler;
        let domain_loc = domain_fns.get(handler).map(|d| d.location.clone());

        if let Some(bindings) = handler_to_axp.get(handler) {
            let caps: Vec<String> = bindings.iter().map(|b| b.cap_id.clone()).collect();
            let has_sch = bindings.iter().any(|b| b.has_schema);
            let partial = is_binding_partial(handler, bindings, &domain_fns);

            if let Some(existing_id) = caps.iter().find_map(|c| cap_to_op.get(c)).cloned()
                && let Some(existing) = ops_map.get_mut(&existing_id)
            {
                if !existing.app_entry_points.contains(&call.location) {
                    existing.app_entry_points.push(call.location);
                }
                if let Some(dloc) = domain_loc
                    && !existing.domain_handlers.contains(&dloc)
                {
                    existing.domain_handlers.push(dloc);
                }
                existing.is_partial |= partial;
                continue;
            }

            let (module, op_id) = derive_op_id("UiDirect", handler, &call.location.file);
            upsert_op(
                &mut ops_map,
                &mut cap_to_op,
                op_id,
                module,
                call.location,
                domain_loc.into_iter().collect(),
                caps,
                has_sch,
                partial,
                EvidenceConfidence::Confirmed,
            );
        } else if let Some((cap, has_sch, partial)) =
            match_capability(handler, &registered_caps, &schema_branches, &ui_cap_name)
        {
            let module = if call.location.symbol.starts_with("#[tauri::command]") {
                "tauri"
            } else {
                "ui"
            };
            let op_id = format!("{module}.{handler}");
            upsert_op(
                &mut ops_map,
                &mut cap_to_op,
                op_id,
                module.to_string(),
                call.location,
                domain_loc.into_iter().collect(),
                vec![cap],
                has_sch,
                partial,
                EvidenceConfidence::StructurallyConfirmed,
            );
        } else {
            let module = if call.location.symbol.starts_with("#[tauri::command]") {
                "tauri"
            } else {
                "ui"
            };
            let op_id = format!("{module}.{handler}");
            upsert_op(
                &mut ops_map,
                &mut cap_to_op,
                op_id,
                module.to_string(),
                call.location,
                domain_loc.into_iter().collect(),
                Vec::new(),
                false,
                false,
                EvidenceConfidence::Candidate,
            );
        }
    }

    // 3. Explicit `#[axp_operation("...")]` annotations and HTTP routes.
    for (op_id, loc) in annotated_ops {
        let module = op_id.split('.').next().unwrap_or("app").to_string();
        upsert_op(
            &mut ops_map,
            &mut cap_to_op,
            op_id,
            module,
            loc,
            Vec::new(),
            Vec::new(),
            false,
            false,
            EvidenceConfidence::Candidate,
        );
    }

    // 4. Unresolved dynamic dispatch sites -> Unknown.
    for dyn_site in dynamic_sites {
        ops_map
            .entry(dyn_site.id.clone())
            .or_insert_with(|| DiscoveredOperation {
                id: dyn_site.id,
                module: dyn_site.module,
                app_entry_points: vec![dyn_site.location],
                domain_handlers: Vec::new(),
                axp_capabilities: Vec::new(),
                has_schema: false,
                is_partial: false,
                confidence: EvidenceConfidence::UnresolvedDynamic,
                manifest_policy: None,
            });
    }

    // 4b. Directly registered AXP capabilities not already present by `op.id`.
    // Per COVERAGE.md §3/§5 and ANAS §12.2, a bare capability registration without a
    // resolved domain handler link MUST NOT receive `StructurallyConfirmed` credit.
    let app_dot_prefix = format!("{app_name}.");
    for (cap_id, loc, has_schema, target_handler) in resolved_registrations {
        let module = module_from_cap_id(&cap_id, &app_dot_prefix);
        let mut resolved_handlers = cap_to_domain_handlers
            .get(&cap_id)
            .cloned()
            .unwrap_or_default();
        if resolved_handlers.is_empty()
            && let Some(handler_name) = target_handler.as_deref()
            && let Some(dfn) = domain_fns.get(handler_name)
        {
            resolved_handlers.push(dfn.location.clone());
        }
        let confidence = if resolved_handlers.is_empty() {
            EvidenceConfidence::Candidate
        } else {
            EvidenceConfidence::StructurallyConfirmed
        };
        ops_map
            .entry(cap_id.clone())
            .or_insert_with(|| DiscoveredOperation {
                id: cap_id.clone(),
                module,
                app_entry_points: vec![loc],
                domain_handlers: resolved_handlers,
                axp_capabilities: vec![cap_id],
                has_schema,
                is_partial: false,
                confidence,
                manifest_policy: None,
            });
    }

    // 5. External `manifest_path` + inline `manifest` operations.
    let mut manifests: Vec<(String, ManifestSection)> = Vec::new();
    if let Some(mp) = &policy.coverage.manifest_path {
        detectors.push("manifest_file".into());
        let resolved = resolve_manifest_path(root, options.policy_path.as_deref(), mp);
        let raw = fs::read_to_string(&resolved).map_err(|source| AnalyzeError::Io {
            path: resolved.clone(),
            source,
        })?;
        let parsed: ManifestSection =
            serde_json::from_str(&raw).map_err(|source| AnalyzeError::ManifestParse {
                path: resolved.clone(),
                source,
            })?;
        manifests.push((mp.clone(), parsed));
    }
    if let Some(inline) = &policy.manifest {
        detectors.push("inline_manifest".into());
        let src = options
            .policy_path
            .clone()
            .unwrap_or_else(|| "axp.toml".into());
        manifests.push((src, inline.clone()));
    }

    for (manifest_src, manifest) in manifests {
        for mop in manifest.operations {
            let fallback = Some((mop.exposure, mop.reason.clone()));
            ops_map
                .entry(mop.id.clone())
                .and_modify(|existing| {
                    for c in &mop.axp {
                        if !existing.axp_capabilities.contains(c) {
                            existing.axp_capabilities.push(c.clone());
                        }
                    }
                    if existing.manifest_policy.is_none() {
                        existing.manifest_policy = fallback.clone();
                    }
                })
                .or_insert_with(|| DiscoveredOperation {
                    id: mop.id.clone(),
                    module: mop.module.clone(),
                    app_entry_points: vec![SourceLocation {
                        symbol: mop.handler.clone(),
                        file: manifest_src.clone(),
                        line: 1,
                    }],
                    domain_handlers: vec![SourceLocation {
                        symbol: mop.handler,
                        file: manifest_src.clone(),
                        line: 1,
                    }],
                    axp_capabilities: mop.axp,
                    has_schema: false,
                    is_partial: false,
                    confidence: EvidenceConfidence::Declared,
                    manifest_policy: fallback,
                });
        }
    }

    let mut expected_operations = Vec::new();
    let expected_inventory_path = policy.coverage.expected_inventory.clone();
    if let Some(inv_path) = &expected_inventory_path {
        let resolved = resolve_manifest_path(root, options.policy_path.as_deref(), inv_path);
        expected_operations =
            load_expected_inventory(&resolved).map_err(|msg| AnalyzeError::Io {
                path: resolved,
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg),
            })?;
        detectors.push("expected_inventory".into());
    }

    let (commit_sha, dirty) = read_git_status(root);
    let state_count = state_uris.len() as u64;

    let input = EvaluationInput {
        app: AppInfo {
            org: org_name,
            name: app_name,
            commit_sha,
            dirty,
            version: None,
        },
        analyzer: AnalyzerInfo {
            name: "axp-coverage-codegraph".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            mode: policy.coverage.mode,
            incremental: false,
            fail_on_policy_violation: policy.coverage.fail_on_policy_violation,
            languages: languages_seen.into_iter().collect(),
            detectors,
        },
        policy_path: options.policy_path.clone(),
        generated_at: utc_now_rfc3339(),
        operations: ops_map.into_values().collect(),
        reachable_symbols: None,
        state_counts: (state_count, state_count),
        include_internal: options.include_internal,
        diff: None,
        expected_operations,
        expected_inventory_path,
    };

    Ok(evaluate_coverage(input, policy))
}

/// Analyze `root` and attach a [`axp_coverage::DiffSummary`] computed against `base_ref`
/// using a temporary detached `git worktree` (always cleaned up on return).
struct WorktreeGuard {
    root: PathBuf,
    tmp_dir: PathBuf,
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        let _ = ProcessCommand::new("git")
            .args(["worktree", "remove", "--force"])
            .arg(&self.tmp_dir)
            .current_dir(&self.root)
            .output();
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

pub fn analyze_repository_with_diff(
    root: &Path,
    base_ref: &str,
    policy: &ExposurePolicy,
    options: &AnalyzeOptions,
) -> Result<CoverageReport, AnalyzeError> {
    if base_ref.is_empty() || base_ref.starts_with('-') {
        return Err(AnalyzeError::GitDiff {
            git_ref: base_ref.to_string(),
            message: "base_ref must be a non-empty Git ref not starting with `-`".into(),
        });
    }
    let mut current = analyze_repository(root, policy, options)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("axp-cov-diff-{}-{ts}", std::process::id()));

    let out = ProcessCommand::new("git")
        .args(["worktree", "add", "--detach", "--quiet", "--"])
        .arg(&tmp_dir)
        .arg(base_ref)
        .current_dir(root)
        .output()
        .map_err(|e| AnalyzeError::GitDiff {
            git_ref: base_ref.to_string(),
            message: e.to_string(),
        })?;

    if !out.status.success() {
        return Err(AnalyzeError::GitDiff {
            git_ref: base_ref.to_string(),
            message: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    let _guard = WorktreeGuard {
        root: root.to_path_buf(),
        tmp_dir: tmp_dir.clone(),
    };

    let mut base_opts = options.clone();
    if base_opts.app.is_none() {
        base_opts.app = Some(current.app.name.clone());
    }
    let base = analyze_repository(&tmp_dir, policy, &base_opts)?;
    let diff = compute_diff(base_ref, &base, &current);
    if policy.coverage.fail_on_regression {
        let raw_neg = diff.raw_coverage_delta_pct.is_some_and(|d| d < 0.0);
        let int_neg = diff.intended_coverage_delta_pct.is_some_and(|d| d < 0.0);
        if raw_neg || int_neg || diff.removed_mappings > 0 || !diff.new_uncovered.is_empty() {
            current.passed = false;
        }
    }
    current.diff = Some(diff);
    Ok(current)
}

#[allow(clippy::too_many_arguments)]
fn upsert_op(
    ops_map: &mut BTreeMap<String, DiscoveredOperation>,
    cap_to_op: &mut BTreeMap<String, String>,
    op_id: String,
    module: String,
    entry_loc: SourceLocation,
    domain_handlers: Vec<SourceLocation>,
    axp_caps: Vec<String>,
    has_schema: bool,
    is_partial: bool,
    confidence: EvidenceConfidence,
) {
    for c in &axp_caps {
        cap_to_op.entry(c.clone()).or_insert_with(|| op_id.clone());
    }
    ops_map
        .entry(op_id.clone())
        .and_modify(|existing| {
            if !existing.app_entry_points.contains(&entry_loc) {
                existing.app_entry_points.push(entry_loc.clone());
            }
            for h in &domain_handlers {
                if !existing.domain_handlers.contains(h) {
                    existing.domain_handlers.push(h.clone());
                }
            }
            for c in &axp_caps {
                if !existing.axp_capabilities.contains(c) {
                    existing.axp_capabilities.push(c.clone());
                }
            }
            existing.has_schema |= has_schema;
            existing.is_partial |= is_partial;
            if confidence_rank(confidence) > confidence_rank(existing.confidence) {
                existing.confidence = confidence;
            }
        })
        .or_insert_with(|| DiscoveredOperation {
            id: op_id,
            module,
            app_entry_points: vec![entry_loc],
            domain_handlers,
            axp_capabilities: axp_caps,
            has_schema,
            is_partial,
            confidence,
            manifest_policy: None,
        });
}

fn is_binding_partial(
    handler: &str,
    bindings: &[AxpHandlerBinding],
    domain_fns: &BTreeMap<String, DomainFnInfo>,
) -> bool {
    let Some(dfn) = domain_fns.get(handler) else {
        return false;
    };
    if dfn.param_count < 2 {
        return false;
    }
    bindings.iter().all(|b| {
        b.exposed_param_count
            .is_some_and(|exp| exp < dfn.param_count)
    })
}

fn is_ui_file_path(rel: &str) -> bool {
    rel.contains("components/")
        || rel.contains("/ui/")
        || rel.starts_with("ui/")
        || rel.contains("/views/")
        || rel.contains("/panels/")
        || rel.contains("/editor/")
        || rel.ends_with("ui.rs")
}

fn scan_single_file(
    path: &Path,
    rel: &str,
    app_name: &str,
    cap_prefix: &str,
) -> Option<FileScanResult> {
    let src = fs::read_to_string(path).ok()?;

    // Handle plain JS/JSX UI panel files (not parsed by Rust/TS/Python tree-sitter features).
    if (rel.ends_with(".js") || rel.ends_with(".jsx")) && is_ui_file_path(rel) {
        let mut res = FileScanResult {
            language: Some("javascript"),
            ..Default::default()
        };
        scan_js_ui_hooks(&src, rel, &mut res.ui_direct_calls);
        return Some(res);
    }

    let lang = Language::from_path(rel)?;
    let facts = extract_path(rel, &src).ok()?;

    let mut res = FileScanResult {
        file_path: rel.to_string(),
        language: Some(lang_name(lang)),
        module_refs: if lang == Language::Rust {
            extract_module_refs(&src)
        } else {
            BTreeSet::new()
        },
        ..Default::default()
    };

    // Content-based AXP detection so files like `dev_server.rs` are never skipped.
    let is_axp_file = rel.contains("axp")
        || rel.contains("capability")
        || src.contains("axp_server")
        || src.contains("axp_core")
        || src.contains("CapabilitySpec")
        || src.contains("axp.index")
        || (src.contains("input_schema") && src.contains(cap_prefix));
    let is_ui_path = is_ui_file_path(rel);

    let action_enums: Vec<(&str, usize, usize)> = facts
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Enum && ACTION_ENUM_NAMES.contains(&s.name.as_str()))
        .map(|s| (s.name.as_str(), s.span.start, s.span.end))
        .collect();

    let lines: Vec<&str> = src.lines().collect();

    // Check if `enum StudioAction` is directly decorated with `#[serde(tag = "action"...)]`.
    for &(ename, _, _) in &action_enums {
        if ename == "StudioAction"
            && let Some(esym) = facts
                .symbols
                .iter()
                .find(|s| s.kind == SymbolKind::Enum && s.name == "StudioAction")
            && leading_item_attributes(&lines, esym.line)
                .iter()
                .any(|a| a.contains("serde(") && a.contains("tag = \"action\""))
        {
            res.has_studio_action_tagged_schema = true;
        }
    }

    for sym in &facts.symbols {
        if sym.kind == SymbolKind::Variant {
            for &(ename, estart, eend) in &action_enums {
                if sym.span.start >= estart && sym.span.end <= eend {
                    res.raw_entries.push(RawEntryPoint {
                        enum_name: ename.to_string(),
                        snake_name: pascal_to_snake(&sym.name),
                        location: SourceLocation {
                            symbol: format!("{ename}::{}", sym.name),
                            file: rel.to_string(),
                            line: sym.line,
                        },
                        // Only `StudioAction` is an AXP action union; never promote unrelated `Command` enums.
                        is_axp_action_enum: ename == "StudioAction",
                    });
                }
            }
        }

        if matches!(sym.kind, SymbolKind::Function | SymbolKind::Method) {
            let param_count = count_non_self_params(&sym.signature);
            let loc = SourceLocation {
                symbol: sym.name.clone(),
                file: rel.to_string(),
                line: sym.line,
            };
            res.domain_fns.push(DomainFnInfo {
                name: sym.name.clone(),
                location: loc.clone(),
                param_count,
            });

            let body = src.get(sym.span.start..sym.span.end).unwrap_or("");

            let called: BTreeSet<String> = extract_called_identifiers(body)
                .into_iter()
                .filter(|c| c != &sym.name && !IGNORED_STATE_METHODS.contains(&c.as_str()))
                .collect();
            if !called.is_empty() {
                res.fn_callees.push((sym.name.clone(), called.clone()));
            }
            let cap_tokens = extract_capability_tokens(body);
            if !cap_tokens.is_empty() {
                res.fn_cap_refs.push((sym.name.clone(), cap_tokens));
            }

            // Detect AXP handler wrapper functions via explicit `#[axp_capability("...")]` attribute.
            if let Some(cap_id) = detect_axp_wrapper_cap(&lines, sym.line) {
                let called = extract_called_identifiers(body);
                for callee in called {
                    if callee != sym.name && !IGNORED_STATE_METHODS.contains(&callee.as_str()) {
                        res.axp_bindings.push(AxpHandlerBinding {
                            cap_id: cap_id.clone(),
                            target_handler: callee,
                            exposed_param_count: Some(param_count),
                            has_schema: true,
                        });
                    }
                }
            }

            // Detect Tauri desktop backend commands (`#[tauri::command]`).
            if is_tauri_command(&lines, sym.line) {
                res.ui_direct_calls.push(UiDirectCall {
                    target_handler: sym.name.clone(),
                    location: SourceLocation {
                        symbol: format!("#[tauri::command] {}", sym.name),
                        file: rel.to_string(),
                        line: sym.line,
                    },
                });
            }

            // Detect UI callback functions (`on_*`, `button_*`, `shortcut_*`, `menu_*`, `toolbar_*`)
            // inside UI files directly calling domain handlers without going through AXP dispatch.
            if is_ui_path
                && is_ui_callback_fn(&sym.name)
                && !body.contains("dispatch_action")
                && !body.contains("dispatch_human_action")
                && !body.contains("StudioAction::")
            {
                for callee in extract_called_identifiers(body) {
                    if callee != sym.name && !IGNORED_STATE_METHODS.contains(&callee.as_str()) {
                        res.ui_direct_calls.push(UiDirectCall {
                            target_handler: callee,
                            location: loc.clone(),
                        });
                    }
                }
            }

            // Detect unresolved dynamic dispatch inside dispatch/handler functions.
            if (sym.name.contains("dispatch") || sym.name.contains("invoke"))
                && (body.contains("dyn Fn")
                    || body.contains("Box<dyn")
                    || body.contains("dynamic_handlers")
                    || body.contains("handler_table.get("))
            {
                let module = module_from_path(rel);
                res.dynamic_sites.push(DynamicDispatchSite {
                    id: format!("{module}.{}", pascal_to_snake(&sym.name)),
                    module,
                    location: loc,
                });
            }
        }

        for ep in &sym.entry_points {
            if let EntryPoint::HttpRoute(marker) = ep {
                let module = module_from_path(rel);
                let op_id = format!("{module}.{}", pascal_to_snake(&sym.name));
                res.annotated_ops.push((
                    op_id,
                    SourceLocation {
                        symbol: format!("{marker}:{}", sym.name),
                        file: rel.to_string(),
                        line: sym.line,
                    },
                ));
            }
        }
    }

    // Scan `StudioAction::Variant => { ... self.<handler>(...) }` dispatch arms so we know
    // which domain methods are already covered by `StudioAction`!
    if src.contains("StudioAction::") {
        scan_studio_action_dispatch_bindings(&src, &mut res.axp_bindings);
    }

    // Scan non-`StudioAction` action enum match arms for callgraph-backed capability tracing.
    if lang == Language::Rust && src.contains("::") {
        scan_action_enum_arms(
            rel,
            &src,
            &mut res.enum_arm_callees,
            &mut res.enum_arm_cap_refs,
        );
    }

    // Scan UI files for direct `state.write().<method>(...)` calls or TS/JS UI hooks bypassing AXP.
    if is_ui_path {
        scan_ui_state_write_calls(&src, rel, &mut res.ui_direct_calls);
        if lang == Language::TypeScript {
            scan_js_ui_hooks(&src, rel, &mut res.ui_direct_calls);
        }
    }

    scan_axp_annotations(&src, rel, &mut res.annotated_ops);
    if lang == Language::Rust {
        scan_rust_string_consts(&src, &mut res.string_consts);
        scan_rust_registrations(&src, rel, &mut res.raw_registrations);
    }
    if is_axp_file {
        scan_schema_branches(&src, &mut res.schema_branches);
        scan_capability_names(
            &src,
            cap_prefix,
            &mut res.registered_caps,
            &mut res.ui_action_cap,
        );
        scan_state_uris(&src, app_name, &mut res.state_uris);
    }
    Some(res)
}

/// Walk upward line-by-line from a 1-based item line, collecting contiguous `#[...]` attributes
/// (skipping `///` doc comments and stopping immediately at code, braces, semicolons, or blank lines).
/// Completely immune to UTF-8 slicing bugs, long doc comments, and attribute bleed from prior items.
fn leading_item_attributes<'a>(lines: &[&'a str], item_line_1based: u32) -> Vec<&'a str> {
    let mut attrs = Vec::new();
    let mut idx = item_line_1based.saturating_sub(2) as isize;
    while idx >= 0 {
        let trimmed = lines.get(idx as usize).copied().unwrap_or("").trim();
        if trimmed.starts_with("#[") {
            attrs.push(trimmed);
            idx -= 1;
        } else if trimmed.starts_with("///") || trimmed.starts_with("//!") {
            idx -= 1;
        } else {
            break;
        }
    }
    attrs
}

fn is_tauri_command(lines: &[&str], item_line: u32) -> bool {
    leading_item_attributes(lines, item_line)
        .iter()
        .any(|a| a.starts_with("#[tauri::command"))
}

fn scan_js_ui_hooks(src: &str, rel: &str, out: &mut Vec<UiDirectCall>) {
    // Support both single-line and multi-line `onclick`/`onClick` handlers via brace-depth tracking.
    let needles = ["this.hooks.", "this.handlers.", "hooks."];
    let mut in_handler = false;
    let mut brace_depth: i32 = 0;

    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let starts_handler = line.contains("onclick") || line.contains("onClick");
        if starts_handler {
            in_handler = true;
            brace_depth = 0;
        }
        if !in_handler {
            continue;
        }

        let mut seen_on_line: BTreeSet<String> = BTreeSet::new();
        for needle in needles {
            let mut rest = line;
            while let Some(pos) = rest.find(needle) {
                // Skip `hooks.` match when preceded by `this.` (already handled by `this.hooks.`).
                if needle == "hooks." && rest[..pos].ends_with("this.") {
                    rest = &rest[pos + needle.len()..];
                    continue;
                }
                rest = &rest[pos + needle.len()..];
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                let raw_name = &rest[..end];
                let after = &rest[end..];
                if !raw_name.is_empty() && (after.starts_with('(') || after.starts_with("?.(")) {
                    let snake = pascal_to_snake(raw_name);
                    if !IGNORED_STATE_METHODS.contains(&snake.as_str())
                        && seen_on_line.insert(snake.clone())
                    {
                        out.push(UiDirectCall {
                            target_handler: snake,
                            location: SourceLocation {
                                symbol: format!("{needle}{raw_name}"),
                                file: rel.to_string(),
                                line: (idx + 1) as u32,
                            },
                        });
                    }
                }
                rest = &rest[end..];
            }
        }

        for b in line.bytes() {
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth -= 1;
            }
        }
        if brace_depth <= 0 && (!starts_handler || !line.contains('{')) {
            in_handler = false;
            brace_depth = 0;
        }
    }
}

fn is_ui_callback_fn(name: &str) -> bool {
    name.starts_with("on_")
        || name.starts_with("button_")
        || name.starts_with("shortcut_")
        || name.starts_with("menu_")
        || name.starts_with("toolbar_")
}

fn detect_axp_wrapper_cap(lines: &[&str], item_line: u32) -> Option<String> {
    let needle = "axp_capability(\"";
    for attr in leading_item_attributes(lines, item_line) {
        if let Some(pos) = attr.find(needle) {
            let after = &attr[pos + needle.len()..];
            if let Some(end) = after.find('"') {
                let cap = after[..end].trim();
                if !cap.is_empty() {
                    return Some(cap.to_string());
                }
            }
        }
    }
    None
}

fn count_non_self_params(signature: &str) -> usize {
    let Some(open) = signature.find('(') else {
        return 0;
    };
    let Some(close) = signature[open + 1..].find(')') else {
        return 0;
    };
    let inner = signature[open + 1..open + 1 + close].trim();
    if inner.is_empty() {
        return 0;
    }
    inner
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && !matches!(*p, "self" | "&self" | "&mut self" | "mut self"))
        .count()
}

const CALLGRAPH_MAX_DEPTH: usize = 6;

fn file_module_stem(rel_path: &str) -> String {
    let p = Path::new(rel_path);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(stem, "mod" | "lib" | "main" | "index")
        && let Some(parent) = p
            .parent()
            .and_then(|d| d.file_name())
            .and_then(|s| s.to_str())
        && !matches!(parent, "src" | "")
    {
        return parent.to_string();
    }
    stem.to_string()
}

fn extract_module_refs(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let clean = strip_line_comments(src);
    let is_skip = |s: &str| matches!(s, "crate" | "self" | "super" | "std" | "core" | "alloc");

    // 1. Capture lowercase module/path segments before `::` across imports and qualified calls.
    let mut rest = clean.as_str();
    while let Some(pos) = rest.find("::") {
        let before = &rest[..pos];
        let start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let seg = &before[start..];
        if !seg.is_empty() && seg.starts_with(|c: char| c.is_ascii_lowercase()) && !is_skip(seg) {
            out.insert(seg.to_string());
        }
        rest = &rest[pos + 2..];
    }

    // 2. Also capture direct `use ...;` items that may be module names (e.g. `use crate::foo;`).
    for line in clean.lines() {
        let trimmed = line.trim();
        if let Some(after_use) = trimmed.strip_prefix("use ") {
            let stmt = after_use.split(';').next().unwrap_or(after_use);
            for part in stmt.split([',', '{', '}']) {
                let path = part.trim();
                if let Some(last) = path.rsplit("::").next() {
                    let seg = last.split(" as ").next().unwrap_or(last).trim();
                    if !seg.is_empty()
                        && seg.starts_with(|c: char| c.is_ascii_lowercase())
                        && seg
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        && !is_skip(seg)
                    {
                        out.insert(seg.to_string());
                    }
                }
            }
        }
    }

    out
}

fn resolve_callee_nodes(
    caller_file: &str,
    callee_name: &str,
    domain_fns_by_file: &BTreeMap<(String, String), DomainFnInfo>,
    name_to_files: &BTreeMap<String, BTreeSet<String>>,
    file_module_refs: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<(String, String)> {
    let same_file = (caller_file.to_string(), callee_name.to_string());
    if domain_fns_by_file.contains_key(&same_file) {
        return vec![same_file];
    }

    let Some(candidates) = name_to_files.get(callee_name) else {
        return Vec::new();
    };
    if candidates.len() == 1 {
        let only_file = candidates.iter().next().expect("non-empty candidates");
        return vec![(only_file.clone(), callee_name.to_string())];
    }

    let Some(refs) = file_module_refs.get(caller_file) else {
        return Vec::new();
    };
    candidates
        .iter()
        .filter(|cand_file| refs.contains(&file_module_stem(cand_file)))
        .map(|cand_file| (cand_file.clone(), callee_name.to_string()))
        .collect()
}

fn trace_reachable_caps(
    start_arms: &[(String, BTreeSet<String>)],
    inline_caps: &BTreeSet<String>,
    fn_graph: &BTreeMap<(String, String), BTreeSet<String>>,
    fn_direct_caps: &BTreeMap<(String, String), BTreeSet<String>>,
    domain_fns_by_file: &BTreeMap<(String, String), DomainFnInfo>,
    name_to_files: &BTreeMap<String, BTreeSet<String>>,
    file_module_refs: &BTreeMap<String, BTreeSet<String>>,
) -> (Vec<String>, Vec<SourceLocation>) {
    let mut found_caps: BTreeSet<String> = inline_caps.clone();
    let mut handler_locs: Vec<SourceLocation> = Vec::new();
    let mut seen_loc_keys: BTreeSet<(String, u32, String)> = BTreeSet::new();
    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
    let mut queue: VecDeque<((String, String), usize)> = VecDeque::new();

    for (arm_file, callees) in start_arms {
        for callee in callees {
            for node in resolve_callee_nodes(
                arm_file,
                callee,
                domain_fns_by_file,
                name_to_files,
                file_module_refs,
            ) {
                if visited.insert(node.clone()) {
                    queue.push_back((node, 1));
                }
            }
        }
    }

    while let Some((node, depth)) = queue.pop_front() {
        if let Some(caps) = fn_direct_caps.get(&node)
            && !caps.is_empty()
        {
            found_caps.extend(caps.iter().cloned());
            if let Some(dfn) = domain_fns_by_file.get(&node) {
                let key = (
                    dfn.location.file.clone(),
                    dfn.location.line,
                    dfn.location.symbol.clone(),
                );
                if seen_loc_keys.insert(key) {
                    handler_locs.push(dfn.location.clone());
                }
            }
        }
        if depth >= CALLGRAPH_MAX_DEPTH {
            continue;
        }
        if let Some(next_callees) = fn_graph.get(&node) {
            for next in next_callees {
                for next_node in resolve_callee_nodes(
                    &node.0,
                    next,
                    domain_fns_by_file,
                    name_to_files,
                    file_module_refs,
                ) {
                    if visited.insert(next_node.clone()) {
                        queue.push_back((next_node, depth + 1));
                    }
                }
            }
        }
    }

    if !found_caps.is_empty() && handler_locs.is_empty() {
        for (arm_file, callees) in start_arms {
            for callee in callees {
                for node in resolve_callee_nodes(
                    arm_file,
                    callee,
                    domain_fns_by_file,
                    name_to_files,
                    file_module_refs,
                ) {
                    if let Some(dfn) = domain_fns_by_file.get(&node) {
                        let key = (
                            dfn.location.file.clone(),
                            dfn.location.line,
                            dfn.location.symbol.clone(),
                        );
                        if seen_loc_keys.insert(key) {
                            handler_locs.push(dfn.location.clone());
                        }
                    }
                }
            }
        }
    }

    (found_caps.into_iter().collect(), handler_locs)
}

fn strip_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_str = false;
        let mut cut = bytes.len();
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                cut = i;
                break;
            }
            if b == b'"' {
                in_str = true;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn is_upper_snake_const(ident: &str) -> bool {
    if ident.len() < 3 {
        return false;
    }
    let bytes = ident.as_bytes();
    if !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn parse_cap_token(s: &str) -> Option<String> {
    let trimmed = s.trim_start().trim_start_matches('&').trim_start();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let inner = &rest[..end];
        return is_valid_cap_id(inner).then(|| format!("\"{inner}\""));
    }
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    let raw = &trimmed[..end];
    let ident = raw.rsplit("::").next()?;
    is_upper_snake_const(ident).then(|| ident.to_string())
}

fn is_capability_dispatch_fn(ident: &str) -> bool {
    matches!(
        ident,
        "dispatch_capability" | "invoke_capability" | "call_capability"
    ) || (ident.starts_with("dispatch_") && ident.ends_with("_capability"))
}

fn extract_capability_tokens(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let clean = strip_line_comments(body);
    let bytes = clean.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        // JSON `"capability": TOKEN`
        if b == b'"' {
            if let Some(after_key) = clean[i..].strip_prefix("\"capability\"") {
                let after_ws = after_key.trim_start();
                if let Some(after_colon) = after_ws.strip_prefix(':')
                    && let Some(tok) = parse_cap_token(after_colon)
                {
                    out.insert(tok);
                }
            }
            in_str = true;
            i += 1;
            continue;
        }

        // `.call(TOKEN, ...)`
        if b == b'.'
            && let Some(after_call) = clean[i..].strip_prefix(".call")
        {
            let after_ws = after_call.trim_start();
            if let Some(after_paren) = after_ws.strip_prefix('(')
                && let Some(tok) = parse_cap_token(after_paren)
            {
                out.insert(tok);
            }
            i += ".call".len();
            continue;
        }

        // `dispatch_capability(...)`, `dispatch_*_capability(...)`, `invoke_capability(...)`, `call_capability(...)`
        if b.is_ascii_lowercase()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let ident = &clean[i..end];
            if is_capability_dispatch_fn(ident) {
                let after_ident = &clean[end..];
                let ws_len = after_ident.len() - after_ident.trim_start().len();
                let open_pos = end + ws_len;
                if bytes.get(open_pos) == Some(&b'(') {
                    let mut j = open_pos + 1;
                    let mut depth = 1i32;
                    let mut arg_in_str = false;
                    let mut at_arg_start = true;
                    while j < bytes.len() && depth > 0 {
                        let cb = bytes[j];
                        if arg_in_str {
                            if cb == b'\\' {
                                j += 2;
                                continue;
                            }
                            if cb == b'"' {
                                arg_in_str = false;
                            }
                            j += 1;
                            continue;
                        }
                        if depth == 1 && at_arg_start && !cb.is_ascii_whitespace() {
                            if let Some(tok) = parse_cap_token(&clean[j..]) {
                                out.insert(tok);
                            }
                            at_arg_start = false;
                        }
                        if cb == b'"' {
                            arg_in_str = true;
                        } else if cb == b'(' {
                            depth += 1;
                        } else if cb == b')' {
                            depth -= 1;
                        } else if cb == b',' && depth == 1 {
                            at_arg_start = true;
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
            i = end;
            continue;
        }

        i += 1;
    }

    out
}

fn contains_single_pipe(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'|' {
            if bytes.get(i + 1) == Some(&b'|') {
                i += 2;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

fn find_action_enum_variant(line: &str) -> Option<(String, String)> {
    for &ename in ACTION_ENUM_NAMES {
        if ename == "StudioAction" {
            continue;
        }
        let needle = format!("{ename}::");
        if let Some(pos) = line.find(&needle) {
            // Require identifier boundary before `ename`.
            if pos > 0 {
                let prev = line.as_bytes()[pos - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' {
                    continue;
                }
            }
            let after = &line[pos + needle.len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let variant = &after[..end];
            if !variant.is_empty() && variant.starts_with(|c: char| c.is_ascii_uppercase()) {
                return Some((ename.to_string(), pascal_to_snake(variant)));
            }
        }
    }
    None
}

fn count_paren_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut delta = 0i32;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'"' {
            in_str = true;
        } else if b == b'(' {
            delta += 1;
        } else if b == b')' {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

fn scan_action_enum_arms(
    rel: &str,
    src: &str,
    out_callees: &mut Vec<(String, String, String, BTreeSet<String>)>,
    out_cap_refs: &mut Vec<(String, String, BTreeSet<String>)>,
) {
    let has_any_action_enum = ACTION_ENUM_NAMES
        .iter()
        .filter(|&&e| e != "StudioAction")
        .any(|e| src.contains(&format!("{e}::")));
    if !has_any_action_enum {
        return;
    }

    let mut current_arm: Option<(String, String, bool)> = None;
    let mut pending_pattern: Option<(String, String, bool)> = None;
    let mut arm_brace_depth: i32 = 0;
    let mut arm_paren_depth: i32 = 0;
    let mut arm_opened_brace = false;
    let mut arm_callees: BTreeSet<String> = BTreeSet::new();
    let mut arm_cap_refs: BTreeSet<String> = BTreeSet::new();

    let flush_arm = |arm: &mut Option<(String, String, bool)>,
                     callees: &mut BTreeSet<String>,
                     cap_refs: &mut BTreeSet<String>,
                     out_c: &mut Vec<(String, String, String, BTreeSet<String>)>,
                     out_r: &mut Vec<(String, String, BTreeSet<String>)>| {
        if let Some((ename, variant, has_or)) = arm.take() {
            let filtered_callees: BTreeSet<String> = std::mem::take(callees)
                .into_iter()
                .filter(|c| {
                    !IGNORED_STATE_METHODS.contains(&c.as_str())
                        && !(has_or && c.starts_with("dispatch"))
                })
                .collect();
            if !filtered_callees.is_empty() {
                out_c.push((
                    ename.clone(),
                    variant.clone(),
                    rel.to_string(),
                    filtered_callees,
                ));
            }
            let refs = std::mem::take(cap_refs);
            if !refs.is_empty() {
                out_r.push((ename, variant, refs));
            }
        } else {
            callees.clear();
            cap_refs.clear();
        }
    };

    for (_, line) in rust_non_test_lines(src) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let code = strip_line_comments(line);
        let code = code.trim();
        if code.is_empty() {
            continue;
        }

        if current_arm.is_none() {
            if let Some((lhs, rhs)) = code.split_once("=>") {
                let lhs_before_guard = lhs.split(" if ").next().unwrap_or(lhs);
                let or_on_lhs = contains_single_pipe(lhs_before_guard);
                let found = find_action_enum_variant(lhs_before_guard);

                if let Some((ename, variant, pend_or)) = pending_pattern.take() {
                    let has_or = pend_or || or_on_lhs || found.is_some();
                    current_arm = Some((ename, variant, has_or));
                } else if let Some((ename, variant)) = found {
                    current_arm = Some((ename, variant, or_on_lhs));
                }

                if current_arm.is_some() {
                    arm_brace_depth = 0;
                    arm_paren_depth = 0;
                    arm_opened_brace = false;
                    let rhs_trimmed = rhs.trim();
                    arm_callees.extend(extract_called_identifiers(rhs_trimmed));
                    arm_cap_refs.extend(extract_capability_tokens(rhs_trimmed));
                    let bd = count_brace_delta(rhs_trimmed);
                    if bd > 0 || rhs_trimmed.contains('{') {
                        arm_opened_brace = true;
                    }
                    arm_brace_depth += bd;
                    arm_paren_depth += count_paren_delta(rhs_trimmed);
                    if (arm_opened_brace && arm_brace_depth <= 0)
                        || (!arm_opened_brace && arm_paren_depth <= 0 && rhs_trimmed.ends_with(','))
                    {
                        flush_arm(
                            &mut current_arm,
                            &mut arm_callees,
                            &mut arm_cap_refs,
                            out_callees,
                            out_cap_refs,
                        );
                    }
                }
            } else {
                // Multi-line pattern tracking (avoid `let`, `if`, `while`, `assert`, `return`).
                if let Some((_, _, pend_or)) = &mut pending_pattern {
                    if code.ends_with(';') {
                        pending_pattern = None;
                    } else if contains_single_pipe(code) {
                        *pend_or = true;
                    }
                } else if !code.starts_with("if ")
                    && !code.starts_with("while ")
                    && !code.starts_with("let ")
                    && !code.starts_with("return ")
                    && !code.starts_with("assert")
                    && !code.ends_with(';')
                    && let Some((ename, variant)) = find_action_enum_variant(code)
                {
                    let has_or = contains_single_pipe(code);
                    pending_pattern = Some((ename, variant, has_or));
                }
            }
            continue;
        }

        // Inside an active match arm body.
        arm_callees.extend(extract_called_identifiers(code));
        arm_cap_refs.extend(extract_capability_tokens(code));
        let bd = count_brace_delta(code);
        if bd > 0 {
            arm_opened_brace = true;
        }
        arm_brace_depth += bd;
        arm_paren_depth += count_paren_delta(code);
        if (arm_opened_brace && arm_brace_depth <= 0)
            || (!arm_opened_brace && arm_paren_depth <= 0 && code.ends_with(','))
        {
            flush_arm(
                &mut current_arm,
                &mut arm_callees,
                &mut arm_cap_refs,
                out_callees,
                out_cap_refs,
            );
        }
    }

    flush_arm(
        &mut current_arm,
        &mut arm_callees,
        &mut arm_cap_refs,
        out_callees,
        out_cap_refs,
    );
}

fn extract_called_identifiers(body: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' && i > 0 {
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
            {
                start -= 1;
            }
            if start < end {
                let ident = &body[start..end];
                if ident.starts_with(|c: char| c.is_ascii_lowercase())
                    && !matches!(
                        ident,
                        "if" | "for"
                            | "while"
                            | "match"
                            | "return"
                            | "let"
                            | "fn"
                            | "move"
                            | "some"
                            | "ok"
                            | "err"
                            | "format"
                            | "println"
                            | "eprintln"
                            | "vec"
                            | "json"
                            | "assert"
                            | "assert_eq"
                    )
                {
                    out.insert(ident.to_string());
                }
            }
        }
        i += 1;
    }
    out
}

fn scan_studio_action_dispatch_bindings(src: &str, out: &mut Vec<AxpHandlerBinding>) {
    // Scope bindings strictly to the brace depth of each `StudioAction::Variant => { ... }` arm.
    let mut current_action: Option<String> = None;
    let mut arm_brace_depth: i32 = 0;
    let mut arm_opened_brace = false;

    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or(trimmed);

        if let Some(pos) = code.find("StudioAction::")
            && code.contains("=>")
        {
            let after = &code[pos + "StudioAction::".len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let variant = &after[..end];
            if !variant.is_empty() {
                current_action = Some(pascal_to_snake(variant));
                arm_brace_depth = 0;
                arm_opened_brace = false;
            }
        }

        if let Some(action) = current_action.clone() {
            let mut rest = code;
            while let Some(pos) = rest.find("self.") {
                rest = &rest[pos + "self.".len()..];
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                let method = &rest[..end];
                if !method.is_empty()
                    && rest[end..].starts_with('(')
                    && !IGNORED_STATE_METHODS.contains(&method)
                {
                    out.push(AxpHandlerBinding {
                        cap_id: format!("ui.action:{action}"),
                        target_handler: method.to_string(),
                        exposed_param_count: None,
                        has_schema: true,
                    });
                }
                rest = &rest[end..];
            }

            // Track braces on the right-hand side of `=>` so `current_action` resets cleanly on arm exit.
            let rhs = code.split_once("=>").map_or(code, |(_, r)| r);
            for b in rhs.bytes() {
                if b == b'{' {
                    arm_brace_depth += 1;
                    arm_opened_brace = true;
                } else if b == b'}' {
                    arm_brace_depth -= 1;
                }
            }
            if (arm_opened_brace && arm_brace_depth <= 0)
                || (!arm_opened_brace && rhs.trim_end().ends_with(','))
            {
                current_action = None;
                arm_brace_depth = 0;
                arm_opened_brace = false;
            }
        }
    }
}

fn scan_ui_state_write_calls(src: &str, rel: &str, out: &mut Vec<UiDirectCall>) {
    let needle = "state.write().";
    for (idx, line) in src.lines().enumerate() {
        let mut rest = line;
        while let Some(pos) = rest.find(needle) {
            rest = &rest[pos + needle.len()..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let method = &rest[..end];
            // Only method calls (`state.write().foo(...)`), not simple UI field assignments (`state.write().toast = ...`).
            if !method.is_empty()
                && rest[end..].starts_with('(')
                && !IGNORED_STATE_METHODS.contains(&method)
            {
                out.push(UiDirectCall {
                    target_handler: method.to_string(),
                    location: SourceLocation {
                        symbol: format!("state.write().{method}"),
                        file: rel.to_string(),
                        line: (idx + 1) as u32,
                    },
                });
            }
            rest = &rest[end..];
        }
    }
}

fn confidence_rank(c: EvidenceConfidence) -> u8 {
    match c {
        EvidenceConfidence::UnresolvedDynamic => 0,
        EvidenceConfidence::Unknown => 1,
        EvidenceConfidence::Candidate => 2,
        EvidenceConfidence::Declared => 3,
        EvidenceConfidence::StructurallyConfirmed => 4,
        EvidenceConfidence::Confirmed => 5,
    }
}

fn resolve_manifest_path(root: &Path, policy_path: Option<&str>, manifest_path: &str) -> PathBuf {
    let mp = Path::new(manifest_path);
    if mp.is_absolute() {
        return mp.to_path_buf();
    }
    if let Some(pp) = policy_path
        && let Some(parent) = Path::new(pp).parent()
    {
        let candidate = parent.join(mp);
        if candidate.exists() {
            return candidate;
        }
    }
    root.join(mp)
}

fn lang_name(lang: Language) -> &'static str {
    match lang {
        Language::Rust => "rust",
        Language::TypeScript => "typescript",
        Language::Python => "python",
        _ => "other",
    }
}

fn pascal_to_snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    let bytes = name.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            if i > 0 {
                let prev = bytes[i - 1];
                let next_lower = bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_lower)
                {
                    out.push('_');
                }
            }
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn derive_op_id(enum_name: &str, snake: &str, rel_path: &str) -> (String, String) {
    if matches!(
        enum_name,
        "Command" | "Commands" | "CliCommand" | "SubCommand"
    ) {
        return ("cli".to_string(), format!("cli.{snake}"));
    }
    if let Some((prefix, rest)) = snake.split_once('_') {
        let known_modules = [
            "sketch",
            "model",
            "modeling",
            "feature",
            "assembly",
            "sim",
            "simulation",
            "cam",
            "draw",
            "drawing",
            "render",
            "view",
            "viewport",
            "camera",
            "doc",
            "document",
            "file",
            "workspace",
            "selection",
            "select",
            "tool",
            "ui",
            "assistant",
            "tutor",
            "export",
            "import",
            "measure",
            "inspect",
            "mesh",
            "frame",
            "ergo",
            "mbd",
            "study",
            "slice",
            "print",
        ];
        if known_modules.contains(&prefix) && !rest.is_empty() {
            return (prefix.to_string(), format!("{prefix}.{rest}"));
        }
    }
    let module = module_from_path(rel_path);
    (module.clone(), format!("{module}.{snake}"))
}

fn module_from_path(rel_path: &str) -> String {
    let mut parts = rel_path.split('/');
    if let (Some("crates"), Some(crate_dir)) = (parts.next(), parts.next()) {
        return crate_dir
            .rsplit('-')
            .next()
            .unwrap_or(crate_dir)
            .to_lowercase();
    }
    Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app")
        .to_lowercase()
}

fn scan_schema_branches(src: &str, out: &mut BTreeSet<String>) {
    let needle = "branch(";
    let mut rest = src;
    while let Some(pos) = rest.find(needle) {
        rest = &rest[pos + needle.len()..];
        let trimmed = rest.trim_start();
        let Some(after_quote) = trimmed.strip_prefix('"') else {
            continue;
        };
        if let Some(end) = after_quote.find('"') {
            let action = &after_quote[..end];
            if !action.is_empty()
                && action
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                out.insert(action.to_string());
            }
            rest = &after_quote[end + 1..];
        } else {
            break;
        }
    }
}

fn is_valid_cap_id(cap: &str) -> bool {
    let mut seg_count = 0usize;
    let valid = cap.split('.').all(|s| {
        seg_count += 1;
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    });
    valid && (2..=4).contains(&seg_count)
}

fn module_from_cap_id(cap_id: &str, app_dot_prefix: &str) -> String {
    let mut parts = cap_id.split('.');
    let first = parts.next().unwrap_or("app");
    if cap_id.starts_with(app_dot_prefix)
        && let Some(second) = parts.next()
        && parts.next().is_some()
    {
        return second.to_string();
    }
    first.to_string()
}

fn resolve_registration_arg(
    arg: &str,
    workspace_consts: &BTreeMap<String, Option<String>>,
) -> Option<String> {
    if let Some(inner) = arg.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return is_valid_cap_id(inner).then(|| inner.to_string());
    }
    let ident = arg.rsplit("::").next()?;
    let value = workspace_consts.get(ident)?.as_ref()?;
    is_valid_cap_id(value).then(|| value.clone())
}

fn count_brace_delta(line: &str) -> i32 {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut delta = 0i32;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'"' {
            in_str = true;
        } else if b == b'{' {
            delta += 1;
        } else if b == b'}' {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

/// Returns `(1-based line number, line slice)` pairs excluding `#[cfg(test)]` items/blocks.
fn rust_non_test_lines(src: &str) -> Vec<(u32, &str)> {
    let mut out = Vec::new();
    let mut pending_cfg_test = false;
    let mut test_brace_depth: i32 = 0;

    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();

        if test_brace_depth > 0 {
            test_brace_depth += count_brace_delta(line);
            if test_brace_depth <= 0 {
                test_brace_depth = 0;
            }
            continue;
        }

        if pending_cfg_test {
            if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
                continue;
            }
            let delta = count_brace_delta(line);
            if delta > 0 {
                test_brace_depth = delta;
                pending_cfg_test = false;
            } else if line.contains('{') || trimmed.ends_with(';') {
                pending_cfg_test = false;
            }
            continue;
        }

        if trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            continue;
        }

        out.push(((idx + 1) as u32, line));
    }
    out
}

fn strip_const_prefix(line: &str) -> Option<&str> {
    let s = line.trim_start();
    let after_vis = if let Some(rest) = s.strip_prefix("pub") {
        let rest_trimmed = rest.trim_start();
        if let Some(paren) = rest_trimmed.strip_prefix('(') {
            let close = paren.find(')')?;
            paren[close + 1..].trim_start()
        } else if rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
            rest_trimmed
        } else {
            return None;
        }
    } else {
        s
    };
    after_vis.strip_prefix("const").and_then(|r| {
        if r.as_bytes().first().is_some_and(u8::is_ascii_whitespace) {
            Some(r.trim_start())
        } else {
            None
        }
    })
}

fn is_str_const_type(ty: &str) -> bool {
    let t = ty.trim();
    if let Some(rest) = t.strip_prefix('&') {
        let rest = rest.trim_start();
        if rest == "str" {
            return true;
        }
        if let Some(after_lt) = rest.strip_prefix("'static") {
            return after_lt.trim_start() == "str";
        }
    }
    false
}

fn scan_rust_string_consts(src: &str, out: &mut Vec<(String, String)>) {
    let lines = rust_non_test_lines(src);
    let mut i = 0usize;
    while i < lines.len() {
        let (_, line) = lines[i];
        i += 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let Some(after_const) = strip_const_prefix(trimmed) else {
            continue;
        };
        let Some(ident_end) = after_const.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        else {
            continue;
        };
        let ident = &after_const[..ident_end];
        if ident.is_empty()
            || !ident
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            continue;
        }
        let after_ident = after_const[ident_end..].trim_start();
        let Some(after_colon) = after_ident.strip_prefix(':') else {
            continue;
        };
        let Some((ty, after_eq)) = after_colon.split_once('=') else {
            continue;
        };
        if !is_str_const_type(ty) {
            continue;
        }
        let mut rhs = after_eq.trim_start();
        if rhs.is_empty() || rhs.starts_with("//") {
            let mut j = i;
            while j < lines.len() {
                let candidate = lines[j].1.trim();
                j += 1;
                if candidate.is_empty() || candidate.starts_with("//") {
                    continue;
                }
                rhs = candidate;
                break;
            }
        }
        let Some(after_quote) = rhs.strip_prefix('"') else {
            continue;
        };
        let Some(end_quote) = after_quote.find('"') else {
            continue;
        };
        let value = &after_quote[..end_quote];
        let trailing = after_quote[end_quote + 1..].trim_start();
        if !value.is_empty() && trailing.starts_with(';') {
            out.push((ident.to_string(), value.to_string()));
        }
    }
}

fn extract_reg_arg(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let end = after_open.find('"')?;
        let val = &after_open[..end];
        return Some((format!("\"{val}\""), &after_open[end + 1..]));
    }
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(trimmed.len());
    let token = &trimmed[..end];
    if token.is_empty()
        || !token
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        || matches!(token, "true" | "false" | "self" | "Self")
    {
        return None;
    }
    Some((token.to_string(), &trimmed[end..]))
}

fn next_non_comment_line<'a>(lines: &[(u32, &'a str)], start: usize) -> Option<(u32, &'a str)> {
    for &(ln, line) in &lines[start..] {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with("//") {
            return Some((ln, trimmed));
        }
    }
    None
}

fn find_spec_struct_start(code: &str) -> Option<&str> {
    let trimmed = code.trim_start();
    if trimmed.starts_with("struct ")
        || trimmed.starts_with("pub struct ")
        || trimmed.starts_with("pub(") && trimmed.contains("struct ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("pub enum ")
        || trimmed.starts_with("impl ")
        || trimmed.starts_with("impl<")
        || trimmed.starts_with("trait ")
        || trimmed.starts_with("pub trait ")
        || trimmed.starts_with("type ")
    {
        return None;
    }
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
            {
                start -= 1;
            }
            if start < end {
                let name = &code[start..end];
                if (name.ends_with("Spec") || name == "CapabilityMeta")
                    && name.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                {
                    return Some(name);
                }
            }
        }
        i += 1;
    }
    None
}

fn scan_name_field_arg(code: &str) -> Option<String> {
    let needle = "name:";
    let mut rest = code;
    let mut offset = 0usize;
    while let Some(pos) = rest.find(needle) {
        let abs = offset + pos;
        let prev = if abs > 0 {
            code.as_bytes()[abs - 1]
        } else {
            b' '
        };
        let after = &rest[pos + needle.len()..];
        let valid_prev = !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b':');
        let valid_next = !after.starts_with(':');
        if valid_prev
            && valid_next
            && let Some((arg, trailing)) = extract_reg_arg(after)
        {
            let t = trailing.trim_start();
            if t.is_empty() || t.starts_with(',') || t.starts_with('}') || t.starts_with("//") {
                return Some(arg);
            }
        }
        offset = abs + needle.len();
        rest = after;
    }
    None
}

/// Scan inside a balanced `.capability_with_meta(...)` / `.capability(...)` call
/// (bounded by closing `)` or 80 lines) for an invoked handler function (e.g. `handle_open(&state, params)`).
fn scan_registration_handler_target(lines: &[(u32, &str)], start_idx: usize) -> Option<String> {
    const IGNORED_HELPERS: &[&str] = &[
        "capability_with_meta",
        "capability",
        "register_capability",
        "json",
        "clone",
        "pin",
        "Some",
        "None",
        "Ok",
        "Err",
        "vec",
        "format",
        "mutating_ann",
        "read_only_ann",
        "destructive_ann",
        "to_owned",
        "to_string",
        "into",
    ];
    let end = (start_idx + 80).min(lines.len());
    let mut paren_depth: i32 = 0;
    let mut started = false;
    let mut preferred: Option<String> = None;
    let mut fallback: Option<String> = None;

    for &(_, raw_line) in &lines[start_idx..end] {
        let code = raw_line.split("//").next().unwrap_or(raw_line);
        for ch in code.chars() {
            if ch == '(' {
                paren_depth += 1;
                started = true;
            } else if ch == ')' {
                paren_depth -= 1;
            }
        }
        for callee in extract_called_identifiers(code) {
            if IGNORED_HELPERS.contains(&callee.as_str())
                || IGNORED_STATE_METHODS.contains(&callee.as_str())
            {
                continue;
            }
            if callee.starts_with("handle_") || callee.ends_with("_handler") {
                preferred = Some(callee);
                break;
            }
            if fallback.is_none() {
                fallback = Some(callee);
            }
        }
        if preferred.is_some() || (started && paren_depth <= 0) {
            break;
        }
    }
    preferred.or(fallback)
}

fn scan_rust_registrations(src: &str, rel: &str, out: &mut Vec<RawRegistration>) {
    let lines = rust_non_test_lines(src);
    let call_patterns: &[(&str, &str, bool)] = &[
        (".capability_with_meta(", ".capability_with_meta", true),
        (".capability(", ".capability", false),
        ("register_capability(", "register_capability", false),
    ];

    let mut spec_stack: Vec<(String, i32)> = Vec::new();

    for (idx, &(line_no, line)) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or(trimmed);

        // 1. Method / function call registrations.
        for &(needle, sym_name, has_schema) in call_patterns {
            let mut rest = code;
            while let Some(pos) = rest.find(needle) {
                // Guard against matching `foo_register_capability(`.
                if needle == "register_capability(" && pos > 0 {
                    let prev = rest.as_bytes()[pos - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' {
                        rest = &rest[pos + needle.len()..];
                        continue;
                    }
                }
                let after = &rest[pos + needle.len()..];
                let arg_opt = if after.trim().is_empty() {
                    next_non_comment_line(&lines, idx + 1)
                        .and_then(|(_, next_line)| extract_reg_arg(next_line))
                } else {
                    extract_reg_arg(after)
                };
                if let Some((arg, trailing)) = arg_opt {
                    let t = trailing.trim_start();
                    if t.is_empty() || t.starts_with(',') || t.starts_with(')') {
                        let target_handler = scan_registration_handler_target(&lines, idx);
                        out.push(RawRegistration {
                            arg,
                            location: SourceLocation {
                                symbol: sym_name.to_string(),
                                file: rel.to_string(),
                                line: line_no,
                            },
                            has_schema,
                            target_handler,
                        });
                    }
                }
                rest = after;
            }
        }

        // 2. Struct literal `*Spec { ... }` / `CapabilityMeta { ... }` with `name: ARG`.
        let delta = count_brace_delta(code);
        if let Some(struct_name) = find_spec_struct_start(code) {
            if let Some(after_brace) = code.split_once('{').map(|(_, r)| r)
                && let Some(arg) = scan_name_field_arg(after_brace)
            {
                out.push(RawRegistration {
                    arg,
                    location: SourceLocation {
                        symbol: struct_name.to_string(),
                        file: rel.to_string(),
                        line: line_no,
                    },
                    has_schema: true,
                    target_handler: None,
                });
            }
            if delta > 0 {
                spec_stack.push((struct_name.to_string(), delta));
            }
            continue;
        }

        if let Some((struct_name, depth)) = spec_stack.last_mut() {
            if *depth == 1
                && let Some(arg) = scan_name_field_arg(code)
            {
                out.push(RawRegistration {
                    arg,
                    location: SourceLocation {
                        symbol: struct_name.clone(),
                        file: rel.to_string(),
                        line: line_no,
                    },
                    has_schema: true,
                    target_handler: None,
                });
            }
            *depth += delta;
            if *depth <= 0 {
                spec_stack.pop();
            }
        }
    }
}

fn scan_capability_names(
    src: &str,
    cap_prefix: &str,
    caps: &mut BTreeSet<String>,
    ui_action_cap: &mut Option<String>,
) {
    let mut rest = src;
    while let Some(pos) = rest.find(cap_prefix) {
        rest = &rest[pos + 1..];
        if let Some(end) = rest.find('"') {
            let cap = &rest[..end];
            if is_valid_cap_id(cap) {
                if cap.ends_with(".ui.action") {
                    *ui_action_cap = Some(cap.to_string());
                }
                caps.insert(cap.to_string());
            }
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
}

fn scan_state_uris(src: &str, app_name: &str, out: &mut BTreeSet<String>) {
    let app_scheme = format!("\"{app_name}://");
    let quoted_schemes = ["\"state://", "\"browser://", app_scheme.as_str()];
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let code = trimmed;
        for needle in quoted_schemes {
            let mut rest = code;
            while let Some(pos) = rest.find(needle) {
                rest = &rest[pos + 1..]; // skip opening quote
                if let Some(end) = rest.find('"') {
                    let uri = &rest[..end];
                    if uri.len() > needle.len() - 1
                        && !uri.ends_with('/')
                        && !uri.contains(char::is_whitespace)
                    {
                        out.insert(uri.to_string());
                    }
                    rest = &rest[end + 1..];
                } else {
                    break;
                }
            }
        }
    }
}

fn scan_axp_annotations(src: &str, rel_path: &str, out: &mut Vec<(String, SourceLocation)>) {
    for (idx, line) in src.lines().enumerate() {
        let needle = "axp_operation(\"";
        if let Some(pos) = line.find(needle) {
            let after = &line[pos + needle.len()..];
            if let Some(end) = after.find('"') {
                let op_id = after[..end].trim();
                if !op_id.is_empty() {
                    out.push((
                        op_id.to_string(),
                        SourceLocation {
                            symbol: format!("#[axp_operation(\"{op_id}\")]"),
                            file: rel_path.to_string(),
                            line: (idx + 1) as u32,
                        },
                    ));
                }
            }
        }
    }
}

/// Returns `(capability_id, has_schema, is_partial)`.
/// Domain-segment matches (`cli.cam` -> `calibr.cam.generate_toolpath`) mark `is_partial = true`
/// so a parent CLI group is never overstated as 100% covered by a single child capability.
fn match_capability(
    snake: &str,
    registered_caps: &BTreeSet<String>,
    schema_branches: &BTreeSet<String>,
    ui_cap_name: &str,
) -> Option<(String, bool, bool)> {
    let dot_suffix = format!(".{snake}");
    if let Some(cap) = registered_caps.iter().find(|c| c.ends_with(&dot_suffix)) {
        return Some((cap.clone(), true, false));
    }
    let dot_segment = format!(".{snake}.");
    if let Some(cap) = registered_caps.iter().find(|c| c.contains(&dot_segment)) {
        return Some((cap.clone(), true, true));
    }
    if schema_branches.contains(snake) {
        return Some((format!("{ui_cap_name}:{snake}"), true, false));
    }
    None
}

fn read_git_status(root: &Path) -> (Option<String>, bool) {
    let sha = ProcessCommand::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 40 || s.len() == 64);

    let dirty = ProcessCommand::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(true);

    (sha, dirty)
}

fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir()
                .join(format!("axp-cov-cg-{label}-{}-{ts}", std::process::id()));
            let _ = fs::create_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discovers_cross_file_const_capability_with_meta_and_cap_spec() {
        let tmp = TempDirGuard::new("registrations");
        let src_dir = tmp.0.join("src");
        fs::create_dir_all(&src_dir).expect("create src dir");

        fs::write(
            src_dir.join("caps.rs"),
            r#"
pub const MYAPP_ITEMS_LIST: &str = "myapp.items.list";
pub(crate) const MYAPP_ITEMS_CREATE: &str =
    "myapp.items.create";
"#,
        )
        .expect("write caps.rs");

        fs::write(
            src_dir.join("handlers.rs"),
            r#"
pub fn handle_items_list(_params: &str) {}
"#,
        )
        .expect("write handlers.rs");

        fs::write(
            src_dir.join("server.rs"),
            r#"
use crate::caps::{MYAPP_ITEMS_CREATE, MYAPP_ITEMS_LIST};
use crate::handlers::handle_items_list;

pub fn register(builder: &mut Builder) {
    builder.capability_with_meta(MYAPP_ITEMS_LIST, meta, |params| {
        handle_items_list(params)
    });
    let _spec = CapSpec {
        name: MYAPP_ITEMS_CREATE,
        description: "create item",
    };
}
"#,
        )
        .expect("write server.rs");

        let policy = ExposurePolicy::default();
        let options = AnalyzeOptions {
            app: Some("myapp".into()),
            ..Default::default()
        };
        let report = analyze_repository(&tmp.0, &policy, &options).expect("analyze");

        assert!(
            report
                .analyzer
                .detectors
                .iter()
                .any(|d| d == "axp_registrations")
        );

        let list = report
            .operations
            .iter()
            .find(|o| o.id == "myapp.items.list")
            .expect("list op discovered");
        assert_eq!(list.module, "items");
        assert_eq!(list.confidence, EvidenceConfidence::StructurallyConfirmed);
        assert_eq!(list.status, axp_coverage::OperationStatus::Covered);
        assert!(
            list.domain_handlers
                .iter()
                .any(|l| l.file == "src/handlers.rs" && l.symbol == "handle_items_list")
        );
        assert!(
            list.app_entry_points
                .iter()
                .any(|l| l.file == "src/server.rs")
        );

        let create = report
            .operations
            .iter()
            .find(|o| o.id == "myapp.items.create")
            .expect("create op discovered");
        assert_eq!(create.module, "items");
        assert_eq!(create.confidence, EvidenceConfidence::Candidate);
        assert_eq!(create.status, axp_coverage::OperationStatus::Uncovered);
        assert!(create.domain_handlers.is_empty());
        assert!(
            create
                .app_entry_points
                .iter()
                .any(|l| l.file == "src/server.rs")
        );
    }

    #[test]
    fn links_cli_enum_variant_via_multihop_callgraph() {
        let tmp = TempDirGuard::new("callgraph-multihop");
        let src_dir = tmp.0.join("src");
        fs::create_dir_all(&src_dir).expect("create src dir");

        fs::write(
            src_dir.join("proto.rs"),
            r#"
pub const APP_OBSERVE: &str = "demo.observe";
pub const APP_CAPTURE: &str = "demo.capture";
pub const APP_UNREGISTERED: &str = "demo.unregistered";
"#,
        )
        .expect("write proto.rs");

        fs::write(
            src_dir.join("server.rs"),
            r#"
use crate::proto::{APP_CAPTURE, APP_OBSERVE};

pub fn register_all(srv: &mut Server) {
    srv.register_capability(APP_OBSERVE);
    srv.register_capability(APP_CAPTURE);
}
"#,
        )
        .expect("write server.rs");

        fs::write(
            src_dir.join("extract.rs"),
            r#"
use crate::proto::APP_OBSERVE;

pub fn run_extract(url: &str) {
    extract_async(url);
}

fn extract_async(url: &str) {
    let host = Host::new();
    host.call(APP_OBSERVE, url);
}
"#,
        )
        .expect("write extract.rs");

        fs::write(
            src_dir.join("render.rs"),
            r#"
use crate::proto::APP_CAPTURE;

pub fn dispatch_render(cmd: Command) {
    match cmd {
        Command::Snap { .. } => run_snap(),
        Command::Bench { .. } => run_bench(),
        _ => {}
    }
}

fn run_snap() {
    dispatch_host_capability(ctx, APP_CAPTURE, "{}");
}

fn run_bench() {
    let _elapsed = 42;
}
"#,
        )
        .expect("write render.rs");

        fs::write(
            src_dir.join("misc.rs"),
            r#"
use crate::proto::{APP_OBSERVE, APP_UNREGISTERED};

pub fn run_unregistered() {
    let host = Host::new();
    host.call(APP_UNREGISTERED, "{}");
}

pub fn run_import_only() {
    let _note = "not a call";
}
"#,
        )
        .expect("write misc.rs");

        fs::write(
            src_dir.join("main.rs"),
            r#"
pub enum Command {
    Extract { url: String },
    Snap { out: String },
    Bench { n: usize },
    Unreg,
    ImportOnly,
}

pub fn main_dispatch(cmd: Command) {
    match cmd {
        Command::Extract {
            url,
        } => {
            crate::extract::run_extract(&url);
        }
        Command::Snap { .. } | Command::Bench { .. } => dispatch_render(cmd),
        Command::Unreg => crate::misc::run_unregistered(),
        Command::ImportOnly => crate::misc::run_import_only(),
    }
}
"#,
        )
        .expect("write main.rs");

        let policy = ExposurePolicy::default();
        let options = AnalyzeOptions {
            app: Some("demo".into()),
            ..Default::default()
        };
        let report = analyze_repository(&tmp.0, &policy, &options).expect("analyze");

        assert!(
            report
                .analyzer
                .detectors
                .iter()
                .any(|d| d == "callgraph_capability_links")
        );

        let extract = report
            .operations
            .iter()
            .find(|o| o.id == "cli.extract")
            .expect("cli.extract");
        assert_eq!(extract.axp_capabilities, vec!["demo.observe"]);
        assert_eq!(
            extract.confidence,
            EvidenceConfidence::StructurallyConfirmed
        );
        assert!(
            extract
                .domain_handlers
                .iter()
                .any(|h| h.symbol == "extract_async")
        );

        let snap = report
            .operations
            .iter()
            .find(|o| o.id == "cli.snap")
            .expect("cli.snap");
        assert_eq!(snap.axp_capabilities, vec!["demo.capture"]);
        assert_eq!(snap.confidence, EvidenceConfidence::StructurallyConfirmed);

        let bench = report
            .operations
            .iter()
            .find(|o| o.id == "cli.bench")
            .expect("cli.bench");
        assert!(
            bench.axp_capabilities.is_empty(),
            "OR-pattern forwarding must not pollute cli.bench: {:?}",
            bench.axp_capabilities
        );
        assert_eq!(bench.confidence, EvidenceConfidence::Candidate);

        let unreg = report
            .operations
            .iter()
            .find(|o| o.id == "cli.unreg")
            .expect("cli.unreg");
        assert!(
            unreg.axp_capabilities.is_empty(),
            "unregistered capability must not link: {:?}",
            unreg.axp_capabilities
        );
        assert_eq!(unreg.confidence, EvidenceConfidence::Candidate);

        let import_only = report
            .operations
            .iter()
            .find(|o| o.id == "cli.import_only")
            .expect("cli.import_only");
        assert!(
            import_only.axp_capabilities.is_empty(),
            "import-only reference must not link: {:?}",
            import_only.axp_capabilities
        );
        assert_eq!(import_only.confidence, EvidenceConfidence::Candidate);
    }

    #[test]
    fn avoids_same_name_collision_across_unrelated_files() {
        let tmp = TempDirGuard::new("callgraph-file-aware");
        let src_dir = tmp.0.join("src");
        fs::create_dir_all(&src_dir).expect("create src dir");

        fs::write(
            src_dir.join("proto.rs"),
            r#"
pub const APP_OPEN: &str = "demo.open";
"#,
        )
        .expect("write proto.rs");

        fs::write(
            src_dir.join("server.rs"),
            r#"
use crate::proto::APP_OPEN;

pub fn register_all(srv: &mut Server) {
    srv.register_capability(APP_OPEN);
}
"#,
        )
        .expect("write server.rs");

        fs::write(
            src_dir.join("host_cli.rs"),
            r#"
use crate::proto::APP_OPEN;

pub struct EphemeralHost;

impl EphemeralHost {
    pub fn open_tab(&self) {
        self.call(APP_OPEN, "{}");
    }
}
"#,
        )
        .expect("write host_cli.rs");

        fs::write(
            src_dir.join("extract.rs"),
            r#"
use crate::host_cli::EphemeralHost;

pub fn run_extract() {
    let host = EphemeralHost;
    host.open_tab();
}
"#,
        )
        .expect("write extract.rs");

        fs::write(
            src_dir.join("bench.rs"),
            r#"
pub fn run_bench() {
    open_tab();
}

pub fn open_tab() {
    let _local = 123;
}
"#,
        )
        .expect("write bench.rs");

        fs::write(
            src_dir.join("main.rs"),
            r#"
pub enum Command {
    Extract,
    Bench,
}

pub fn main_dispatch(cmd: Command) {
    match cmd {
        Command::Extract => crate::extract::run_extract(),
        Command::Bench => crate::bench::run_bench(),
    }
}
"#,
        )
        .expect("write main.rs");

        let policy = ExposurePolicy::default();
        let options = AnalyzeOptions {
            app: Some("demo".into()),
            ..Default::default()
        };
        let report = analyze_repository(&tmp.0, &policy, &options).expect("analyze");

        let extract = report
            .operations
            .iter()
            .find(|o| o.id == "cli.extract")
            .expect("cli.extract");
        assert_eq!(extract.axp_capabilities, vec!["demo.open"]);
        assert_eq!(
            extract.confidence,
            EvidenceConfidence::StructurallyConfirmed
        );

        let bench = report
            .operations
            .iter()
            .find(|o| o.id == "cli.bench")
            .expect("cli.bench");
        assert!(
            bench.axp_capabilities.is_empty(),
            "same-named local open_tab must not collide with host_cli::open_tab: {:?}",
            bench.axp_capabilities
        );
        assert_eq!(bench.confidence, EvidenceConfidence::Candidate);
    }
}
