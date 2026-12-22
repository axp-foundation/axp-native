//! `code2graph`-backed parallel static analyzer for AXP Coverage 1.0.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_coverage::{
    AnalysisMode, AnalyzerInfo, AppInfo, CoverageReport, DiscoveredOperation, EvaluationInput,
    EvidenceConfidence, ExposurePolicy, ManifestSection, SourceLocation, compute_diff,
    evaluate_coverage,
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

#[derive(Debug, Clone)]
struct RawEntryPoint {
    enum_name: String,
    snake_name: String,
    location: SourceLocation,
    is_axp_action_enum: bool,
}

#[derive(Default)]
struct FileScanResult {
    language: Option<&'static str>,
    raw_entries: Vec<RawEntryPoint>,
    annotated_ops: Vec<(String, SourceLocation)>,
    schema_branches: BTreeSet<String>,
    registered_caps: BTreeSet<String>,
    state_uris: BTreeSet<String>,
    ui_action_cap: Option<String>,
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
    let mut state_uris: BTreeSet<String> = BTreeSet::new();
    let mut ui_action_cap: Option<String> = None;

    // Skip source walking entirely in `manifest` mode.
    if policy.coverage.mode != AnalysisMode::Manifest {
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

        let excluded_dir_prefixes: Vec<String> = policy
            .coverage
            .exclude_paths
            .iter()
            .filter_map(|p| p.strip_suffix("/**"))
            .filter(|p| !p.contains('*') && !p.contains('?'))
            .map(|p| p.trim_end_matches('/').to_string())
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
                            .any(|pref| rel == *pref || rel.starts_with(&format!("{pref}/")))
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
                let Some(lang) = Language::from_path(&rel) else {
                    continue;
                };
                if !matches!(lang, Language::Rust | Language::TypeScript | Language::Python) {
                    continue;
                }
                if policy.is_path_excluded(&rel) {
                    continue;
                }
                candidate_files.push((path.to_path_buf(), rel));
            }
        }

        let cap_prefix = format!("\"{app_name}.");
        let per_file: Vec<FileScanResult> = candidate_files
            .par_iter()
            .filter_map(|(path, rel)| scan_single_file(path, rel, &cap_prefix))
            .collect();

        for res in per_file {
            if let Some(l) = res.language {
                languages_seen.insert(l.to_string());
            }
            raw_entries.extend(res.raw_entries);
            annotated_ops.extend(res.annotated_ops);
            schema_branches.extend(res.schema_branches);
            registered_caps.extend(res.registered_caps);
            state_uris.extend(res.state_uris);
            if ui_action_cap.is_none() && res.ui_action_cap.is_some() {
                ui_action_cap = res.ui_action_cap;
            }
        }
    }

    let ui_cap_name = ui_action_cap.unwrap_or_else(|| format!("{app_name}.ui.action"));
    let mut ops_map: BTreeMap<String, DiscoveredOperation> = BTreeMap::new();

    for entry in raw_entries {
        let (module, op_id) = derive_op_id(&entry.enum_name, &entry.snake_name, &entry.location.file);

        let (axp_caps, has_schema, confidence) = if entry.is_axp_action_enum {
            let in_schema = schema_branches.contains(&entry.snake_name);
            let cap_id = format!("{ui_cap_name}:{}", entry.snake_name);
            if in_schema {
                (vec![cap_id], true, EvidenceConfidence::Confirmed)
            } else {
                (vec![cap_id], false, EvidenceConfidence::StructurallyConfirmed)
            }
        } else if let Some((cap, has_sch)) =
            match_capability(&entry.snake_name, &registered_caps, &schema_branches, &ui_cap_name)
        {
            (vec![cap], has_sch, EvidenceConfidence::StructurallyConfirmed)
        } else {
            (Vec::new(), false, EvidenceConfidence::Candidate)
        };

        ops_map
            .entry(op_id.clone())
            .and_modify(|existing| {
                if !existing.app_entry_points.contains(&entry.location) {
                    existing.app_entry_points.push(entry.location.clone());
                }
                for c in &axp_caps {
                    if !existing.axp_capabilities.contains(c) {
                        existing.axp_capabilities.push(c.clone());
                    }
                }
                existing.has_schema |= has_schema;
                if confidence_rank(confidence) > confidence_rank(existing.confidence) {
                    existing.confidence = confidence;
                }
            })
            .or_insert_with(|| DiscoveredOperation {
                id: op_id,
                module,
                app_entry_points: vec![entry.location],
                domain_handlers: Vec::new(),
                axp_capabilities: axp_caps,
                has_schema,
                is_partial: false,
                confidence,
                manifest_policy: None,
            });
    }

    for (op_id, loc) in annotated_ops {
        let module = op_id.split('.').next().unwrap_or("app").to_string();
        ops_map
            .entry(op_id.clone())
            .and_modify(|existing| {
                if !existing.app_entry_points.contains(&loc) {
                    existing.app_entry_points.push(loc.clone());
                }
            })
            .or_insert_with(|| DiscoveredOperation {
                id: op_id,
                module,
                app_entry_points: vec![loc],
                domain_handlers: Vec::new(),
                axp_capabilities: Vec::new(),
                has_schema: false,
                is_partial: false,
                confidence: EvidenceConfidence::Candidate,
                manifest_policy: None,
            });
    }

    // Load external manifest_path if configured, then merge inline manifest if present.
    let mut manifests: Vec<(String, ManifestSection)> = Vec::new();
    if let Some(mp) = &policy.coverage.manifest_path {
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
        let src = options
            .policy_path
            .clone()
            .unwrap_or_else(|| "axp-coverage.toml".into());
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
        },
        policy_path: options.policy_path.clone(),
        generated_at: utc_now_rfc3339(),
        operations: ops_map.into_values().collect(),
        reachable_symbols: None,
        state_counts: (state_count, state_count),
        include_internal: options.include_internal,
        diff: None,
    };

    Ok(evaluate_coverage(input, policy))
}

/// Analyze `root` and attach a [`axp_coverage::DiffSummary`] computed against `base_ref`
/// using a temporary detached `git worktree` (always cleaned up on return).
pub fn analyze_repository_with_diff(
    root: &Path,
    base_ref: &str,
    policy: &ExposurePolicy,
    options: &AnalyzeOptions,
) -> Result<CoverageReport, AnalyzeError> {
    let mut current = analyze_repository(root, policy, options)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!("axp-cov-diff-{}-{ts}", std::process::id()));

    let out = ProcessCommand::new("git")
        .args(["worktree", "add", "--detach", "--quiet"])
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

    let mut base_opts = options.clone();
    if base_opts.app.is_none() {
        base_opts.app = Some(current.app.name.clone());
    }
    let base_res = analyze_repository(&tmp_dir, policy, &base_opts);

    let _ = ProcessCommand::new("git")
        .args(["worktree", "remove", "--force"])
        .arg(&tmp_dir)
        .current_dir(root)
        .output();
    let _ = fs::remove_dir_all(&tmp_dir);

    let base = base_res?;
    current.diff = Some(compute_diff(base_ref, &base, &current));
    Ok(current)
}

fn scan_single_file(path: &Path, rel: &str, cap_prefix: &str) -> Option<FileScanResult> {
    let src = fs::read_to_string(path).ok()?;
    let lang = Language::from_path(rel)?;
    let facts = extract_path(rel, &src).ok()?;

    let mut res = FileScanResult {
        language: Some(lang_name(lang)),
        ..Default::default()
    };

    let is_axp_path = rel.contains("axp") || rel.contains("capability");

    let action_enums: Vec<(&str, usize, usize)> = facts
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Enum && ACTION_ENUM_NAMES.contains(&s.name.as_str()))
        .map(|s| (s.name.as_str(), s.span.start, s.span.end))
        .collect();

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
                        is_axp_action_enum: ename == "StudioAction" || is_axp_path,
                    });
                }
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

    scan_axp_annotations(&src, rel, &mut res.annotated_ops);
    if is_axp_path {
        scan_schema_branches(&src, &mut res.schema_branches);
        scan_capability_names(&src, cap_prefix, &mut res.registered_caps, &mut res.ui_action_cap);
    }
    scan_state_uris(&src, &mut res.state_uris);
    Some(res)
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
    if matches!(enum_name, "Command" | "Commands" | "CliCommand" | "SubCommand") {
        return ("cli".to_string(), format!("cli.{snake}"));
    }
    if let Some((prefix, rest)) = snake.split_once('_') {
        let known_modules = [
            "sketch", "model", "modeling", "feature", "assembly", "sim", "simulation",
            "cam", "draw", "drawing", "render", "view", "viewport", "camera", "doc",
            "document", "file", "workspace", "selection", "select", "tool", "ui",
            "assistant", "tutor", "export", "import", "measure", "inspect", "mesh",
            "frame", "ergo", "mbd", "study", "slice", "print",
        ];
        if known_modules.contains(&prefix) && !rest.is_empty() {
            return (prefix.to_string(), format!("{prefix}.{rest}"));
        }
    }
    let module = module_from_path(rel_path);
    (module.clone(), format!("{module}.{snake}"))
}

fn module_from_path(rel_path: &str) -> String {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() >= 2 && parts[0] == "crates" {
        return parts[1]
            .split('-')
            .last()
            .unwrap_or(parts[1])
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
            let segs: Vec<&str> = cap.split('.').collect();
            if segs.len() >= 2
                && segs.len() <= 4
                && segs
                    .iter()
                    .all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
            {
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

fn scan_state_uris(src: &str, out: &mut BTreeSet<String>) {
    let needle = "state://";
    let mut rest = src;
    while let Some(pos) = rest.find(needle) {
        rest = &rest[pos..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '-' | '_')))
            .unwrap_or(rest.len());
        let uri = &rest[..end];
        if uri.len() > needle.len() && uri.contains('/') && !uri.ends_with('/') {
            out.insert(uri.to_string());
        }
        rest = &rest[end..];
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

fn match_capability(
    snake: &str,
    registered_caps: &BTreeSet<String>,
    schema_branches: &BTreeSet<String>,
    ui_cap_name: &str,
) -> Option<(String, bool)> {
    let dot_suffix = format!(".{snake}");
    if let Some(cap) = registered_caps.iter().find(|c| c.ends_with(&dot_suffix)) {
        return Some((cap.clone(), true));
    }
    if schema_branches.contains(snake) {
        return Some((format!("{ui_cap_name}:{snake}"), true));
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
