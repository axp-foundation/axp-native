//! Compact exposure policy (`[coverage]` in `axp.toml`) parser, glob matcher, and precedence resolver.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse exposure policy TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid exposure policy: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisMode {
    #[default]
    Auto,
    Manifest,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePolicy {
    Expose,
    Restricted,
    HumanOnly,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageSection {
    #[serde(default)]
    pub mode: AnalysisMode,
    #[serde(default)]
    pub default_policy: Option<RulePolicy>,
    #[serde(default)]
    pub source: Vec<String>,
    #[serde(default = "default_exclude_paths")]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub fail_on_policy_violation: bool,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub expected_inventory: Option<String>,
    #[serde(default)]
    pub fail_on_regression: bool,
    /// Compact list of operation IDs or glob patterns explicitly marked `expose`.
    #[serde(default)]
    pub expose: Vec<String>,
    /// Compact map of `pattern = "reason"` explicitly marked `restricted`.
    #[serde(default)]
    pub restricted: BTreeMap<String, String>,
    /// Compact map of `pattern = "reason"` explicitly marked `human_only`.
    #[serde(default)]
    pub human_only: BTreeMap<String, String>,
    /// Compact map of `pattern = "reason"` explicitly marked `internal`.
    #[serde(default)]
    pub internal: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

fn default_exclude_paths() -> Vec<String> {
    vec![
        "tests/**".to_string(),
        "**/tests/**".to_string(),
        "**/*_tests.rs".to_string(),
        "**/*_test.rs".to_string(),
        "benches/**".to_string(),
        "**/benches/**".to_string(),
        "vendor/**".to_string(),
        "target/**".to_string(),
        "node_modules/**".to_string(),
        ".git/**".to_string(),
    ]
}

impl Default for CoverageSection {
    fn default() -> Self {
        Self {
            mode: AnalysisMode::Auto,
            default_policy: None,
            source: Vec::new(),
            exclude_paths: default_exclude_paths(),
            fail_on_policy_violation: true,
            manifest_path: None,
            expected_inventory: None,
            fail_on_regression: false,
            expose: Vec::new(),
            restricted: BTreeMap::new(),
            human_only: BTreeMap::new(),
            internal: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestOperation {
    pub id: String,
    pub module: String,
    pub handler: String,
    pub axp: Vec<String>,
    pub exposure: RulePolicy,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ManifestSection {
    pub operations: Vec<ManifestOperation>,
}

/// Compact expected-inventory file (`coverage/*.toml` or single TOML file):
/// ```toml
/// module = "tabs"
/// expose = ["browser.tabs.create", "browser.tabs.close"]
///
/// [restricted]
/// "browser.tabs.close_all" = "Destructive bulk tab close"
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExpectedInventoryFile {
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub expose: Vec<String>,
    #[serde(default)]
    pub restricted: BTreeMap<String, String>,
    #[serde(default)]
    pub human_only: BTreeMap<String, String>,
    #[serde(default)]
    pub internal: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedOperation {
    pub id: String,
    pub module: String,
    pub policy: Option<RulePolicy>,
    pub reason: Option<String>,
}

fn push_expected_op(
    out: &mut Vec<ExpectedOperation>,
    seen: &mut BTreeSet<String>,
    file: &Path,
    default_module: Option<&str>,
    id: String,
    policy: RulePolicy,
    reason: Option<String>,
) -> Result<(), String> {
    if id.trim().is_empty() {
        return Err(format!(
            "expected inventory file `{}` contains an operation with empty `id`",
            file.display()
        ));
    }
    if matches!(
        policy,
        RulePolicy::Restricted | RulePolicy::HumanOnly | RulePolicy::Internal
    ) && reason.as_deref().unwrap_or("").trim().is_empty()
    {
        return Err(format!(
            "expected inventory file `{}` operation `{id}` with policy {policy:?} requires a non-empty reason",
            file.display()
        ));
    }
    if !seen.insert(id.clone()) {
        return Err(format!(
            "duplicate expected operation id `{id}` in `{}`",
            file.display()
        ));
    }
    let module = default_module
        .filter(|m| !m.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| id.split('.').next().unwrap_or(&id).to_string());
    out.push(ExpectedOperation {
        id,
        module,
        policy: Some(policy),
        reason,
    });
    Ok(())
}

/// Load compact expected operations from a single TOML file or a directory of `*.toml` files.
pub fn load_expected_inventory(path: &Path) -> Result<Vec<ExpectedOperation>, String> {
    let files = if path.is_file() {
        vec![path.to_path_buf()]
    } else if path.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|e| {
                format!(
                    "failed to read inventory directory `{}`: {e}",
                    path.display()
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                format!(
                    "failed to read directory entry in `{}`: {e}",
                    path.display()
                )
            })?
            .into_iter()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        if entries.is_empty() {
            return Err(format!(
                "expected inventory directory `{}` contains no *.toml files",
                path.display()
            ));
        }
        entries
    } else {
        return Err(format!(
            "expected inventory path `{}` does not exist",
            path.display()
        ));
    };

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for file in files {
        let raw = fs::read_to_string(&file)
            .map_err(|e| format!("failed to read inventory file `{}`: {e}", file.display()))?;
        let parsed: ExpectedInventoryFile = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse inventory file `{}`: {e}", file.display()))?;
        let def_mod = parsed.module.as_deref();
        for id in parsed.expose {
            push_expected_op(
                &mut out,
                &mut seen,
                &file,
                def_mod,
                id,
                RulePolicy::Expose,
                None,
            )?;
        }
        for (id, reason) in parsed.restricted {
            push_expected_op(
                &mut out,
                &mut seen,
                &file,
                def_mod,
                id,
                RulePolicy::Restricted,
                Some(reason),
            )?;
        }
        for (id, reason) in parsed.human_only {
            push_expected_op(
                &mut out,
                &mut seen,
                &file,
                def_mod,
                id,
                RulePolicy::HumanOnly,
                Some(reason),
            )?;
        }
        for (id, reason) in parsed.internal {
            push_expected_op(
                &mut out,
                &mut seen,
                &file,
                def_mod,
                id,
                RulePolicy::Internal,
                Some(reason),
            )?;
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExposurePolicy {
    #[serde(default)]
    pub coverage: CoverageSection,
    #[serde(default)]
    pub manifest: Option<ManifestSection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    pub pattern: String,
    pub policy: RulePolicy,
    pub reason: Option<String>,
}

impl ExposurePolicy {
    pub fn from_toml_str(input: &str) -> Result<Self, PolicyError> {
        let policy: Self = toml::from_str(input)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_sections(
        coverage: CoverageSection,
        manifest: Option<ManifestSection>,
    ) -> Result<Self, PolicyError> {
        let policy = Self { coverage, manifest };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.coverage.mode == AnalysisMode::Manifest
            && self.manifest.is_none()
            && self.coverage.manifest_path.is_none()
        {
            return Err(PolicyError::Validation(
                "mode = \"manifest\" requires `manifest` or `coverage.manifest_path`".into(),
            ));
        }
        if self.coverage.source.iter().any(|s| s.is_empty()) {
            return Err(PolicyError::Validation(
                "coverage.source entries cannot be empty".into(),
            ));
        }
        if self.coverage.exclude_paths.iter().any(|s| s.is_empty()) {
            return Err(PolicyError::Validation(
                "coverage.exclude_paths entries cannot be empty".into(),
            ));
        }
        if let Some(mp) = &self.coverage.manifest_path
            && mp.is_empty()
        {
            return Err(PolicyError::Validation(
                "coverage.manifest_path cannot be empty".into(),
            ));
        }
        if let Some(inv) = &self.coverage.expected_inventory
            && inv.trim().is_empty()
        {
            return Err(PolicyError::Validation(
                "coverage.expected_inventory cannot be empty".into(),
            ));
        }
        if let Some(dp) = self.coverage.default_policy
            && matches!(dp, RulePolicy::HumanOnly | RulePolicy::Internal)
        {
            return Err(PolicyError::Validation(
                "coverage.default_policy can only be `expose` or `restricted`".into(),
            ));
        }

        let mut seen_patterns = BTreeSet::new();
        for pat in &self.coverage.expose {
            if pat.trim().is_empty() {
                return Err(PolicyError::Validation(
                    "coverage.expose pattern cannot be empty".into(),
                ));
            }
            if !seen_patterns.insert(pat.clone()) {
                return Err(PolicyError::Validation(format!(
                    "duplicate policy pattern `{pat}` across coverage sections"
                )));
            }
        }
        for (label, map) in [
            ("restricted", &self.coverage.restricted),
            ("human_only", &self.coverage.human_only),
            ("internal", &self.coverage.internal),
        ] {
            for (pat, reason) in map {
                if pat.trim().is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "coverage.{label} pattern cannot be empty"
                    )));
                }
                if reason.trim().is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "coverage.{label} rule `{pat}` requires a non-empty reason"
                    )));
                }
                if !seen_patterns.insert(pat.clone()) {
                    return Err(PolicyError::Validation(format!(
                        "duplicate policy pattern `{pat}` across coverage sections"
                    )));
                }
            }
        }

        if let Some(m) = &self.manifest {
            for op in &m.operations {
                if op.id.is_empty() || op.module.is_empty() || op.handler.is_empty() {
                    return Err(PolicyError::Validation(
                        "manifest operation id, module, and handler cannot be empty".into(),
                    ));
                }
                if op.axp.iter().any(|a| a.is_empty()) {
                    return Err(PolicyError::Validation(format!(
                        "manifest operation `{}` contains empty axp capability string",
                        op.id
                    )));
                }
                if matches!(
                    op.exposure,
                    RulePolicy::HumanOnly | RulePolicy::Restricted | RulePolicy::Internal
                ) && op.reason.as_deref().unwrap_or("").trim().is_empty()
                {
                    return Err(PolicyError::Validation(format!(
                        "manifest operation `{}` with exposure {:?} requires non-empty `reason`",
                        op.id, op.exposure
                    )));
                }
            }
        }
        Ok(())
    }

    /// Resolve matching policy rule for an operation ID using deterministic specificity:
    /// `(is_exact, non_wildcard_segments, literal_chars, policy_priority)`.
    /// Stricter policies (`internal` > `human_only` > `restricted` > `expose`) win ties.
    #[must_use]
    pub fn resolve_operation(&self, op_id: &str) -> Option<MatchedRule> {
        type RuleRank = (u8, usize, usize, u8);
        let mut best: Option<(RuleRank, MatchedRule)> = None;

        let mut consider = |pat: &str, policy: RulePolicy, reason: Option<&str>, prio: u8| {
            if glob_match_segments(pat, op_id, '.') {
                let spec = specificity_key(pat, '.');
                let key = (spec.0, spec.1, spec.2, prio);
                if best.as_ref().is_none_or(|(b, _)| key > *b) {
                    best = Some((
                        key,
                        MatchedRule {
                            pattern: pat.to_string(),
                            policy,
                            reason: reason.map(ToString::to_string),
                        },
                    ));
                }
            }
        };

        for pat in &self.coverage.expose {
            consider(pat, RulePolicy::Expose, None, 1);
        }
        for (pat, reason) in &self.coverage.restricted {
            consider(pat, RulePolicy::Restricted, Some(reason), 2);
        }
        for (pat, reason) in &self.coverage.human_only {
            consider(pat, RulePolicy::HumanOnly, Some(reason), 3);
        }
        for (pat, reason) in &self.coverage.internal {
            consider(pat, RulePolicy::Internal, Some(reason), 4);
        }

        best.map(|(_, m)| m)
    }

    /// Check whether a relative `/`-separated path is excluded by `coverage.exclude_paths`.
    #[must_use]
    pub fn is_path_excluded(&self, rel_path: &str) -> bool {
        if rel_path.contains('\\') {
            let norm = rel_path.replace('\\', "/");
            self.coverage
                .exclude_paths
                .iter()
                .any(|pat| glob_match_segments(pat, &norm, '/'))
        } else {
            self.coverage
                .exclude_paths
                .iter()
                .any(|pat| glob_match_segments(pat, rel_path, '/'))
        }
    }
}

/// Deterministic specificity key `(is_exact, non_wildcard_segments, literal_chars)`.
#[must_use]
pub fn specificity_key(pattern: &str, sep: char) -> (u8, usize, usize) {
    let has_wild = pattern.contains('*') || pattern.contains('?');
    let is_exact = u8::from(!has_wild);
    let non_wild_segs = pattern
        .split(sep)
        .filter(|s| !s.is_empty() && !s.contains('*') && !s.contains('?'))
        .count();
    let literal_chars = pattern
        .chars()
        .filter(|&c| c != '*' && c != '?' && c != sep)
        .count();
    (is_exact, non_wild_segs, literal_chars)
}

/// Segment-aware glob matching in O(|pattern| * |text|) time (no exponential backtracking):
/// - `*` matches any chars within one segment (never crosses `sep`).
/// - `**` matches zero or more whole segments.
/// - `?` matches any single char within one segment.
#[must_use]
pub fn glob_match_segments(pattern: &str, text: &str, sep: char) -> bool {
    let p: Vec<&str> = pattern.split(sep).collect();
    let t: Vec<&str> = text.split(sep).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut globstar_pi, mut globstar_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == "**" {
            globstar_pi = Some(pi);
            globstar_ti = ti;
            pi += 1;
        } else if pi < p.len() && match_single_seg(p[pi], t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(gp) = globstar_pi {
            pi = gp + 1;
            globstar_ti += 1;
            ti = globstar_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == "**" {
        pi += 1;
    }
    pi == p.len()
}

fn match_single_seg(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_segments_dot_and_slash() {
        assert!(glob_match_segments("auth.*", "auth.login", '.'));
        assert!(!glob_match_segments("auth.*", "auth.oauth.login", '.'));
        assert!(glob_match_segments("auth.**", "auth.oauth.login", '.'));
        assert!(glob_match_segments("auth.**", "auth", '.'));
        assert!(glob_match_segments("**/tests/**", "a/b/tests/foo.rs", '/'));
        assert!(glob_match_segments(
            "**/tests/**",
            "tests/integration.rs",
            '/'
        ));
        assert!(glob_match_segments("**/*_test.rs", "src/foo_test.rs", '/'));
        assert!(!glob_match_segments("src/*.rs", "src/sub/foo.rs", '/'));
    }

    #[test]
    fn compact_policy_precedence_prefers_exact_over_wildcard() {
        let toml = r#"
[coverage]
mode = "auto"
default_policy = "expose"
expose = ["auth.session.status"]

[coverage.restricted]
"auth.*" = "auth requires approval"

[coverage.human_only]
"auth.biometric.**" = "biometric needs physical presence"
"#;
        let pol = ExposurePolicy::from_toml_str(toml).expect("valid compact policy");
        assert_eq!(
            pol.resolve_operation("auth.session.status")
                .map(|m| m.policy),
            Some(RulePolicy::Expose)
        );
        assert_eq!(
            pol.resolve_operation("auth.login").map(|m| m.policy),
            Some(RulePolicy::Restricted)
        );
        assert_eq!(
            pol.resolve_operation("auth.biometric.enroll")
                .map(|m| m.policy),
            Some(RulePolicy::HumanOnly)
        );
    }

    #[test]
    fn rejects_missing_reason_on_non_expose_and_rejects_legacy_operations() {
        let bad_reason = r#"
[coverage]
mode = "auto"

[coverage.human_only]
"auth.login" = "   "
"#;
        assert!(ExposurePolicy::from_toml_str(bad_reason).is_err());

        let legacy = r#"
[coverage]
mode = "auto"

[[operations]]
match = "auth.login"
policy = "restricted"
reason = "old syntax"
"#;
        assert!(ExposurePolicy::from_toml_str(legacy).is_err());
    }

    #[test]
    fn loads_compact_expected_inventory_directory() {
        let dir = std::env::temp_dir().join(format!("axp-compact-inv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("tabs.toml"),
            r#"
module = "tabs"
expose = ["browser.tabs.create", "browser.tabs.list"]

[restricted]
"browser.tabs.close_all" = "Bulk destructive close"
"#,
        )
        .unwrap();
        let ops = load_expected_inventory(&dir).expect("load compact inventory");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0].id, "browser.tabs.create");
        assert_eq!(ops[0].module, "tabs");
        assert_eq!(ops[0].policy, Some(RulePolicy::Expose));
        assert_eq!(ops[2].id, "browser.tabs.close_all");
        assert_eq!(ops[2].policy, Some(RulePolicy::Restricted));
    }
}
