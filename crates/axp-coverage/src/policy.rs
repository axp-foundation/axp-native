//! Exposure policy (`axp-coverage.toml`) parser, glob matcher, and precedence resolver.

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
    pub source: Vec<String>,
    #[serde(default = "default_exclude_paths")]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub fail_on_policy_violation: bool,
    #[serde(default)]
    pub manifest_path: Option<String>,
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
            source: Vec::new(),
            exclude_paths: default_exclude_paths(),
            fail_on_policy_violation: true,
            manifest_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRule {
    #[serde(rename = "match")]
    pub pattern: String,
    pub policy: RulePolicy,
    #[serde(default)]
    pub reason: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExposurePolicy {
    #[serde(default)]
    pub coverage: CoverageSection,
    #[serde(default)]
    pub operations: Vec<OperationRule>,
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
            return Err(PolicyError::Validation("coverage.source entries cannot be empty".into()));
        }
        if self.coverage.exclude_paths.iter().any(|s| s.is_empty()) {
            return Err(PolicyError::Validation("coverage.exclude_paths entries cannot be empty".into()));
        }
        if let Some(mp) = &self.coverage.manifest_path
            && mp.is_empty()
        {
            return Err(PolicyError::Validation("coverage.manifest_path cannot be empty".into()));
        }
        for rule in &self.operations {
            if rule.pattern.is_empty() {
                return Err(PolicyError::Validation("operation match pattern cannot be empty".into()));
            }
            if matches!(
                rule.policy,
                RulePolicy::HumanOnly | RulePolicy::Restricted | RulePolicy::Internal
            ) && rule.reason.as_deref().unwrap_or("").trim().is_empty()
            {
                return Err(PolicyError::Validation(format!(
                    "rule `{}` with policy {:?} requires non-empty `reason`",
                    rule.pattern, rule.policy
                )));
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
    /// `(is_exact, non_wildcard_segments, literal_chars)`, ties broken by last rule.
    #[must_use]
    pub fn resolve_operation(&self, op_id: &str) -> Option<MatchedRule> {
        let mut best: Option<((u8, usize, usize, usize), &OperationRule)> = None;
        for (idx, rule) in self.operations.iter().enumerate() {
            if glob_match_segments(&rule.pattern, op_id, '.') {
                let spec = specificity_key(&rule.pattern, '.');
                let key = (spec.0, spec.1, spec.2, idx);
                if best.is_none_or(|(b, _)| key > b) {
                    best = Some((key, rule));
                }
            }
        }
        best.map(|(_, r)| MatchedRule {
            pattern: r.pattern.clone(),
            policy: r.policy,
            reason: r.reason.clone(),
        })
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
    fn glob_segment_semantics() {
        assert!(glob_match_segments("cad.feature.*", "cad.feature.extrude", '.'));
        assert!(!glob_match_segments("cad.*", "cad.feature.extrude", '.'));
        assert!(glob_match_segments("cad.**", "cad.feature.extrude", '.'));
        assert!(glob_match_segments("tests/**", "tests/a/b.rs", '/'));
        assert!(glob_match_segments("tests/**", "tests/unit.rs", '/'));
    }

    #[test]
    fn precedence_prefers_exact_then_specificity_then_last() {
        let toml = r#"
[coverage]
mode = "auto"

[[operations]]
match = "cad.**"
policy = "expose"

[[operations]]
match = "cad.admin.*"
policy = "human_only"
reason = "admin only"

[[operations]]
match = "cad.admin.ping"
policy = "expose"
"#;
        let pol = ExposurePolicy::from_toml_str(toml).unwrap();
        assert_eq!(pol.resolve_operation("cad.feature.extrude").unwrap().policy, RulePolicy::Expose);
        assert_eq!(pol.resolve_operation("cad.admin.reset").unwrap().policy, RulePolicy::HumanOnly);
        assert_eq!(pol.resolve_operation("cad.admin.ping").unwrap().policy, RulePolicy::Expose);
    }

    #[test]
    fn internal_requires_reason() {
        let toml = r#"
[coverage]
mode = "auto"

[[operations]]
match = "internal.*"
policy = "internal"
"#;
        assert!(ExposurePolicy::from_toml_str(toml).is_err());
    }
}
