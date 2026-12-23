//! Unified project configuration (`axp.toml`) for `axp-assess`.
//!
//! Trust boundary: `axp.toml` supplies operational developer ergonomics only (app metadata,
//! safe conformance tool declaration, disposable fixture/plan paths, and optional `[coverage]`
//! policy). It NEVER carries trust roots, signatures, expected certification digests,
//! self-audit assertions, or verdicts. Explicit CLI flags always override `axp.toml`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceConfigSection {
    /// Safe side-effect-free capability name for `axp-conformance --tool`.
    #[serde(default)]
    pub tool: Option<String>,
    /// JSON-compatible parameter object/value for `axp-conformance --tool-params`.
    #[serde(default)]
    pub tool_params: Option<serde_json::Value>,
    /// Optional capability that reads a file at one path parameter (`--read-tool`).
    #[serde(default)]
    pub read_tool: Option<String>,
    /// Parameter name for `read_tool` (`--read-tool-path-param`).
    #[serde(default)]
    pub read_tool_path_param: Option<String>,
    /// Explicitly run protocol-only conformance (`--no-tools`; capped at `compatible` tier).
    #[serde(default)]
    pub no_tools: bool,
    /// Additional raw arguments forwarded to `axp-conformance`.
    #[serde(default)]
    pub extra_args: Vec<String>,
}

impl ConformanceConfigSection {
    /// Convert `[conformance]` settings into `axp-conformance` CLI arguments.
    pub fn to_cli_args(&self) -> Result<Vec<String>, String> {
        if self.no_tools && (self.tool.is_some() || self.read_tool.is_some()) {
            return Err(
                "axp.toml [conformance]: `no_tools = true` cannot be combined with `tool` or `read_tool`"
                    .into(),
            );
        }
        let mut args = Vec::new();
        if self.no_tools {
            args.push("--no-tools".to_string());
        }
        if let Some(ref tool) = self.tool {
            if tool.trim().is_empty() {
                return Err("axp.toml [conformance]: `tool` cannot be empty".into());
            }
            args.push("--tool".to_string());
            args.push(tool.clone());
        }
        if let Some(ref params) = self.tool_params {
            if self.tool.is_none() {
                return Err(
                    "axp.toml [conformance]: `tool_params` requires `tool` to be set".into(),
                );
            }
            let encoded = serde_json::to_string(params)
                .map_err(|e| format!("axp.toml [conformance].tool_params: {e}"))?;
            args.push("--tool-params".to_string());
            args.push(encoded);
        }
        if let Some(ref rt) = self.read_tool {
            if rt.trim().is_empty() {
                return Err("axp.toml [conformance]: `read_tool` cannot be empty".into());
            }
            args.push("--read-tool".to_string());
            args.push(rt.clone());
        }
        if let Some(ref rtp) = self.read_tool_path_param {
            if rtp.trim().is_empty() {
                return Err(
                    "axp.toml [conformance]: `read_tool_path_param` cannot be empty".into(),
                );
            }
            args.push("--read-tool-path-param".to_string());
            args.push(rtp.clone());
        }
        args.extend(self.extra_args.iter().cloned());
        Ok(args)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentConfigSection {
    /// Path (relative to `axp.toml` directory) to a disposable `BehaviouralFixturePlan` JSON.
    #[serde(default)]
    pub fixture_plan: Option<PathBuf>,
    /// Path (relative to `axp.toml` directory) to a `CounterfactualChallengePlan` JSON.
    #[serde(default)]
    pub counterfactual_plan: Option<PathBuf>,
    /// Path (relative to `axp.toml` directory) to a `RestartProbeSpec` JSON.
    #[serde(default)]
    pub restart_spec: Option<PathBuf>,
    /// Capability grants to request in `session.open`.
    #[serde(default)]
    pub grants: Vec<String>,
    /// Explicit typed resources (`<kind>:<id>`) for `session.open`.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Open resource-free AXP sessions (`"resources": []`).
    #[serde(default)]
    pub no_resources: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxpConfig {
    #[serde(default)]
    pub app: AppConfig,
    #[serde(default)]
    pub conformance: ConformanceConfigSection,
    #[serde(default)]
    pub assessment: AssessmentConfigSection,
    #[cfg(feature = "coverage")]
    #[serde(default)]
    pub coverage: axp_coverage::CoverageSection,
    #[cfg(not(feature = "coverage"))]
    #[serde(default)]
    pub coverage: Option<toml::Value>,
    #[cfg(feature = "coverage")]
    #[serde(default)]
    pub manifest: Option<axp_coverage::ManifestSection>,
    #[cfg(not(feature = "coverage"))]
    #[serde(default)]
    pub manifest: Option<toml::Value>,
}

#[derive(Debug, Clone)]
pub struct LoadedAxpConfig {
    #[cfg(feature = "coverage")]
    pub path: PathBuf,
    pub base_dir: PathBuf,
    pub config: AxpConfig,
}

impl LoadedAxpConfig {
    /// Resolve a path relative to the directory containing `axp.toml`.
    pub fn resolve_path(&self, rel: &Path) -> PathBuf {
        if rel.is_absolute() {
            rel.to_path_buf()
        } else {
            self.base_dir.join(rel)
        }
    }

    #[cfg(feature = "coverage")]
    pub fn exposure_policy(&self) -> Result<axp_coverage::ExposurePolicy, String> {
        axp_coverage::ExposurePolicy::from_sections(
            self.config.coverage.clone(),
            self.config.manifest.clone(),
        )
        .map_err(|e| format!("policy {}: {e}", self.path.display()))
    }
}

impl AxpConfig {
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        let parsed: Self = toml::from_str(raw).map_err(|e| format!("parse axp.toml: {e}"))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<(), String> {
        let _ = self.conformance.to_cli_args()?;
        if self.assessment.no_resources && !self.assessment.resources.is_empty() {
            return Err(
                "axp.toml [assessment]: `no_resources = true` cannot be combined with `resources`"
                    .into(),
            );
        }
        #[cfg(feature = "coverage")]
        {
            axp_coverage::ExposurePolicy::from_sections(
                self.coverage.clone(),
                self.manifest.clone(),
            )
            .map_err(|e| format!("axp.toml [coverage]: {e}"))?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<LoadedAxpConfig, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let config = Self::from_toml_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Ok(LoadedAxpConfig {
            #[cfg(feature = "coverage")]
            path: path.to_path_buf(),
            base_dir,
            config,
        })
    }

    /// Discover `axp.toml` from explicit `--config`, or `<repo>/axp.toml`, or `./axp.toml`.
    /// An explicitly supplied path that does not exist or fails to parse returns an error.
    pub fn discover(
        explicit: Option<&Path>,
        repo_dir: Option<&Path>,
    ) -> Result<Option<LoadedAxpConfig>, String> {
        if let Some(p) = explicit {
            return Self::load(p).map(Some);
        }
        if let Some(repo) = repo_dir {
            let candidate = repo.join("axp.toml");
            if candidate.is_file() {
                return Self::load(&candidate).map(Some);
            }
        }
        let cwd_candidate = Path::new("axp.toml");
        if cwd_candidate.is_file() {
            return Self::load(cwd_candidate).map(Some);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unified_axp_toml_and_builds_conformance_args() {
        let raw = r#"
[app]
org = "ml-rust"
name = "axp-browser"
version = "0.1.0"
repository = "https://github.com/ml-rust/axp-browser"

[conformance]
tool = "browser.tabs"
tool_params = { action = "list" }

[assessment]
fixture_plan = "axp/fixture-plan.json"
counterfactual_plan = "axp/counterfactual.json"
restart_spec = "axp/restart.json"
grants = ["tool:browser.tabs"]
resources = ["workspace:default"]

[coverage]
mode = "hybrid"
default_policy = "expose"
exclude_paths = ["target/**", "**/tests/**"]
expose = ["browser.tabs.*"]

[coverage.internal]
"cli.bench_*" = "Internal benchmark harness"

[coverage.restricted]
"browser.clipboard.read" = "Requires explicit human approval"
"#;
        let cfg = AxpConfig::from_toml_str(raw).expect("valid axp.toml");
        assert_eq!(cfg.app.org.as_deref(), Some("ml-rust"));
        assert_eq!(cfg.app.name.as_deref(), Some("axp-browser"));
        let args = cfg.conformance.to_cli_args().expect("conformance args");
        assert_eq!(
            args,
            vec![
                "--tool",
                "browser.tabs",
                "--tool-params",
                r#"{"action":"list"}"#,
            ]
        );
        assert_eq!(
            cfg.assessment.fixture_plan.as_deref(),
            Some(Path::new("axp/fixture-plan.json"))
        );
    }

    #[test]
    fn rejects_unknown_or_trust_bypass_fields_in_axp_toml() {
        let bad_trust = r#"
[app]
name = "demo"
trust_policy = "evil.json"
"#;
        assert!(AxpConfig::from_toml_str(bad_trust).is_err());

        let bad_conflict = r#"
[conformance]
no_tools = true
tool = "demo.ping"
"#;
        assert!(AxpConfig::from_toml_str(bad_conflict).is_err());

        let bad_legacy_ops = r#"
[coverage]
mode = "auto"

[[operations]]
match = "cli.foo"
policy = "internal"
reason = "legacy"
"#;
        assert!(AxpConfig::from_toml_str(bad_legacy_ops).is_err());
    }
}
