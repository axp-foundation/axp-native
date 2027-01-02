//! `axp-assess` CLI — AXP Native 1.0 schema/rubric verifier and optional AXP Coverage 1.0 runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axp_assess::{
    AUDIT_REPORT_SCHEMA, COVERAGE_REPORT_SCHEMA, EXPOSURE_POLICY_SCHEMA, EvidenceBundleKind,
    PROFILE_SCHEMA, RUBRIC_JSON, anas, calibrate, config, evidence, ledger, mutation_calibration,
    probes, scenarios, supervisor, trust, ux_check, verify_audit_report_semantics_with_policy,
    verify_evidence_bundle,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

#[derive(Parser)]
#[command(
    name = "axp-assess",
    version,
    about = "AXP Native 1.0 certification verifier and optional AXP Coverage 1.0 analyzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Run live black-box AXP 1.0.0 Platinum probes against an AXP server endpoint.
    Test {
        /// Base URL of the running AXP 1.0.0 server (e.g., `http://127.0.0.1:7777`).
        endpoint: String,
        /// Optional bootstrap bearer token for `session.open`.
        #[arg(long)]
        token: Option<String>,
        /// Workspace ID passed to `session.open` when `--resource`/`--no-resources` are omitted.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// Explicit typed AXP resource(s) for `session.open` as `<kind>:<id>` (repeatable).
        #[arg(long = "resource")]
        resources: Vec<String>,
        /// Open resource-free AXP sessions (`"resources": []`).
        #[arg(long)]
        no_resources: bool,
        /// Optional path to unified `axp.toml` (auto-discovered from `--repo` or cwd).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Organization slug for the emitted audit report (overrides `axp.toml` `[app].org`).
        #[arg(long)]
        org: Option<String>,
        /// Application name for the emitted audit report (overrides `axp.toml` `[app].name`).
        #[arg(long)]
        app: Option<String>,
        /// Application version string (overrides `axp.toml` `[app].version`).
        #[arg(long)]
        version: Option<String>,
        /// Assessed Git commit SHA (40 hex chars).
        #[arg(long, default_value = "0000000000000000000000000000000000000000")]
        commit_sha: String,
        /// Source repository URL (overrides `axp.toml` `[app].repository`).
        #[arg(long)]
        repository: Option<String>,
        /// HTTP request timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Attest that `axp-conformance` passed for this build.
        #[arg(long)]
        conformance_passed: bool,
        /// Attest that `axp-conformance` is wired into CI.
        #[arg(long)]
        ci_wired: bool,
        /// Capability grants to request in `session.open` (repeatable, e.g., `--grant tool:calibr.doc.eval`).
        #[arg(long = "grant")]
        grants: Vec<String>,
        /// Optional path to `LocalEndpointManifest` file for 0700/0600 permission verification.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional path to 2-session Blind Agent + Independent Checker trace JSON (`SelfAuditTrace`).
        #[arg(long)]
        self_audit: Option<PathBuf>,
        /// Optional path to the target repository root for live CI workflow (`HI-2`) and `HI-3` verification.
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Optional path to a pinned `axp-conformance` binary to execute directly for `HI-1`.
        #[arg(long)]
        conformance_bin: Option<PathBuf>,
        /// Safe side-effect-free capability for `axp-conformance --tool` (overrides `axp.toml` `[conformance].tool`).
        #[arg(long)]
        conformance_tool: Option<String>,
        /// JSON params for `--conformance-tool` (overrides `axp.toml` `[conformance].tool_params`).
        #[arg(long)]
        conformance_tool_params: Option<String>,
        /// Extra arguments forwarded to `--conformance-bin` (repeatable, e.g. `--conformance-arg=--no-tools`).
        #[arg(long = "conformance-arg")]
        conformance_args: Vec<String>,
        /// Optional path to bound `ConformanceEvidence` JSON for `HI-1`.
        #[arg(long)]
        conformance_evidence: Option<PathBuf>,
        /// Optional path to portable `CiEvidence` JSON (with branch protection) for `HI-2`.
        #[arg(long)]
        ci_evidence: Option<PathBuf>,
        /// Optional path to `ScenarioEvidence` JSON emitted by `axp-assess run-scenarios`.
        #[arg(long)]
        scenario_evidence: Option<PathBuf>,
        /// Optional expected executable SHA-256 digest (`sha256:...`) required on `--scenario-evidence`.
        #[arg(long)]
        expected_executable_sha256: Option<String>,
        /// Optional expected scenario suite SHA-256 digest (`sha256:...`) required on `--scenario-evidence`.
        #[arg(long)]
        expected_scenario_suite_sha256: Option<String>,
        /// Optional expected fixture digest (`sha256:...`) required on `--scenario-evidence`.
        #[arg(long)]
        expected_fixture_digest: Option<String>,
        /// Optional expected assessment run ID required on `--scenario-evidence`.
        #[arg(long)]
        expected_run_id: Option<String>,
        /// Optional verifier `trust-policy.json` to authenticate `--conformance-evidence`, `--ci-evidence`, and `--scenario-evidence`.
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        /// Optional assessor-owned `BehaviouralFixturePlan` JSON authorizing isolated disposable behavioural probes (D5/D7/D8).
        #[arg(long)]
        fixture_plan: Option<PathBuf>,
        /// Optional independently verified `RecoveryEvidence` JSON emitted by `axp-assess probe-restart` (Section H).
        #[arg(long)]
        recovery_evidence: Option<PathBuf>,
        /// Optional independently verified `ExternalAssessmentEvidence` JSON (blind-agent, GUI/perception, interaction traces).
        #[arg(long)]
        external_evidence: Option<PathBuf>,
        /// Optional file containing a 64-char hex Ed25519 signing seed (`-` for stdin) to sign and promote an `E2` report to `verification.status = "verified"`.
        #[arg(long)]
        sign_key_file: Option<PathBuf>,
        /// Optional environment variable name holding a 64-char hex Ed25519 signing seed for `E2` report promotion.
        #[arg(long)]
        sign_key_env: Option<String>,
        /// Signer key ID matching `trust-policy.json` when `--sign-key-file` or `--sign-key-env` is set.
        #[arg(long)]
        sign_key_id: Option<String>,
        /// OIDC issuer URL recorded in `verification.provenance` when signing an `E2` report.
        #[arg(long)]
        sign_issuer: Option<String>,
        /// CI workflow identifier recorded in `verification.provenance` when signing an `E2` report.
        #[arg(long)]
        sign_workflow: Option<String>,
        /// CI run identifier recorded in `verification.provenance` when signing an `E2` report.
        #[arg(long)]
        sign_run_id: Option<String>,
        /// Credential expiry (`YYYY-MM-DDTHH:MM:SSZ`) recorded at top-level `valid_until` when signing an `E2` report.
        #[arg(long)]
        sign_valid_until: Option<String>,
        /// Emit schema-valid JSON audit report to stdout.
        #[arg(long)]
        json: bool,
        /// Write schema-valid JSON audit report to a file.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Export a schema-valid public `profile.json` from an `audit-report.json`.
    Profile {
        /// Input `audit-report.json` path.
        audit_report: PathBuf,
        /// Short app tagline (1..=160 chars).
        #[arg(long, default_value = "AXP Native application")]
        tagline: String,
        /// Directory category.
        #[arg(long, default_value = "developer-tools")]
        category: String,
        /// SPDX license identifier.
        #[arg(long, default_value = "Apache-2.0")]
        license: String,
        /// Public evidence report URL.
        #[arg(long, default_value = "https://axp.dev/evidence/example")]
        evidence_url: String,
        /// Optional verifier `trust-policy.json` (required when exporting a `verified` report).
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        /// Output file path (stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Print the embedded AXP Native 1.0 Platinum rubric summary.
    Rubric {
        /// Output raw JSON rubric.
        #[arg(long)]
        json: bool,
    },
    /// Validate a JSON/TOML artifact against the embedded AXP Native 1.0 schemas and trust policy.
    Verify {
        /// Schema kind to validate against.
        #[arg(value_enum)]
        kind: SchemaKind,
        /// Path to the JSON or TOML file.
        file: PathBuf,
        /// Path to verifier-controlled `trust-policy.json` (required for `verification.status == "verified"`).
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        /// Optional RFC 3339 UTC timestamp override for deterministic expiry verification.
        #[arg(long)]
        now: Option<String>,
    },
    /// Sign an `audit-report.json` with an Ed25519 key loaded securely from a file, stdin (`-`), or env var.
    Sign {
        /// Path to the input `audit-report.json`.
        report: PathBuf,
        /// File containing a 64-char hex Ed25519 signing seed (`-` for stdin).
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Environment variable name holding a 64-char hex Ed25519 signing seed (defaults to `AXP_SIGNING_KEY_HEX` if neither flag is set).
        #[arg(long)]
        key_env: Option<String>,
        /// Key ID matching an entry in `trust-policy.json`.
        #[arg(long)]
        key_id: String,
        /// OIDC issuer URL.
        #[arg(long)]
        issuer: String,
        /// CI workflow filename or identifier.
        #[arg(long)]
        workflow: String,
        /// CI run identifier.
        #[arg(long)]
        run_id: String,
        /// Optional credential expiry (`YYYY-MM-DDTHH:MM:SSZ`).
        #[arg(long)]
        valid_until: Option<String>,
        /// Output file path (overwrites input if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Execute a declarative `scenario.schema.json` suite against a live AXP 1.0 endpoint.
    RunScenarios {
        /// Base URL of the running AXP 1.0 server.
        endpoint: String,
        /// Path to the declarative scenario JSON file.
        scenarios: PathBuf,
        /// Optional bootstrap bearer token.
        #[arg(long)]
        token: Option<String>,
        /// Workspace ID when `--resource`/`--no-resources` are omitted.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// Explicit typed AXP resource(s) for `session.open` as `<kind>:<id>` (repeatable).
        #[arg(long = "resource")]
        resources: Vec<String>,
        /// Open resource-free AXP sessions (`"resources": []`).
        #[arg(long)]
        no_resources: bool,
        /// Timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Optional candidate Git commit SHA to bind into emitted `ScenarioEvidence`.
        #[arg(long)]
        commit_sha: Option<String>,
        /// Optional candidate executable SHA-256 digest (`sha256:...`) to bind into `ScenarioEvidence`.
        #[arg(long)]
        executable_sha256: Option<String>,
        /// Optional explicit assessment run ID to bind into emitted `ScenarioEvidence`.
        #[arg(long)]
        run_id: Option<String>,
        /// Optional fixture digest (`sha256:...`) to bind into `ScenarioEvidence`.
        #[arg(long)]
        fixture_digest: Option<String>,
        /// Optional file containing a 64-char hex Ed25519 signing seed (`-` for stdin) to authenticate emitted `ScenarioEvidence`.
        #[arg(long)]
        sign_key_file: Option<PathBuf>,
        /// Optional environment variable name holding a 64-char hex Ed25519 signing seed to authenticate emitted `ScenarioEvidence`.
        #[arg(long)]
        sign_key_env: Option<String>,
        /// Key ID matching `trust-policy.json` when signing emitted `ScenarioEvidence`.
        #[arg(long)]
        key_id: Option<String>,
        /// Optional output path for `ScenarioEvidence` JSON.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Execute a seeded counterfactual challenge plan (`mutable` or `read_only`) against a live AXP 1.0 endpoint.
    RunCounterfactual {
        /// Generate a fresh assessor seed for a mutable string setter (omit value_b and value_c).
        #[arg(long)]
        fresh: bool,
        /// Base URL of the running AXP 1.0 server.
        endpoint: String,
        /// Path to the `CounterfactualChallengePlan` JSON file (defaults to `axp.toml` `[assessment].counterfactual_plan`).
        plan: Option<PathBuf>,
        /// Optional path to unified `axp.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional bootstrap bearer token.
        #[arg(long)]
        token: Option<String>,
        /// Workspace ID when `--resource`/`--no-resources` are omitted.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// Explicit typed AXP resource(s) for `session.open` as `<kind>:<id>` (repeatable).
        #[arg(long = "resource")]
        resources: Vec<String>,
        /// Open resource-free AXP sessions (`"resources": []`).
        #[arg(long)]
        no_resources: bool,
        /// Timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Optional candidate Git commit SHA to bind into emitted `ScenarioEvidence`.
        #[arg(long)]
        commit_sha: Option<String>,
        /// Optional candidate executable SHA-256 digest (`sha256:...`).
        #[arg(long)]
        executable_sha256: Option<String>,
        /// Optional fixture digest (`sha256:...`).
        #[arg(long)]
        fixture_digest: Option<String>,
        /// Optional file containing a 64-char hex Ed25519 signing seed (`-` for stdin) to authenticate emitted `ScenarioEvidence`.
        #[arg(long)]
        sign_key_file: Option<PathBuf>,
        /// Optional environment variable name holding a 64-char hex Ed25519 signing seed to authenticate emitted `ScenarioEvidence`.
        #[arg(long)]
        sign_key_env: Option<String>,
        /// Key ID matching `trust-policy.json` when signing emitted `ScenarioEvidence`.
        #[arg(long)]
        key_id: Option<String>,
        /// Optional output path for `ScenarioEvidence` JSON.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run the AXP Native Scoring calibration pipeline across one or more `audit-report.json` files.
    Calibrate {
        /// Input `audit-report.json` file paths.
        reports: Vec<PathBuf>,
        /// Optional verifier-controlled `trust-policy.json` to authenticate `verified` reports.
        #[arg(long)]
        trust_policy: Option<PathBuf>,
        /// Optional output path for the calibration report JSON.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run a disposable supervised crash-restart durability probe over AXP 1.0 (Section G).
    ProbeRestart {
        /// Path to `RestartProbeSpec` JSON (defaults to `axp.toml` `[assessment].restart_spec`).
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Optional path to unified `axp.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional output path for `RestartProbeOutcome` JSON.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run the 60-case assessor mutation calibration suite (48 defects and 12 positive controls).
    CalibrateMutations {
        /// Optional path to write the JSON `MutationCalibrationReport`.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Explain why each check (or one specific check) passed, failed, was unverified, or was excluded.
    Explain {
        /// Report path, ANAS chapter or child, AF failure, HI invariant, rubric ID or surface:NAME.
        report: PathBuf,
        /// Print JSON instead of formatted text.
        #[arg(long)]
        json: bool,
        /// Optional specific rubric check ID (e.g. `d7.reversible_mutations`).
        #[arg(long)]
        check: Option<String>,
    },
    /// Validate the obligation-level ledger (`spec/ledger.json`) against embedded `rubric.json` and repo files.
    CheckLedger {
        /// Path to `spec/ledger.json`.
        #[arg(long, default_value = "spec/ledger.json")]
        ledger: PathBuf,
        /// Repository root for enforcement path existence checks.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Optional output path for the 51-check behavioural verification summary Markdown table (Section I).
        #[arg(long)]
        summary_markdown: Option<PathBuf>,
    },
    /// Run dev-loop UX integrity and optional user-defined UX rule checks (NOT Platinum certification).
    CheckUx {
        /// Base URL of a running AXP 1.0.0 server (mutually exclusive with `--profile` and `--ui-tree`/`--ux-audit`/`--state`).
        endpoint: Option<String>,
        /// Attach to an existing saved `axp` CLI profile (`<state-dir>/profiles/<NAME>.json`); never calls `session.close`.
        #[arg(long)]
        profile: Option<String>,
        /// Attach to an existing live session ID on `<ENDPOINT>` (requires `--cap-token-file` or `--cap-token-env`); never calls `session.close`.
        #[arg(long)]
        session_id: Option<String>,
        /// Path to a file containing the session capability token (`-` for stdin) for `--session-id`.
        #[arg(long)]
        cap_token_file: Option<PathBuf>,
        /// Environment variable name holding the session capability token for `--session-id`.
        #[arg(long)]
        cap_token_env: Option<String>,
        /// Allow an empty `ui-tree` (0 visible boxes with zero violations/contradictions) to pass.
        #[arg(long)]
        allow_empty_ui_tree: bool,
        /// Offline UI tree JSON file path (mutually exclusive with `<ENDPOINT>` and `--profile`).
        #[arg(long)]
        ui_tree: Option<PathBuf>,
        /// Optional offline UX audit JSON file path (mutually exclusive with `<ENDPOINT>`).
        #[arg(long)]
        ux_audit: Option<PathBuf>,
        /// Optional offline state JSON file path (`axp state snapshot`, `state.read_batch`, or single `state.read`).
        #[arg(long)]
        state: Option<PathBuf>,
        /// Explicit AXP `state://` URI for the UI tree (overrides `state://*/ui-tree` discovery).
        #[arg(long)]
        ui_tree_uri: Option<String>,
        /// Explicit AXP `state://` URI for the UX audit (overrides `state://*/ux-audit` discovery).
        #[arg(long)]
        ux_audit_uri: Option<String>,
        /// Optional JSON file containing user-defined UX rules (Layer 2).
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Optional bootstrap bearer token for live `session.open`.
        #[arg(long)]
        token: Option<String>,
        /// Workspace ID passed to `session.open` when `--resource`/`--no-resources` are omitted.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// Explicit typed AXP resource(s) for `session.open` as `<kind>:<id>` (repeatable).
        #[arg(long = "resource")]
        resources: Vec<String>,
        /// Open resource-free AXP sessions (`"resources": []`).
        #[arg(long)]
        no_resources: bool,
        /// HTTP request timeout in seconds for live mode.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Emit JSON report to stdout.
        #[arg(long)]
        json: bool,
        /// Write JSON report to a file.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run static AXP Coverage 1.0 analysis (independent of certification scoring).
    #[cfg(feature = "coverage")]
    Coverage {
        #[command(subcommand)]
        action: Option<CoverageSubcommand>,
        /// Target repository directory (default: current directory).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Override app/capability prefix (e.g., `--app browser` for `axp-browser`).
        #[arg(long, global = true)]
        app: Option<String>,
        /// Filter output to a single module.
        #[arg(long)]
        module: Option<String>,
        /// Optional path to `axp.toml` (auto-discovered at `<path>/axp.toml`).
        #[arg(long, global = true)]
        policy: Option<PathBuf>,
        /// Compare coverage against a Git ref (e.g., `main` or `HEAD~1`).
        #[arg(long)]
        diff: Option<String>,
        /// Emit schema-valid JSON report to stdout.
        #[arg(long)]
        json: bool,
        /// Write schema-valid JSON report to a file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Include `internal` operations in `operations[]`.
        #[arg(long)]
        include_internal: bool,
    },
}

#[cfg(feature = "coverage")]
#[derive(Subcommand)]
enum CoverageSubcommand {
    /// Explain discovery and AXP mapping details for one operation ID.
    Explain {
        /// Operation ID (e.g., `cli.eval` or `sketch.add_line`).
        operation_id: String,
        /// Target repository directory (default: current directory).
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum SchemaKind {
    AuditReport,
    Profile,
    CoverageReport,
    ExposurePolicy,
    ScenarioEvidence,
    ExternalEvidence,
    ConformanceEvidence,
    CiEvidence,
    RecoveryEvidence,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Test {
            endpoint,
            token,
            workspace,
            resources,
            no_resources,
            config,
            org,
            app,
            version,
            commit_sha,
            repository,
            timeout,
            conformance_passed,
            ci_wired,
            grants,
            manifest,
            self_audit,
            repo,
            conformance_bin,
            conformance_tool,
            conformance_tool_params,
            conformance_args,
            conformance_evidence,
            ci_evidence,
            scenario_evidence,
            expected_executable_sha256,
            expected_scenario_suite_sha256,
            expected_fixture_digest,
            expected_run_id,
            trust_policy,
            fixture_plan,
            recovery_evidence,
            external_evidence,
            sign_key_file,
            sign_key_env,
            sign_key_id,
            sign_issuer,
            sign_workflow,
            sign_run_id,
            sign_valid_until,
            json,
            output,
        } => {
            let loaded_cfg = config::AxpConfig::discover(config.as_deref(), repo.as_deref())?;
            let eff_org = org
                .or_else(|| loaded_cfg.as_ref().and_then(|c| c.config.app.org.clone()))
                .unwrap_or_else(|| "axp-foundation".to_string());
            let eff_app = app
                .or_else(|| loaded_cfg.as_ref().and_then(|c| c.config.app.name.clone()))
                .unwrap_or_else(|| "app".to_string());
            let eff_version = version
                .or_else(|| {
                    loaded_cfg
                        .as_ref()
                        .and_then(|c| c.config.app.version.clone())
                })
                .unwrap_or_else(|| "0.1.0".to_string());
            let eff_repository = repository
                .or_else(|| {
                    loaded_cfg
                        .as_ref()
                        .and_then(|c| c.config.app.repository.clone())
                })
                .unwrap_or_else(|| "https://github.com/axp-foundation/axp-native".to_string());

            let eff_resources = if !resources.is_empty() || no_resources {
                resources
            } else {
                loaded_cfg
                    .as_ref()
                    .map(|c| c.config.assessment.resources.clone())
                    .unwrap_or_default()
            };
            let eff_no_resources = if !eff_resources.is_empty() || no_resources {
                no_resources
            } else {
                loaded_cfg
                    .as_ref()
                    .is_some_and(|c| c.config.assessment.no_resources)
            };
            let eff_grants = if !grants.is_empty() {
                grants
            } else {
                loaded_cfg
                    .as_ref()
                    .map(|c| c.config.assessment.grants.clone())
                    .unwrap_or_default()
            };
            let eff_fixture_plan = fixture_plan.or_else(|| {
                loaded_cfg.as_ref().and_then(|c| {
                    c.config
                        .assessment
                        .fixture_plan
                        .as_deref()
                        .map(|p| c.resolve_path(p))
                })
            });

            // Build conformance args: explicit CLI flags override axp.toml [conformance].
            let mut eff_conformance_args = Vec::new();
            let cli_overrides_tool = conformance_tool.is_some()
                || conformance_args
                    .iter()
                    .any(|a| a == "--no-tools" || a == "--tool");
            if !cli_overrides_tool && let Some(ref c) = loaded_cfg {
                eff_conformance_args.extend(c.config.conformance.to_cli_args()?);
            }
            if let Some(tool) = conformance_tool {
                if tool.trim().is_empty() {
                    return Err("--conformance-tool cannot be empty".into());
                }
                eff_conformance_args.push("--tool".to_string());
                eff_conformance_args.push(tool);
            }
            if let Some(params) = conformance_tool_params {
                // Validate JSON syntax before passing to axp-conformance
                let _: Value = serde_json::from_str(&params)
                    .map_err(|e| format!("invalid --conformance-tool-params JSON: {e}"))?;
                eff_conformance_args.push("--tool-params".to_string());
                eff_conformance_args.push(params);
            }
            eff_conformance_args.extend(conformance_args);

            let report_signing = if let Some(signing_key_hex) =
                trust::load_optional_signing_key(sign_key_file.as_deref(), sign_key_env.as_deref())?
            {
                Some(probes::ReportSigningConfig {
                    signing_key_hex,
                    key_id: sign_key_id.ok_or_else(|| {
                        "--sign-key-id is required when signing an E2 report".to_string()
                    })?,
                    issuer: sign_issuer.ok_or_else(|| {
                        "--sign-issuer is required when signing an E2 report".to_string()
                    })?,
                    workflow: sign_workflow.ok_or_else(|| {
                        "--sign-workflow is required when signing an E2 report".to_string()
                    })?,
                    run_id: sign_run_id
                        .or_else(|| expected_run_id.clone())
                        .ok_or_else(|| {
                            "--sign-run-id (or --expected-run-id) is required when signing an E2 report"
                                .to_string()
                        })?,
                    valid_until: sign_valid_until,
                })
            } else {
                None
            };
            let res_spec = probes::SessionResourceSpec::from_cli(
                &eff_resources,
                eff_no_resources,
                &workspace,
            )?;
            run_test(
                probes::TestOptions {
                    endpoint,
                    token,
                    workspace,
                    resources: res_spec,
                    org: eff_org,
                    app: eff_app,
                    version: eff_version,
                    commit_sha,
                    repository: eff_repository,
                    timeout_secs: timeout,
                    conformance_passed,
                    ci_wired,
                    grants: eff_grants,
                    manifest_path: manifest,
                    self_audit_path: self_audit,
                    repo_path: repo,
                    conformance_bin,
                    conformance_args: eff_conformance_args,
                    conformance_evidence_path: conformance_evidence,
                    ci_evidence_path: ci_evidence,
                    scenario_evidence_path: scenario_evidence,
                    expected_executable_sha256,
                    expected_scenario_suite_sha256,
                    expected_fixture_digest,
                    expected_run_id,
                    trust_policy_path: trust_policy,
                    fixture_plan_path: eff_fixture_plan,
                    recovery_evidence_path: recovery_evidence,
                    external_evidence_path: external_evidence,
                    report_signing,
                },
                json,
                output.as_deref(),
            )
        }
        Commands::Profile {
            audit_report,
            tagline,
            category,
            license,
            evidence_url,
            trust_policy,
            output,
        } => run_profile(
            &audit_report,
            &tagline,
            &category,
            &license,
            &evidence_url,
            trust_policy.as_deref(),
            output.as_deref(),
        ),
        Commands::Rubric { json } => {
            if json {
                println!("{RUBRIC_JSON}");
                return Ok(ExitCode::SUCCESS);
            }
            let val: Value =
                serde_json::from_str(RUBRIC_JSON).map_err(|e| format!("invalid rubric: {e}"))?;
            println!(
                "AXP Native {} (wire protocol {})",
                val["standard_version"].as_str().unwrap_or("1.0.0"),
                val["protocol_version"].as_str().unwrap_or("1.0.0")
            );
            if let Some(invs) = val["platinum_invariants"].as_array() {
                println!("Platinum must-pass rules ({}):", invs.len());
                for inv in invs {
                    println!(
                        "  {} ({}): {}",
                        inv["code"].as_str().unwrap_or(""),
                        inv["id"].as_str().unwrap_or(""),
                        inv["summary"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify {
            kind,
            file,
            trust_policy,
            now,
        } => verify_file(kind, &file, trust_policy.as_deref(), now.as_deref()),
        Commands::Sign {
            report,
            key_file,
            key_env,
            key_id,
            issuer,
            workflow,
            run_id,
            valid_until,
            output,
        } => {
            let key_hex = trust::load_signing_key(key_file.as_deref(), key_env.as_deref())?;
            let raw = fs::read_to_string(&report)
                .map_err(|e| format!("read {}: {e}", report.display()))?;
            let mut val: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", report.display()))?;
            trust::ensure_signable(&val)?;
            trust::sign_report(
                &mut val,
                &key_hex,
                &key_id,
                &issuer,
                &workflow,
                &run_id,
                valid_until.as_deref(),
            )?;
            let serialized = serde_json::to_string_pretty(&val)
                .map_err(|e| format!("serialize signed report: {e}"))?;
            let dest = output.unwrap_or(report);
            fs::write(&dest, format!("{serialized}\n"))
                .map_err(|e| format!("write {}: {e}", dest.display()))?;
            println!("SIGNED: {}", dest.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::RunScenarios {
            endpoint,
            scenarios,
            token,
            workspace,
            resources,
            no_resources,
            timeout,
            commit_sha,
            executable_sha256,
            run_id,
            fixture_digest,
            sign_key_file,
            sign_key_env,
            key_id,
            output,
        } => {
            let res_spec =
                probes::SessionResourceSpec::from_cli(&resources, no_resources, &workspace)?;
            let raw = fs::read_to_string(&scenarios)
                .map_err(|e| format!("read {}: {e}", scenarios.display()))?;
            let suite: scenarios::ScenarioSuite = serde_json::from_str(&raw)
                .map_err(|e| format!("parse scenario suite {}: {e}", scenarios.display()))?;
            let ctx = scenarios::ScenarioRunContext {
                candidate_commit_sha: commit_sha,
                executable_sha256,
                assessment_run_id: run_id,
                fixture_digest,
                ..Default::default()
            };
            let mut ev = scenarios::run_scenario_suite_with_context(
                &endpoint,
                token.as_deref(),
                &res_spec,
                timeout,
                &suite,
                &ctx,
            )?;
            if let Some(sk) =
                trust::load_optional_signing_key(sign_key_file.as_deref(), sign_key_env.as_deref())?
            {
                let kid = key_id.as_deref().unwrap_or("scenario-runner");
                let payload = serde_json::to_vec(&ev).unwrap_or_default();
                ev.auth = Some(trust::sign_evidence_payload(&payload, &sk, kid)?);
            }
            let serialized = serde_json::to_string_pretty(&ev)
                .map_err(|e| format!("serialize scenario evidence: {e}"))?;
            if let Some(out) = output {
                write_file_atomic_no_symlink(&out, format!("{serialized}\n").as_bytes())?;
            } else {
                println!("{serialized}");
            }
            if ev.passed_steps == ev.total_steps && ev.reused_job_ids_detected.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::RunCounterfactual {
            fresh,
            endpoint,
            plan,
            config,
            token,
            workspace,
            resources,
            no_resources,
            timeout,
            commit_sha,
            executable_sha256,
            fixture_digest,
            sign_key_file,
            sign_key_env,
            key_id,
            output,
        } => {
            let loaded_cfg = config::AxpConfig::discover(config.as_deref(), None)?;
            let plan = plan
                .or_else(|| {
                    loaded_cfg.as_ref().and_then(|c| {
                        c.config
                            .assessment
                            .counterfactual_plan
                            .as_deref()
                            .map(|p| c.resolve_path(p))
                    })
                })
                .ok_or_else(|| {
                    "missing counterfactual plan path (pass `<PLAN>` or set `[assessment].counterfactual_plan` in `axp.toml`)"
                        .to_string()
                })?;
            let raw = fs::read_to_string(&plan)
                .map_err(|e| format!("read counterfactual plan {}: {e}", plan.display()))?;
            let mut parsed: scenarios::CounterfactualChallengePlan = serde_json::from_str(&raw)
                .map_err(|e| format!("parse counterfactual plan {}: {e}", plan.display()))?;
            if fresh {
                parsed.fresh_challenge()?;
            }
            let res_spec =
                probes::SessionResourceSpec::from_cli(&resources, no_resources, &workspace)?;
            let run_ctx = scenarios::ScenarioRunContext {
                assessment_run_id: fresh.then(|| format!("cf-{}", parsed.seed)),
                candidate_commit_sha: commit_sha,
                executable_sha256,
                fixture_digest,
                ..Default::default()
            };
            let mut ev = scenarios::run_counterfactual_challenge(
                &endpoint,
                token.as_deref(),
                &res_spec,
                timeout,
                &parsed,
                &run_ctx,
            )?;
            let challenge_ok =
                !fresh || scenarios::verifies_seeded_transition(&ev, &ev.assessment_run_id);
            if !challenge_ok {
                eprintln!(
                    "ANAS-19.01: fresh challenge failed independent B/C/control verification"
                );
            }
            if let Some(seed) =
                trust::load_optional_signing_key(sign_key_file.as_deref(), sign_key_env.as_deref())?
            {
                let kid = key_id.as_deref().unwrap_or("counterfactual-runner");
                let payload = serde_json::to_vec(&ev).unwrap_or_default();
                ev.auth = Some(trust::sign_evidence_payload(&payload, &seed, kid)?);
            }
            let serialized = serde_json::to_string_pretty(&ev)
                .map_err(|e| format!("serialize counterfactual evidence: {e}"))?;
            if let Some(out) = output {
                fs::write(&out, &serialized)
                    .map_err(|e| format!("write {}: {e}", out.display()))?;
            } else {
                println!("{serialized}");
            }
            if challenge_ok && ev.passed_steps == ev.total_steps && ev.total_steps > 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Commands::Calibrate {
            reports,
            trust_policy,
            output,
        } => {
            let policy = match trust_policy.as_deref() {
                Some(p) => Some(trust::load_trust_policy(p)?),
                None => None,
            };
            let mut loaded = Vec::with_capacity(reports.len());
            for p in &reports {
                let raw =
                    fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("parse {}: {e}", p.display()))?;
                loaded.push(val);
            }
            let cal = calibrate::run_calibration(&loaded, policy.as_ref());
            let serialized = serde_json::to_string_pretty(&cal)
                .map_err(|e| format!("serialize calibration report: {e}"))?;
            if let Some(out) = output {
                write_file_atomic_no_symlink(&out, format!("{serialized}\n").as_bytes())?;
            } else {
                println!("{serialized}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ProbeRestart {
            spec,
            config,
            output,
        } => {
            let loaded_cfg = config::AxpConfig::discover(config.as_deref(), None)?;
            let spec = spec
                .or_else(|| {
                    loaded_cfg.as_ref().and_then(|c| {
                        c.config
                            .assessment
                            .restart_spec
                            .as_deref()
                            .map(|p| c.resolve_path(p))
                    })
                })
                .ok_or_else(|| {
                    "missing restart spec path (pass `--spec <PATH>` or set `[assessment].restart_spec` in `axp.toml`)"
                        .to_string()
                })?;
            let raw = fs::read_to_string(&spec)
                .map_err(|e| format!("read restart spec {}: {e}", spec.display()))?;
            let parsed: supervisor::RestartProbeSpec = serde_json::from_str(&raw)
                .map_err(|e| format!("parse restart spec {}: {e}", spec.display()))?;
            let outcome = supervisor::run_supervised_restart_probe(&parsed)?;
            let serialized = serde_json::to_string_pretty(&outcome)
                .map_err(|e| format!("serialize restart outcome: {e}"))?;
            if let Some(out) = output {
                fs::write(&out, &serialized)
                    .map_err(|e| format!("write {}: {e}", out.display()))?;
            } else {
                println!("{serialized}");
            }
            if outcome.state_persisted && outcome.artifact_persisted {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Commands::CalibrateMutations { output } => {
            let report = mutation_calibration::run_mutation_calibration_suite();
            let serialized = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("serialize mutation calibration report: {e}"))?;
            if let Some(out) = output {
                fs::write(&out, &serialized)
                    .map_err(|e| format!("write {}: {e}", out.display()))?;
            } else {
                println!("{serialized}");
            }
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Commands::Explain {
            report,
            check,
            json,
        } => {
            if !report.exists()
                && let Some(query) = report.to_str().filter(|s| anas::is_query(s))
            {
                if check.is_some() {
                    return Err("--check requires a report".into());
                }
                anas::display(&anas::lookup(query)?, json);
                return Ok(ExitCode::SUCCESS);
            }
            let raw = fs::read_to_string(&report)
                .map_err(|e| format!("read {}: {e}", report.display()))?;
            let parsed: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", report.display()))?;
            let sem_errors = verify_audit_report_semantics_with_policy(&parsed, None, 0);
            let findings = anas::findings(&parsed, check.as_deref(), sem_errors.is_empty());
            let related = check
                .as_deref()
                .filter(|_| parsed.get("anas").is_none_or(|v| v == &anas::reference()))
                .and_then(|id| anas::lookup(id).ok());
            let invariant = anas::invariant(&parsed, check.as_deref())?;
            let rendered = if let Some(item) = &invariant {
                format!(
                    "{}\n  Expected  {}\n  Observed  {}\n  Evidence  {}\n  {}\n",
                    item["requirement_id"],
                    item["expected"],
                    item["observed"],
                    item["evidence_ref"],
                    item["consequence"]
                )
            } else {
                evidence::render_check_explanation(&parsed, check.as_deref())?
            };
            if json {
                let trace: Vec<_> = parsed["scoring_trace"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|entry| {
                        check
                            .as_ref()
                            .is_none_or(|id| entry["requirement_id"] == id.as_str())
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "integrity_errors":sem_errors,"subject":parsed["app"],"report_anas":parsed["anas"],"guidance_anas":anas::reference(),"findings":findings,
                        "scoring_trace":trace,"explanation":rendered,"guidance":related,
                        "verdict":parsed["computed_verdict"],"invariant":invariant
                    })
                );
            } else {
                if !sem_errors.is_empty() {
                    println!(
                        "INTEGRITY WARNINGS ({} unsupported or contradictory claims):",
                        sem_errors.len()
                    );
                    for err in &sem_errors {
                        println!("  - {err}");
                    }
                } else {
                    println!(
                        "INTEGRITY: VALID (scoring trace matches authoritative rubric and evidence)"
                    );
                }
                print!("{rendered}");
                for finding in &findings {
                    println!(
                        "{} · {} · {}",
                        finding["check"], finding["confidence"], finding["consequence"]
                    );
                    if check.is_none() {
                        for rule in finding["possible_causes"].as_array().into_iter().flatten() {
                            println!(
                                "  Review {} · possible {} · {}",
                                rule["requirement_id"],
                                rule["possible_failure_ids"],
                                rule["remediation"]
                            );
                        }
                    }
                }
                if parsed.get("anas").is_none() {
                    println!("Report ANAS edition unspecified. Guidance uses the embedded draft.");
                }
                if let Some(result) = related {
                    anas::display(&result, false);
                }
            }
            if sem_errors.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Commands::CheckLedger {
            ledger,
            repo,
            summary_markdown,
        } => {
            let raw = fs::read_to_string(&ledger)
                .map_err(|e| format!("read {}: {e}", ledger.display()))?;
            let parsed: ledger::ObligationLedger = serde_json::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", ledger.display()))?;
            let errs = ledger::validate_ledger(&parsed, &repo);
            if let Some(ref out_md) = summary_markdown {
                let summary = ledger::generate_behavioural_summary(&parsed, &repo);
                let md = ledger::render_behavioural_summary_markdown(&summary);
                fs::write(out_md, md)
                    .map_err(|e| format!("write summary {}: {e}", out_md.display()))?;
            }
            if errs.is_empty() {
                println!(
                    "LEDGER VALID: {} ({} rows)",
                    ledger.display(),
                    parsed.rows.len()
                );
                Ok(ExitCode::SUCCESS)
            } else {
                for e in &errs {
                    eprintln!("LEDGER ERROR: {e}");
                }
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::CheckUx {
            endpoint,
            profile,
            session_id,
            cap_token_file,
            cap_token_env,
            allow_empty_ui_tree,
            ui_tree,
            ux_audit,
            state,
            ui_tree_uri,
            ux_audit_uri,
            rules,
            token,
            workspace,
            resources,
            no_resources,
            timeout,
            json,
            output,
        } => {
            let res_spec =
                probes::SessionResourceSpec::from_cli(&resources, no_resources, &workspace)?;
            let opts = ux_check::UxCheckOptions {
                endpoint,
                profile,
                session_id,
                cap_token_file,
                cap_token_env,
                allow_empty_ui_tree,
                ui_tree_path: ui_tree,
                ux_audit_path: ux_audit,
                state_path: state,
                ui_tree_uri,
                ux_audit_uri,
                rules_path: rules,
                token,
                resources: res_spec,
                timeout_secs: timeout,
            };
            let report = ux_check::run_ux_check(&opts)?;
            let serialized = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("serialize UX check report: {e}"))?;
            if let Some(out) = output {
                write_file_atomic_no_symlink(&out, format!("{serialized}\n").as_bytes())?;
            }
            if json {
                println!("{serialized}");
            } else {
                print!("{}", ux_check::render_ux_check_summary(&report));
            }
            if report.status == "pass" {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        #[cfg(feature = "coverage")]
        Commands::Coverage {
            action,
            path,
            app,
            module,
            policy,
            diff,
            json,
            output,
            include_internal,
        } => {
            if let Some(CoverageSubcommand::Explain {
                operation_id,
                path: exp_path,
            }) = action
            {
                return run_coverage_explain(
                    &exp_path,
                    app.as_deref(),
                    policy.as_deref(),
                    &operation_id,
                );
            }
            run_coverage(
                &path,
                app.as_deref(),
                policy.as_deref(),
                module.as_deref(),
                diff.as_deref(),
                json,
                output.as_deref(),
                include_internal,
            )
        }
    }
}

fn write_file_atomic_no_symlink(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                return Err(format!(
                    "refusing to write through symlink {}",
                    path.display()
                ));
            }
            if ft.is_dir() {
                return Err(format!(
                    "refusing to overwrite directory {}",
                    path.display()
                ));
            }
            if !ft.is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular file {}",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta =
        fs::metadata(parent).map_err(|e| format!("stat parent {}: {e}", parent.display()))?;
    if !parent_meta.is_dir() {
        return Err(format!(
            "output parent {} is not a directory",
            parent.display()
        ));
    }

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| format!("generate temp filename suffix: {e}"))?;
    let suffix: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{suffix}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
    let write_res = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp file {}: {e}", tmp_path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn run_test(
    opts: probes::TestOptions,
    json_out: bool,
    output_file: Option<&Path>,
) -> Result<ExitCode, String> {
    let report = probes::run_live_probes(&opts)?;
    if let Some(out) = output_file {
        let serialized =
            serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
        fs::write(out, serialized).map_err(|e| format!("write {}: {e}", out.display()))?;
    }
    if json_out {
        let serialized =
            serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
        println!("{serialized}");
    } else {
        let verdict = &report["computed_verdict"];
        let friction = &report["blind_agent_friction"];
        println!("AXP Native 1.0 Live Probe — {}", opts.app);
        println!("Endpoint:          {}", opts.endpoint);
        println!("Score:             {}/100", verdict["total_score"]);
        println!(
            "Tier:              {}",
            verdict["tier"].as_str().unwrap_or("none")
        );
        println!("Platinum eligible: {}", verdict["platinum_eligible"]);
        println!(
            "Latency:           median {} ms, p95 {} ms",
            friction["median_latency_ms"], friction["p95_latency_ms"]
        );
        if let Some(ev) = report["platinum_invariants"]["no_noop_stubs"]["evidence"].as_str() {
            println!("Stub/exec check:   {ev}");
        }
        if let Some(dims) = report["dimensions"].as_object() {
            let geom_inputs: Vec<(f64, f64)> =
                ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"]
                    .iter()
                    .filter_map(|k| dims.get(*k))
                    .filter(|d| {
                        d["checks"]
                            .as_array()
                            .is_some_and(|cs| cs.iter().any(|c| c["status"] != "not_applicable"))
                    })
                    .map(|d| (d["score"].as_f64().unwrap_or(0.0) * 10.0, 1.0))
                    .collect();
            let g_score = probes::weighted_geometric_mean(&geom_inputs);
            let sr = friction["scenarios_run"].as_u64().unwrap_or(0);
            let sp = friction["scenarios_passed"].as_u64().unwrap_or(0);
            let w95 = probes::wilson_lower_bound_95(sp, sr);
            println!(
                "Geometric quality: {g_score:.2}/100  |  Wilson 95% LB: {w95:.1}% ({sp}/{sr})"
            );
        }
        println!();
        println!("{:<6} {:>6}  SUMMARY", "DIM", "SCORE");
        if let Some(dims) = report["dimensions"].as_object() {
            for k in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
                if let Some(d) = dims.get(k) {
                    let checks = d["checks"].as_array().map(|a| a.len()).unwrap_or(0);
                    let passed = d["checks"]
                        .as_array()
                        .map(|a| a.iter().filter(|c| c["status"] == "pass").count())
                        .unwrap_or(0);
                    let na = d["checks"]
                        .as_array()
                        .map(|a| a.iter().filter(|c| c["status"] == "not_applicable").count())
                        .unwrap_or(0);
                    println!(
                        "{:<6} {:>4}/10  {passed}/{checks} pass ({na} n/a)",
                        k, d["score"]
                    );
                }
            }
        }
        if let Some(disq) = verdict["disqualifiers"].as_array()
            && !disq.is_empty()
        {
            println!();
            println!("Disqualifiers / Next Steps:");
            for item in disq {
                if let Some(s) = item.as_str() {
                    println!("  - {s}");
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_profile(
    audit_report_path: &Path,
    tagline: &str,
    category: &str,
    license: &str,
    evidence_url: &str,
    trust_policy_path: Option<&Path>,
    output: Option<&Path>,
) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(audit_report_path)
        .map_err(|e| format!("read {}: {e}", audit_report_path.display()))?;
    let report: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", audit_report_path.display()))?;
    // End-to-end trust contract: refuse to export a profile from a tampered or untrusted verified report.
    let policy = match trust_policy_path {
        Some(p) => Some(trust::load_trust_policy(p)?),
        None => None,
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sem_errs = verify_audit_report_semantics_with_policy(&report, policy.as_ref(), now_unix);
    if !sem_errs.is_empty() {
        return Err(format!(
            "cannot export profile from invalid/untrusted audit report: {}",
            sem_errs.join("; ")
        ));
    }
    let profile =
        probes::build_profile_from_audit_report(&report, tagline, category, license, evidence_url)?;
    let serialized =
        serde_json::to_string_pretty(&profile).map_err(|e| format!("serialize profile: {e}"))?;
    if let Some(out) = output {
        fs::write(out, &serialized).map_err(|e| format!("write {}: {e}", out.display()))?;
    } else {
        println!("{serialized}");
    }
    Ok(ExitCode::SUCCESS)
}

fn verify_file(
    kind: SchemaKind,
    path: &Path,
    trust_policy_path: Option<&Path>,
    now_override: Option<&str>,
) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let policy = match trust_policy_path {
        Some(p) => Some(trust::load_trust_policy(p)?),
        None => None,
    };
    let now_unix = match now_override {
        Some(ts) => trust::parse_rfc3339_utc(ts)
            .ok_or_else(|| format!("invalid --now RFC 3339 UTC timestamp '{ts}'"))?,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };

    let bundle_kind = match kind {
        SchemaKind::ScenarioEvidence => Some(EvidenceBundleKind::ScenarioEvidence),
        SchemaKind::ExternalEvidence => Some(EvidenceBundleKind::ExternalEvidence),
        SchemaKind::ConformanceEvidence => Some(EvidenceBundleKind::ConformanceEvidence),
        SchemaKind::CiEvidence => Some(EvidenceBundleKind::CiEvidence),
        SchemaKind::RecoveryEvidence => Some(EvidenceBundleKind::RecoveryEvidence),
        _ => None,
    };
    if let Some(bk) = bundle_kind {
        let errors = verify_evidence_bundle(bk, &raw, policy.as_ref(), now_unix)?;
        if errors.is_empty() {
            println!("VALID: {}", path.display());
            return Ok(ExitCode::SUCCESS);
        }
        for err in &errors {
            eprintln!("INVALID: {err}");
        }
        return Ok(ExitCode::FAILURE);
    }

    let instance: Value = match kind {
        SchemaKind::ExposurePolicy if path.extension().and_then(|s| s.to_str()) == Some("toml") => {
            let tval: toml::Value =
                toml::from_str(&raw).map_err(|e| format!("parse TOML {}: {e}", path.display()))?;
            serde_json::to_value(tval).map_err(|e| format!("convert TOML: {e}"))?
        }
        _ => {
            serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))?
        }
    };

    let schema_str = match kind {
        SchemaKind::AuditReport => AUDIT_REPORT_SCHEMA,
        SchemaKind::Profile => PROFILE_SCHEMA,
        SchemaKind::CoverageReport => COVERAGE_REPORT_SCHEMA,
        SchemaKind::ExposurePolicy => EXPOSURE_POLICY_SCHEMA,
        _ => unreachable!(),
    };
    let schema_val: Value =
        serde_json::from_str(schema_str).map_err(|e| format!("parse embedded schema: {e}"))?;
    let validator =
        jsonschema::draft202012::new(&schema_val).map_err(|e| format!("compile schema: {e}"))?;

    let mut errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| format!("{}: {}", e.instance_path, e))
        .collect();

    if matches!(kind, SchemaKind::AuditReport) && errors.is_empty() {
        errors.extend(verify_audit_report_semantics_with_policy(
            &instance,
            policy.as_ref(),
            now_unix,
        ));
    }

    if errors.is_empty() {
        println!("VALID: {}", path.display());
        Ok(ExitCode::SUCCESS)
    } else {
        for err in &errors {
            eprintln!("INVALID: {err}");
        }
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(test)]
fn verify_audit_report_semantics(instance: &Value) -> Vec<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_audit_report_semantics_with_policy(instance, None, now)
}

#[cfg(feature = "coverage")]
fn load_policy(
    root: &Path,
    explicit: Option<&Path>,
) -> Result<(axp_coverage::ExposurePolicy, Option<String>), String> {
    match config::AxpConfig::discover(explicit, Some(root))? {
        Some(loaded) => {
            let pol = loaded.exposure_policy()?;
            Ok((pol, Some(loaded.path.display().to_string())))
        }
        None => Ok((axp_coverage::ExposurePolicy::default(), None)),
    }
}

#[cfg(feature = "coverage")]
#[allow(clippy::too_many_arguments)]
fn run_coverage(
    root: &Path,
    app_override: Option<&str>,
    policy_path: Option<&Path>,
    module_filter: Option<&str>,
    diff_ref: Option<&str>,
    json_out: bool,
    output_file: Option<&Path>,
    include_internal: bool,
) -> Result<ExitCode, String> {
    if json_out && module_filter.is_some() {
        return Err("--json cannot be combined with --module; filter the JSON report by `modules` or `operations`".into());
    }
    let (policy, resolved_policy) = load_policy(root, policy_path)?;
    let opts = axp_coverage_codegraph::AnalyzeOptions {
        app: app_override.map(ToString::to_string),
        policy_path: resolved_policy,
        include_internal,
        ..Default::default()
    };
    let report = match diff_ref {
        Some(base_ref) => {
            axp_coverage_codegraph::analyze_repository_with_diff(root, base_ref, &policy, &opts)
                .map_err(|e| format!("coverage diff failed: {e}"))?
        }
        None => axp_coverage_codegraph::analyze_repository(root, &policy, &opts)
            .map_err(|e| format!("coverage analysis failed: {e}"))?,
    };

    if let Some(out_path) = output_file {
        let serialized =
            serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
        fs::write(out_path, serialized)
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    }

    if json_out {
        let serialized =
            serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
        println!("{serialized}");
    } else if let Some(mod_name) = module_filter {
        println!("AXP Coverage — {} (module: {mod_name})", report.app.name);
        println!(
            "{:<36} {:<16} {:<22} SOURCE",
            "OPERATION", "STATUS", "CONFIDENCE"
        );
        for op in report.operations.iter().filter(|o| o.module == mod_name) {
            let src = op
                .app_entry_points
                .first()
                .map(|l| format!("{}:{}", l.file, l.line))
                .unwrap_or_else(|| "-".into());
            println!(
                "{:<36} {:<16} {:<22} {}",
                op.id,
                format!("{:?}", op.status).to_lowercase(),
                format!("{:?}", op.confidence).to_lowercase(),
                src
            );
        }
    } else {
        let s = &report.summary;
        println!("AXP Coverage — {}", report.app.name);
        println!(
            "Raw coverage:      {} ({}/{})",
            fmt_pct(s.raw_coverage_pct),
            s.counts.covered_numerator(),
            s.raw_denominator
        );
        println!(
            "Intended coverage: {} ({}/{})",
            fmt_pct(s.intended_coverage_pct),
            s.counts.covered_numerator(),
            s.intended_denominator
        );
        if s.expected_inventory_path.is_some()
            || s.expected_implementation_pct.is_some()
            || s.target_coverage_pct.is_some()
        {
            println!(
                "Expected impl:     {}",
                fmt_pct(s.expected_implementation_pct)
            );
            println!("Target coverage:   {}", fmt_pct(s.target_coverage_pct));
            println!("Missing ops:       {}", s.counts.missing);
        }
        println!("Analysis resolved: {}", fmt_pct(s.analysis_confidence_pct));
        println!(
            "Schema coverage:   {} ({}/{})",
            fmt_pct(report.metrics.schema_coverage.pct),
            report.metrics.schema_coverage.with_schema,
            report.metrics.schema_coverage.total_exposed
        );
        println!(
            "State URIs found:  {}",
            report.metrics.state_coverage.observable_via_axp
        );
        let unwired_axp_caps = report
            .operations
            .iter()
            .filter(|o| {
                o.confidence == axp_coverage::EvidenceConfidence::Candidate
                    && o.domain_handlers.is_empty()
            })
            .count();
        let gui_bypasses = report
            .operations
            .iter()
            .filter(|o| {
                o.status == axp_coverage::OperationStatus::Uncovered
                    && o.confidence != axp_coverage::EvidenceConfidence::Candidate
                    && o.axp_capabilities.is_empty()
                    && !o.app_entry_points.is_empty()
            })
            .count();
        println!("Unwired AXP caps:  {unwired_axp_caps}");
        println!("GUI bypasses:      {gui_bypasses}");
        println!("Policy violations: {}", s.policy_violations_count);
        if !report.analyzer.detectors.is_empty() {
            println!(
                "Detectors:         {}",
                report.analyzer.detectors.join(", ")
            );
        }
        if let Some(d) = &report.diff {
            println!(
                "Diff vs {}: +{} ops, -{} ops, +{} mappings, -{} mappings, delta {}",
                d.base_ref,
                d.added_operations,
                d.removed_operations,
                d.added_mappings,
                d.removed_mappings,
                fmt_pct(d.raw_coverage_delta_pct)
            );
        }
        println!();
        if s.counts.missing > 0 {
            println!(
                "{:<18} {:>8} {:>8} {:>8} {:>10}",
                "MODULE", "COVERED", "TOTAL", "MISSING", "RAW PCT"
            );
            for m in &report.modules {
                println!(
                    "{:<18} {:>8} {:>8} {:>8} {:>10}",
                    m.name,
                    m.counts.covered_numerator(),
                    m.counts.raw_denominator(),
                    m.counts.missing,
                    fmt_pct(m.raw_coverage_pct)
                );
            }
        } else {
            println!(
                "{:<18} {:>8} {:>8} {:>10}",
                "MODULE", "COVERED", "TOTAL", "RAW PCT"
            );
            for m in &report.modules {
                println!(
                    "{:<18} {:>8} {:>8} {:>10}",
                    m.name,
                    m.counts.covered_numerator(),
                    m.counts.raw_denominator(),
                    fmt_pct(m.raw_coverage_pct)
                );
            }
        }
    }

    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(feature = "coverage")]
fn run_coverage_explain(
    root: &Path,
    app_override: Option<&str>,
    policy_path: Option<&Path>,
    operation_id: &str,
) -> Result<ExitCode, String> {
    let (policy, resolved_policy) = load_policy(root, policy_path)?;
    let opts = axp_coverage_codegraph::AnalyzeOptions {
        app: app_override.map(ToString::to_string),
        policy_path: resolved_policy,
        include_internal: true,
        ..Default::default()
    };
    let report = axp_coverage_codegraph::analyze_repository(root, &policy, &opts)
        .map_err(|e| format!("coverage analysis failed: {e}"))?;

    let Some(op) = report.operations.iter().find(|o| o.id == operation_id) else {
        return Err(format!("operation `{operation_id}` not found"));
    };

    println!("Operation   {}", op.id);
    println!("Module      {}", op.module);
    println!("Status      {:?}", op.status);
    println!("Confidence  {:?}", op.confidence);
    println!("Policy      {:?}", op.policy);
    println!("App entry points:");
    for loc in &op.app_entry_points {
        println!("  {} ({}:{})", loc.symbol, loc.file, loc.line);
    }
    println!("AXP capabilities:");
    if op.axp_capabilities.is_empty() {
        println!("  None resolved");
    } else {
        for cap in &op.axp_capabilities {
            println!("  {cap}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(feature = "coverage")]
fn fmt_pct(v: Option<f64>) -> String {
    match v {
        Some(n) => format!("{n:.1}%"),
        None => "n/a".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verify_audit_report_semantics_enforces_authoritative_rubric_points_and_verdict() {
        let rubric: Value = serde_json::from_str(RUBRIC_JSON).unwrap();
        let mut dims = serde_json::Map::new();
        for rdim in rubric["dimensions"].as_array().unwrap() {
            let dim_id = rdim["id"].as_str().unwrap();
            let mut checks = Vec::new();
            for rchk in rdim["checks"].as_array().unwrap() {
                let cid = rchk["id"].as_str().unwrap();
                let pts = rchk["points"].as_u64().unwrap();
                // Tamper D1's first check: fail it AND forge points_possible=999.
                if dim_id == "D1" && cid == "d1.l0_discovery_document" {
                    checks.push(json!({
                        "id": cid,
                        "layer": "probe",
                        "status": "fail",
                        "points_awarded": 0,
                        "points_possible": 999
                    }));
                } else {
                    checks.push(json!({
                        "id": cid,
                        "layer": "probe",
                        "status": "pass",
                        "points_awarded": pts,
                        "points_possible": pts
                    }));
                }
            }
            dims.insert(dim_id.to_string(), json!({ "score": 10, "checks": checks }));
        }
        let tampered = json!({
            "app": { "org": "axp-foundation", "name": "demo", "commit_sha": "a".repeat(40) },
            "app_surfaces": { "gui": false, "media": false, "streams": false, "mutations": false, "human_codriving": false },
            "conformance": { "passed": true },
            "verification": { "status": "self_assessed" },
            "dimensions": dims,
            "platinum_invariants": {
                "axp_conformance_pass": { "status": "pass" },
                "ci_conformance_wired": { "status": "pass" },
                "zero_external_harness": { "status": "pass" },
                "pure_axp_gui_ux_audit": { "status": "not_applicable" },
                "no_inline_base64_media": { "status": "pass" },
                "no_noop_stubs": { "status": "pass" },
                "unified_state_coherence": { "status": "pass" },
                "blind_agent_self_audit_pass": { "status": "pass" }
            },
            "tickets": [],
            "blind_agent_friction": { "scenarios_run": 3, "scenarios_passed": 3, "total_jobs": 10, "failed_jobs": 0, "retry_count": 0 },
            "computed_verdict": { "total_score": 100, "tier": "platinum", "platinum_eligible": true }
        });
        let errs = verify_audit_report_semantics(&tampered);
        assert!(
            errs.iter().any(|e| e.contains("points_possible")),
            "expected authoritative points_possible mismatch: {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("/dimensions/D1/score")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("/computed_verdict/total_score")),
            "{errs:?}"
        );
    }

    #[test]
    fn verify_audit_report_semantics_rejects_forged_na_and_untrusted_verified_status() {
        let mut rep = json!({
            "app": { "org": "axp-foundation", "name": "demo", "commit_sha": "a".repeat(40) },
            "app_surfaces": { "gui": true, "media": false, "streams": false, "mutations": false, "human_codriving": false },
            "conformance": { "passed": true },
            "verification": { "status": "verified", "provenance": { "issuer": "https://token.actions.githubusercontent.com", "workflow": "ci.yml", "run_id": "1", "commit_sha": "a".repeat(40), "signature_digest": format!("sha256:{}", "0".repeat(64)), "public_key": "0".repeat(64), "signature": "0".repeat(128) } },
            "dimensions": {
                "D1": {
                    "score": 10,
                    "checks": [
                        { "id": "d1.l0_discovery_document", "status": "not_applicable", "points_awarded": 0, "points_possible": 0 }
                    ]
                }
            },
            "platinum_invariants": {},
            "tickets": [],
            "computed_verdict": { "total_score": 100, "tier": "platinum", "platinum_eligible": true }
        });
        let errs = verify_audit_report_semantics(&rep);
        assert!(
            errs.iter().any(|e| e.contains("forged not_applicable")),
            "expected forged N/A rejection: {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("no verifier trust policy")),
            "expected fail-closed missing trust policy rejection: {errs:?}"
        );
        // Also test unexpected check ID rejection
        rep["dimensions"]["D1"]["checks"] = json!([
            { "id": "d1.fake_injected_check", "status": "pass", "points_awarded": 10, "points_possible": 10 }
        ]);
        let errs2 = verify_audit_report_semantics(&rep);
        assert!(
            errs2
                .iter()
                .any(|e| e.contains("unexpected non-rubric check id")),
            "expected unexpected check id rejection: {errs2:?}"
        );
    }

    #[test]
    fn write_file_atomic_no_symlink_writes_replaces_and_refuses_symlinks_and_dirs() {
        let dir = std::env::temp_dir().join(format!(
            "axp-assess-atomic-write-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let regular = dir.join("out.json");
        write_file_atomic_no_symlink(&regular, b"first\n").unwrap();
        assert_eq!(fs::read_to_string(&regular).unwrap(), "first\n");

        write_file_atomic_no_symlink(&regular, b"second\n").unwrap();
        assert_eq!(fs::read_to_string(&regular).unwrap(), "second\n");

        let sub_dir = dir.join("subdir");
        fs::create_dir(&sub_dir).unwrap();
        let dir_err = write_file_atomic_no_symlink(&sub_dir, b"nope\n").unwrap_err();
        assert!(dir_err.contains("directory"), "{dir_err}");

        #[cfg(unix)]
        {
            let target = dir.join("target.json");
            fs::write(&target, b"original").unwrap();
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_err = write_file_atomic_no_symlink(&link, b"overwritten").unwrap_err();
            assert!(link_err.contains("symlink"), "{link_err}");
            assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
