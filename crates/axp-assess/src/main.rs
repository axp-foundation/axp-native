//! `axp-assess` CLI — AXP Native 1.0 schema/rubric verifier and optional AXP Coverage 1.0 runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod probes;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");
const AUDIT_REPORT_SCHEMA: &str = include_str!("../../../spec/schemas/audit-report.schema.json");
const PROFILE_SCHEMA: &str = include_str!("../../../spec/schemas/profile.schema.json");
const COVERAGE_REPORT_SCHEMA: &str =
    include_str!("../../../spec/coverage/coverage-report.schema.json");
const EXPOSURE_POLICY_SCHEMA: &str =
    include_str!("../../../spec/coverage/exposure-policy.schema.json");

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
enum Commands {
    /// Run live black-box AXP 1.0.0 Platinum probes against an AXP server endpoint.
    Test {
        /// Base URL of the running AXP 1.0.0 server (e.g., `http://127.0.0.1:7777`).
        endpoint: String,
        /// Optional bootstrap bearer token for `session.open`.
        #[arg(long)]
        token: Option<String>,
        /// Workspace ID passed to `session.open`.
        #[arg(long, default_value = "default")]
        workspace: String,
        /// Organization slug for the emitted audit report.
        #[arg(long, default_value = "axp-foundation")]
        org: String,
        /// Application name for the emitted audit report.
        #[arg(long, default_value = "app")]
        app: String,
        /// Application version string.
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Assessed Git commit SHA (40 hex chars).
        #[arg(long, default_value = "0000000000000000000000000000000000000000")]
        commit_sha: String,
        /// Source repository URL.
        #[arg(long, default_value = "https://github.com/axp-foundation/axp-native")]
        repository: String,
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
        /// Optional path to the target repository root for live CI workflow (`HI-2`) verification.
        #[arg(long)]
        repo: Option<PathBuf>,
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
    /// Validate a JSON/TOML artifact against the embedded AXP Native 1.0 schemas.
    Verify {
        /// Schema kind to validate against.
        #[arg(value_enum)]
        kind: SchemaKind,
        /// Path to the JSON or TOML file.
        file: PathBuf,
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
        /// Optional path to `axp-coverage.toml`.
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
            json,
            output,
        } => run_test(
            probes::TestOptions {
                endpoint,
                token,
                workspace,
                org,
                app,
                version,
                commit_sha,
                repository,
                timeout_secs: timeout,
                conformance_passed,
                ci_wired,
                grants,
                manifest_path: manifest,
                self_audit_path: self_audit,
                repo_path: repo,
            },
            json,
            output.as_deref(),
        ),
        Commands::Profile {
            audit_report,
            tagline,
            category,
            license,
            evidence_url,
            output,
        } => run_profile(
            &audit_report,
            &tagline,
            &category,
            &license,
            &evidence_url,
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
        Commands::Verify { kind, file } => verify_file(kind, &file),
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
    output: Option<&Path>,
) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(audit_report_path)
        .map_err(|e| format!("read {}: {e}", audit_report_path.display()))?;
    let report: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", audit_report_path.display()))?;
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

fn verify_file(kind: SchemaKind, path: &Path) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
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
    };
    let schema_val: Value =
        serde_json::from_str(schema_str).map_err(|e| format!("parse embedded schema: {e}"))?;
    let validator =
        jsonschema::draft202012::new(&schema_val).map_err(|e| format!("compile schema: {e}"))?;

    let mut errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| format!("{}: {}", e.instance_path, e))
        .collect();

    if matches!(kind, SchemaKind::AuditReport)
        && instance["computed_verdict"]["platinum_eligible"] == Value::Bool(true)
    {
        let f = &instance["blind_agent_friction"];
        let sr = f["scenarios_run"].as_u64().unwrap_or(0);
        let sp = f["scenarios_passed"].as_u64().unwrap_or(0);
        let tj = f["total_jobs"].as_u64().unwrap_or(0);
        let fj = f["failed_jobs"].as_u64().unwrap_or(0);
        let rc = f["retry_count"].as_u64().unwrap_or(0);
        if sp != sr {
            errors.push(format!(
                "/blind_agent_friction: scenarios_passed ({sp}) must equal scenarios_run ({sr}) for Platinum"
            ));
        }
        if tj == 0 {
            errors.push("/blind_agent_friction: total_jobs must be > 0 for Platinum".to_string());
        } else {
            if (fj as f64 / tj as f64) > 0.02 {
                errors.push(format!(
                    "/blind_agent_friction: failed_jobs/total_jobs ({fj}/{tj}) exceeds 0.02 Platinum budget"
                ));
            }
            if (rc as f64 / tj as f64) > 0.10 {
                errors.push(format!(
                    "/blind_agent_friction: retry_count/total_jobs ({rc}/{tj}) exceeds 0.10 Platinum budget"
                ));
            }
        }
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

#[cfg(feature = "coverage")]
fn load_policy(
    root: &Path,
    explicit: Option<&Path>,
) -> Result<(axp_coverage::ExposurePolicy, Option<String>), String> {
    let candidate = explicit.map(PathBuf::from).or_else(|| {
        let p = root.join("axp-coverage.toml");
        p.exists().then_some(p)
    });
    match candidate {
        Some(p) => {
            let raw = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
            let pol = axp_coverage::ExposurePolicy::from_toml_str(&raw)
                .map_err(|e| format!("policy {}: {e}", p.display()))?;
            Ok((pol, Some(p.display().to_string())))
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
