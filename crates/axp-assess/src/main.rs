//! `axp-assess` CLI — AXP Native 1.0 schema/rubric verifier and optional AXP Coverage 1.0 runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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
                return run_coverage_explain(&exp_path, policy.as_deref(), &operation_id);
            }
            run_coverage(
                &path,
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

fn verify_file(kind: SchemaKind, path: &Path) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let instance: Value = match kind {
        SchemaKind::ExposurePolicy if path.extension().and_then(|s| s.to_str()) == Some("toml") => {
            let tval: toml::Value =
                toml::from_str(&raw).map_err(|e| format!("parse TOML {}: {e}", path.display()))?;
            serde_json::to_value(tval).map_err(|e| format!("convert TOML: {e}"))?
        }
        _ => serde_json::from_str(&raw).map_err(|e| format!("parse JSON {}: {e}", path.display()))?,
    };

    let schema_str = match kind {
        SchemaKind::AuditReport => AUDIT_REPORT_SCHEMA,
        SchemaKind::Profile => PROFILE_SCHEMA,
        SchemaKind::CoverageReport => COVERAGE_REPORT_SCHEMA,
        SchemaKind::ExposurePolicy => EXPOSURE_POLICY_SCHEMA,
    };
    let schema_val: Value =
        serde_json::from_str(schema_str).map_err(|e| format!("parse embedded schema: {e}"))?;
    let validator = jsonschema::draft202012::new(&schema_val)
        .map_err(|e| format!("compile schema: {e}"))?;

    let errors: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| format!("{}: {}", e.instance_path, e))
        .collect();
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
fn load_policy(root: &Path, explicit: Option<&Path>) -> Result<(axp_coverage::ExposurePolicy, Option<String>), String> {
    let candidate = explicit
        .map(PathBuf::from)
        .or_else(|| {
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
fn run_coverage(
    root: &Path,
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
        println!("{:<36} {:<16} {:<22} SOURCE", "OPERATION", "STATUS", "CONFIDENCE");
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
        println!("Policy violations: {}", s.policy_violations_count);
        if !report.analyzer.detectors.is_empty() {
            println!("Detectors:         {}", report.analyzer.detectors.join(", "));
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
        println!("{:<18} {:>8} {:>8} {:>10}", "MODULE", "COVERED", "TOTAL", "RAW PCT");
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

    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(feature = "coverage")]
fn run_coverage_explain(
    root: &Path,
    policy_path: Option<&Path>,
    operation_id: &str,
) -> Result<ExitCode, String> {
    let (policy, resolved_policy) = load_policy(root, policy_path)?;
    let opts = axp_coverage_codegraph::AnalyzeOptions {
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
