//! Calibration pipeline for AXP Native Scoring (`spec/scoring/SCORING.md`).
//! Computes side-by-side normative arithmetic vs. weighted geometric mean vs. Wilson 95% LB,
//! weight-perturbation sensitivity analysis, and dataset sufficiency checks.
//! Never fabricates calibration data or freezes weights prematurely.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;

use crate::probes::{weighted_geometric_mean, wilson_lower_bound_95};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScenarioResultRecord {
    pub scenario_id: String,
    pub definition_digest: String,
    pub fixture_id: String,
    pub assessment_run_id: String,
    pub attempt_id: String,
    pub outcome: String,
    pub is_retry: bool,
    pub eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DerivedScenarioCounts {
    pub total_attempts: u64,
    pub total_unique_scenarios: u64,
    pub passing_attempts: u64,
    pub unique_passing_scenarios: u64,
    pub failed_scenarios: u64,
    pub unverified_scenarios: u64,
    pub retries: u64,
    pub eligible_unique_passing_scenarios: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationEntry {
    pub org: String,
    pub app: String,
    pub commit_sha: String,
    pub normative_score: u64,
    pub geometric_score: f64,
    pub wilson_95_lb_pct: f64,
    pub unique_scenarios_run: u64,
    pub unique_scenarios_passed: u64,
    pub tier: String,
    pub surfaces: Vec<String>,
    pub verification_status: String,
    pub freeze_eligible: bool,
    pub eligibility_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensitivityRow {
    pub dimension: String,
    pub weight_delta_pct: f64,
    pub max_score_shift: f64,
    pub rank_order_preserved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedCalibrationInput {
    pub app_id: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub schema_version: String,
    pub status: String,
    pub distinct_apps: usize,
    pub required_distinct_apps: usize,
    pub research_distinct_apps: usize,
    pub discrimination_spread: f64,
    pub surfaces_represented: Vec<String>,
    pub ready_to_freeze_weights: bool,
    pub entries: Vec<CalibrationEntry>,
    pub research_entries: Vec<CalibrationEntry>,
    pub rejected_inputs: Vec<RejectedCalibrationInput>,
    pub sensitivity: Vec<SensitivityRow>,
    pub notes: Vec<String>,
}

fn is_synthetic_commit_sha(sha: &str) -> bool {
    sha.len() != 40
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
        || sha.bytes().all(|b| b == sha.as_bytes()[0])
}

fn normalize_sha256_digest(raw: &str) -> Option<&str> {
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Some(hex)
    } else {
        None
    }
}

/// Derive and validate scenario counts directly from `blind_agent_friction.scenario_results`.
///
/// Unique scenarios are keyed by their normalized `definition_digest` (stripping optional
/// `sha256:` prefix) so retries or renamed duplicates of the same scenario definition never
/// inflate unique scenario counts. For unique scenario outcome buckets, precedence is
/// `pass` > `fail` > `unverified`.
///
/// Rejects:
/// - missing `scenario_results` (explaining normative freeze cannot proceed without scenario identities)
/// - malformed/empty record fields, invalid `definition_digest`, invalid `outcome`, or duplicate `(assessment_run_id, attempt_id)`
/// - contradictory aggregate summaries (`scenarios_run != total_attempts`,
///   `scenarios_passed != passing_attempts`, `retry_count < retries`, or `scenarios_passed > scenarios_run`).
pub fn derive_and_validate_scenario_counts(
    rep: &Value,
) -> Result<DerivedScenarioCounts, Vec<String>> {
    let mut errors = Vec::new();
    let Some(baf) = rep.get("blind_agent_friction").and_then(Value::as_object) else {
        return Err(vec![
            "missing blind_agent_friction object: scenario identities are required for normative calibration freeze"
                .to_string(),
        ]);
    };
    let Some(raw_results) = baf.get("scenario_results") else {
        return Err(vec![
            "missing blind_agent_friction.scenario_results: missing scenario identities prevent normative calibration freeze"
                .to_string(),
        ]);
    };
    let Some(arr) = raw_results.as_array() else {
        return Err(vec![
            "blind_agent_friction.scenario_results must be an array".to_string(),
        ]);
    };

    let mut total_attempts = 0u64;
    let mut passing_attempts = 0u64;
    let mut retries = 0u64;
    let mut seen_attempts = BTreeSet::new();
    let mut all_unique = BTreeSet::new();
    let mut passed_unique = BTreeSet::new();
    let mut eligible_passed_unique = BTreeSet::new();
    let mut failed_any = BTreeSet::new();
    let mut unverified_any = BTreeSet::new();

    for (idx, item) in arr.iter().enumerate() {
        let rec: ScenarioResultRecord = match serde_json::from_value(item.clone()) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("scenario_results[{idx}]: invalid record ({e})"));
                continue;
            }
        };
        if rec.scenario_id.trim().is_empty() {
            errors.push(format!(
                "scenario_results[{idx}].scenario_id must be non-empty"
            ));
        }
        let digest = match normalize_sha256_digest(&rec.definition_digest) {
            Some(d) => d.to_string(),
            None => {
                errors.push(format!(
                    "scenario_results[{idx}].definition_digest must be 64 lowercase hex chars (optionally prefixed with 'sha256:')"
                ));
                continue;
            }
        };
        if rec.fixture_id.trim().is_empty() {
            errors.push(format!(
                "scenario_results[{idx}].fixture_id must be non-empty"
            ));
        }
        if rec.assessment_run_id.trim().is_empty() {
            errors.push(format!(
                "scenario_results[{idx}].assessment_run_id must be non-empty"
            ));
        }
        if rec.attempt_id.trim().is_empty() {
            errors.push(format!(
                "scenario_results[{idx}].attempt_id must be non-empty"
            ));
        }
        if let Some(eref) = &rec.evidence_ref
            && eref.trim().is_empty()
        {
            errors.push(format!(
                "scenario_results[{idx}].evidence_ref must be non-empty when present"
            ));
        }
        if !seen_attempts.insert((rec.assessment_run_id.clone(), rec.attempt_id.clone())) {
            errors.push(format!(
                "scenario_results[{idx}]: duplicate (assessment_run_id='{}', attempt_id='{}')",
                rec.assessment_run_id, rec.attempt_id
            ));
        }

        total_attempts += 1;
        if rec.is_retry {
            retries += 1;
        }
        all_unique.insert(digest.clone());
        match rec.outcome.as_str() {
            "pass" => {
                passing_attempts += 1;
                passed_unique.insert(digest.clone());
                if rec.eligible {
                    eligible_passed_unique.insert(digest);
                }
            }
            "fail" => {
                failed_any.insert(digest);
            }
            "unverified" => {
                unverified_any.insert(digest);
            }
            other => {
                errors.push(format!(
                    "scenario_results[{idx}].outcome '{other}' must be one of: pass, fail, unverified"
                ));
            }
        }
    }

    let sr_claimed = baf.get("scenarios_run").and_then(Value::as_u64);
    let sp_claimed = baf.get("scenarios_passed").and_then(Value::as_u64);
    let retry_claimed = baf.get("retry_count").and_then(Value::as_u64);

    if let (Some(sr), Some(sp)) = (sr_claimed, sp_claimed)
        && sp > sr
    {
        errors.push(format!(
            "contradictory aggregate counters: scenarios_passed ({sp}) > scenarios_run ({sr})"
        ));
    }
    if let Some(sr) = sr_claimed
        && sr != total_attempts
    {
        errors.push(format!(
            "contradictory aggregate counters: scenarios_run ({sr}) != derived total_attempts ({total_attempts})"
        ));
    }
    if let Some(sp) = sp_claimed
        && sp != passing_attempts
    {
        errors.push(format!(
            "contradictory aggregate counters: scenarios_passed ({sp}) != derived passing_attempts ({passing_attempts})"
        ));
    }
    if let Some(rc) = retry_claimed
        && rc < retries
    {
        errors.push(format!(
            "contradictory aggregate counters: retry_count ({rc}) < derived retries ({retries})"
        ));
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let failed_scenarios = failed_any.difference(&passed_unique).count() as u64;
    let unverified_scenarios = unverified_any
        .iter()
        .filter(|d| !passed_unique.contains(*d) && !failed_any.contains(*d))
        .count() as u64;

    Ok(DerivedScenarioCounts {
        total_attempts,
        total_unique_scenarios: all_unique.len() as u64,
        passing_attempts,
        unique_passing_scenarios: passed_unique.len() as u64,
        failed_scenarios,
        unverified_scenarios,
        retries,
        eligible_unique_passing_scenarios: eligible_passed_unique.len() as u64,
    })
}

/// Evaluate a collection of audit-report JSON documents through the calibration pipeline.
/// - `research_entries` retains all structurally valid, non-synthetic reports (including failed or
///   incomplete applications, and older reports lacking `scenario_results`) for discrimination and
///   weight-perturbation sensitivity analysis.
/// - `entries` and `ready_to_freeze_weights` strictly gate normative weight freeze on authentic,
///   rubric-valid, conformance-passing applications with `>= 3` eligible unique passing scenarios
///   derived from `blind_agent_friction.scenario_results`, verified against `policy` when
///   `verification.status == "verified"`.
/// - Surface diversity across the `>= 4` freeze-eligible applications requires at least 2 distinct
///   surface profiles and at least 2 distinct surface classes drawn from `gui`, `headless`
///   (`gui == false`), `media`, `streams`, and `human_codriving` (bare `gui == true && mutations == true`
///   is insufficient).
pub fn run_calibration(
    reports: &[Value],
    policy: Option<&crate::trust::TrustPolicy>,
) -> CalibrationReport {
    let mut distinct_eligible = BTreeSet::new();
    let mut distinct_research = BTreeSet::new();
    let mut seen_commits = BTreeSet::new();
    let mut surfaces_represented = BTreeSet::new();
    let mut distinct_surface_profiles = BTreeSet::new();
    let mut surface_classes = BTreeSet::new();
    let mut entries = Vec::new();
    let mut research_entries = Vec::new();
    let mut rejected_inputs = Vec::new();
    let mut research_dim_vectors: Vec<Vec<(String, f64)>> = Vec::new();
    let expected_rubric = crate::trust::rubric_digest_sha256();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    for rep in reports {
        let org = rep["app"]["org"].as_str().unwrap_or("unknown").to_string();
        let app = rep["app"]["name"].as_str().unwrap_or("unknown").to_string();
        let app_id = format!("{org}/{app}");
        let commit_sha = rep["app"]["commit_sha"].as_str().unwrap_or("").to_string();
        let verification_status = rep["verification"]["status"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();

        let mut structural_reasons = Vec::new();
        if is_synthetic_commit_sha(&commit_sha) {
            structural_reasons.push(format!("invalid or synthetic commit_sha '{commit_sha}'"));
        } else if !seen_commits.insert(commit_sha.clone()) {
            structural_reasons.push(format!("duplicate commit_sha '{commit_sha}'"));
        }
        if rep["assessed_at"]
            .as_str()
            .is_none_or(|s| s.trim().is_empty())
        {
            structural_reasons.push("missing assessed_at timestamp".to_string());
        }
        if rep["rubric_digest"].as_str() != Some(expected_rubric.as_str()) {
            structural_reasons.push("missing or mismatched rubric_digest".to_string());
        }
        let sem_errs = crate::verify_audit_report_semantics_with_policy(rep, policy, now_unix);
        if !sem_errs.is_empty() {
            structural_reasons.push(format!(
                "failed authoritative rubric/trust verification ({} errors: {})",
                sem_errs.len(),
                sem_errs.first().cloned().unwrap_or_default()
            ));
        }

        let mut freeze_reasons = structural_reasons.clone();
        let conf_passed = rep["conformance"]["passed"].as_bool() == Some(true);
        let conf_tool_cov = rep["conformance"]["tool_coverage"]
            .as_str()
            .unwrap_or("with_application_tools");
        let conf_elig = crate::evidence::evaluate_conformance_eligibility(
            conf_passed,
            conf_tool_cov,
            conf_tool_cov == "cli_attestation_only",
            policy.is_some() && verification_status == "verified",
        );
        if !conf_passed {
            freeze_reasons.push("conformance.passed is not true".to_string());
        } else if !conf_elig.eligible_for_calibration_freeze {
            freeze_reasons.push(format!(
                "insufficient conformance scope for calibration freeze: {}",
                conf_elig.reason
            ));
        }
        let scenario_counts = derive_and_validate_scenario_counts(rep);
        let (entry_sr, entry_sp) = match &scenario_counts {
            Ok(derived) => {
                if derived.eligible_unique_passing_scenarios < 3 {
                    freeze_reasons.push(format!(
                        "fewer than 3 eligible unique passing scenarios ({} eligible unique passing, {} total unique, {} attempts)",
                        derived.eligible_unique_passing_scenarios,
                        derived.total_unique_scenarios,
                        derived.total_attempts
                    ));
                }
                (
                    derived.total_unique_scenarios,
                    derived.unique_passing_scenarios,
                )
            }
            Err(errs) => {
                freeze_reasons.extend(errs.iter().cloned());
                (0, 0)
            }
        };

        let normative_score = rep["computed_verdict"]["total_score"].as_u64().unwrap_or(0);
        let tier = rep["computed_verdict"]["tier"]
            .as_str()
            .unwrap_or("none")
            .to_string();

        let mut surfaces = Vec::new();
        if let Some(s) = rep["app_surfaces"].as_object() {
            for (k, v) in s {
                if v.as_bool() == Some(true) {
                    surfaces.push(k.clone());
                }
            }
        }

        let mut dvec = Vec::new();
        let mut geom_in = Vec::new();
        if let Some(dims) = rep["dimensions"].as_object() {
            for k in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
                if let Some(d) = dims.get(k) {
                    let applicable = d["checks"]
                        .as_array()
                        .is_none_or(|cs| cs.iter().any(|c| c["status"] != "not_applicable"));
                    if applicable {
                        let s100 = d["score"].as_f64().unwrap_or(0.0) * 10.0;
                        dvec.push((k.to_string(), s100));
                        geom_in.push((s100, 1.0));
                    }
                }
            }
        }
        let geom = round2(weighted_geometric_mean(&geom_in));
        let w95 = round2(wilson_lower_bound_95(entry_sp, entry_sr));

        let freeze_eligible = freeze_reasons.is_empty();
        let entry = CalibrationEntry {
            org,
            app,
            commit_sha,
            normative_score,
            geometric_score: geom,
            wilson_95_lb_pct: w95,
            unique_scenarios_run: entry_sr,
            unique_scenarios_passed: entry_sp,
            tier,
            surfaces: surfaces.clone(),
            verification_status,
            freeze_eligible,
            eligibility_reasons: freeze_reasons.clone(),
        };

        // Structurally authentic, rubric-valid reports (even if failing conformance or incomplete)
        // are retained in `research_entries` for discrimination and sensitivity analysis.
        if structural_reasons.is_empty() {
            distinct_research.insert(app_id.clone());
            research_dim_vectors.push(dvec);
            research_entries.push(entry.clone());
        }

        if freeze_eligible {
            distinct_eligible.insert(app_id);
            let mut active_sorted = surfaces.clone();
            active_sorted.sort();
            let is_gui = rep["app_surfaces"]["gui"].as_bool() == Some(true);
            let profile = if !is_gui && active_sorted.is_empty() {
                "headless".to_string()
            } else if !is_gui {
                format!("headless+{}", active_sorted.join("+"))
            } else {
                active_sorted.join("+")
            };
            distinct_surface_profiles.insert(profile);
            if is_gui {
                surface_classes.insert("gui");
            } else {
                surface_classes.insert("headless");
            }
            for cls in ["media", "streams", "human_codriving"] {
                if rep["app_surfaces"][cls].as_bool() == Some(true) {
                    surface_classes.insert(cls);
                }
            }
            for s in surfaces {
                surfaces_represented.insert(s);
            }
            entries.push(entry);
        } else {
            rejected_inputs.push(RejectedCalibrationInput {
                app_id,
                reasons: freeze_reasons,
            });
        }
    }

    // Weight-perturbation sensitivity analysis (+20% on each dimension) over the research dataset.
    let base_order: Vec<usize> = rank_indices(
        &research_entries
            .iter()
            .map(|e| e.geometric_score)
            .collect::<Vec<_>>(),
    );
    let mut sensitivity = Vec::new();
    for dim_id in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
        let mut shifted_scores = Vec::with_capacity(research_dim_vectors.len());
        let mut max_shift = 0.0f64;
        for (idx, dvec) in research_dim_vectors.iter().enumerate() {
            let weighted: Vec<(f64, f64)> = dvec
                .iter()
                .map(|(k, v)| (*v, if k == dim_id { 1.2 } else { 1.0 }))
                .collect();
            let s = round2(weighted_geometric_mean(&weighted));
            let shift = (s - research_entries[idx].geometric_score).abs();
            if shift > max_shift {
                max_shift = shift;
            }
            shifted_scores.push(s);
        }
        let new_order = rank_indices(&shifted_scores);
        sensitivity.push(SensitivityRow {
            dimension: dim_id.to_string(),
            weight_delta_pct: 20.0,
            max_score_shift: round2(max_shift),
            rank_order_preserved: base_order == new_order,
        });
    }

    let discrimination_spread = if research_entries.len() >= 2 {
        let min_s = research_entries
            .iter()
            .map(|e| e.geometric_score)
            .fold(f64::INFINITY, f64::min);
        let max_s = research_entries
            .iter()
            .map(|e| e.geometric_score)
            .fold(f64::NEG_INFINITY, f64::max);
        round2(max_s - min_s)
    } else {
        0.0
    };

    let required = 4usize;
    // Per spec/scoring/SCORING.md §7, require >=2 distinct surface profiles and >=2 distinct
    // surface classes among {gui, headless, media, streams, human_codriving} across the >=4 apps.
    let has_surface_diversity = distinct_surface_profiles.len() >= 2 && surface_classes.len() >= 2;
    let ready = distinct_eligible.len() >= required && has_surface_diversity;
    let mut notes = Vec::new();
    if distinct_eligible.len() < required {
        notes.push(format!(
            "Normative weight freeze requires >= {required} distinct freeze-eligible real applications; {} eligible, {} retained for research ({} rejected from freeze). Weights MUST NOT be frozen.",
            distinct_eligible.len(),
            research_entries.len(),
            rejected_inputs.len()
        ));
    }
    if !has_surface_diversity {
        notes.push(format!(
            "Normative freeze dataset lacks required surface diversity per SCORING.md §7: found {} distinct profile(s) and {} surface class(es) {:?}; require >=2 profiles and >=2 classes among gui, headless, media, streams, human_codriving.",
            distinct_surface_profiles.len(),
            surface_classes.len(),
            surface_classes
        ));
    }

    CalibrationReport {
        schema_version: "1.0".to_string(),
        status: if ready {
            "ready_for_review".to_string()
        } else {
            "insufficient_real_apps".to_string()
        },
        distinct_apps: distinct_eligible.len(),
        required_distinct_apps: required,
        research_distinct_apps: distinct_research.len(),
        discrimination_spread,
        surfaces_represented: surfaces_represented.into_iter().collect(),
        ready_to_freeze_weights: ready,
        entries,
        research_entries,
        rejected_inputs,
        sensitivity,
        notes,
    }
}

pub fn round2(x: f64) -> f64 {
    if !x.is_finite() {
        return 0.0;
    }
    (x * 100.0 + 0.5).floor() / 100.0
}

fn rank_indices(scores: &[f64]) -> Vec<usize> {
    let mut idxs: Vec<usize> = (0..scores.len()).collect();
    idxs.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]).then_with(|| a.cmp(&b)));
    idxs
}

/// Emit canonical scoring reference test vectors JSON for cross-language verification.
#[cfg(test)]
pub fn reference_scoring_vectors() -> Value {
    json!({
        "schema_version": "1.0",
        "geometric_mean": [
            { "inputs": [[90.0, 0.5], [90.0, 0.5]], "expected": 90.00 },
            { "inputs": [[100.0, 0.9], [0.0, 0.1]], "expected": 0.00 },
            { "inputs": [[100.0, 0.9], [20.0, 0.1]], "expected": 85.13 },
            { "inputs": [[100.0, 0.9], [50.0, 0.1]], "expected": 93.30 },
            { "inputs": [], "expected": 0.00 }
        ],
        "wilson_95_lb_pct": [
            { "passed": 0, "total": 0, "expected": 0.00 },
            { "passed": 3, "total": 3, "expected": 43.85 },
            { "passed": 10, "total": 10, "expected": 72.25 },
            { "passed": 100, "total": 100, "expected": 96.30 },
            { "passed": 95, "total": 100, "expected": 88.82 }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_rejects_synthetic_and_incomplete_reports() {
        let synthetic = json!({
            "app": { "org": "org", "name": "fake-app", "commit_sha": "a".repeat(40) },
            "app_surfaces": { "gui": true, "mutations": true },
            "dimensions": { "D1": { "score": 10, "checks": [] } },
            "computed_verdict": { "total_score": 100, "tier": "platinum" },
            "blind_agent_friction": { "scenarios_run": 1, "scenarios_passed": 1 }
        });
        let cal = run_calibration(&[synthetic], None);
        assert_eq!(cal.status, "insufficient_real_apps");
        assert!(!cal.ready_to_freeze_weights);
        assert_eq!(cal.distinct_apps, 0);
        assert_eq!(cal.research_distinct_apps, 0);
        assert_eq!(cal.rejected_inputs.len(), 1);
        assert!(
            cal.rejected_inputs[0]
                .reasons
                .iter()
                .any(|r| r.contains("synthetic commit_sha"))
        );

        // Verify unauthenticated `verified` report is rejected when no trust policy authorizes it.
        let unauth_verified = json!({
            "app": { "org": "ml-rust", "name": "demo", "commit_sha": "1234567890abcdef1234567890abcdef12345678" },
            "assessed_at": "2026-12-23T00:00:00Z",
            "rubric_digest": crate::trust::rubric_digest_sha256(),
            "verification": { "status": "verified" },
            "conformance": { "passed": true },
            "blind_agent_friction": { "scenarios_run": 3, "scenarios_passed": 3 }
        });
        let cal2 = run_calibration(&[unauth_verified], None);
        assert!(!cal2.ready_to_freeze_weights);
        assert_eq!(cal2.entries.len(), 0);
        assert_eq!(cal2.research_entries.len(), 0);
        assert_eq!(cal2.rejected_inputs.len(), 1);
    }

    #[test]
    fn reference_scoring_vectors_match_checked_in_json() {
        let on_disk: Value =
            serde_json::from_str(include_str!("../../../spec/vectors/scoring-vectors.json"))
                .unwrap();
        let expected = reference_scoring_vectors();
        let cases = on_disk["aggregate"].as_array().unwrap();
        assert!(cases.len() >= 11);
        for case in cases {
            let scores: Vec<_> = case["scores"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| (s.as_u64().unwrap_or(0), !s.is_null()))
                .collect();
            assert_eq!(
                crate::probes::compute_total_score_over_applicable(&scores),
                case["expected"].as_u64().unwrap(),
                "{case}"
            );
        }
        assert_eq!(on_disk["geometric_mean"], expected["geometric_mean"]);
        assert_eq!(on_disk["wilson_95_lb_pct"], expected["wilson_95_lb_pct"]);
    }

    fn audit_report_validator() -> jsonschema::Validator {
        let schema: Value = serde_json::from_str(include_str!(
            "../../../spec/schemas/audit-report.schema.json"
        ))
        .expect("parse audit-report.schema.json");
        jsonschema::validator_for(&schema).expect("compile audit-report.schema.json")
    }

    fn hex_digest(seed: u8) -> String {
        format!("sha256:{}", format!("{seed:02x}").repeat(32))
    }

    fn scenario_rec(
        scenario_id: &str,
        digest_seed: u8,
        attempt_id: &str,
        outcome: &str,
        is_retry: bool,
        eligible: bool,
    ) -> Value {
        json!({
            "scenario_id": scenario_id,
            "definition_digest": hex_digest(digest_seed),
            "fixture_id": "fixture-default",
            "assessment_run_id": "run-1",
            "attempt_id": attempt_id,
            "outcome": outcome,
            "is_retry": is_retry,
            "eligible": eligible,
            "evidence_ref": format!("evidence/{attempt_id}.json")
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_valid_report(
        org: &str,
        name: &str,
        commit_sha: &str,
        surfaces: Value,
        conformance_passed: bool,
        scenario_results: Option<Vec<Value>>,
        scenarios_run_override: Option<u64>,
        scenarios_passed_override: Option<u64>,
        retry_count_override: Option<u64>,
    ) -> Value {
        let rubric: Value =
            serde_json::from_str(include_str!("../../../spec/v1.0/rubric.json")).unwrap();
        let mut dims = serde_json::Map::new();
        let mut dim_applicability = Vec::new();

        for rdim in rubric["dimensions"].as_array().unwrap() {
            let dim_id = rdim["id"].as_str().unwrap();
            let mut checks = Vec::new();
            let mut earned = 0u64;
            let mut max_app = 0u64;
            for rchk in rdim["checks"].as_array().unwrap() {
                let cid = rchk["id"].as_str().unwrap();
                let layer = rchk["layer"].as_str().unwrap_or("probe");
                let pts = rchk["points"].as_u64().unwrap();
                let applies_when = rchk.get("applies_when").and_then(Value::as_str);
                let applicable = match applies_when {
                    None => true,
                    Some(cond) => {
                        (cond.contains("app_surfaces.gui == true")
                            && surfaces["gui"].as_bool() == Some(true))
                            || (cond.contains("app_surfaces.media == true")
                                && surfaces["media"].as_bool() == Some(true))
                            || (cond.contains("app_surfaces.streams == true")
                                && surfaces["streams"].as_bool() == Some(true))
                            || (cond.contains("app_surfaces.mutations == true")
                                && surfaces["mutations"].as_bool() == Some(true))
                            || (cond.contains("app_surfaces.human_codriving == true")
                                && surfaces["human_codriving"].as_bool() == Some(true))
                    }
                };
                if applicable {
                    max_app += pts;
                    if conformance_passed {
                        earned += pts;
                    }
                    checks.push(json!({
                        "id": cid,
                        "layer": layer,
                        "status": if conformance_passed { "pass" } else { "fail" },
                        "points_awarded": if conformance_passed { pts } else { 0 },
                        "points_possible": pts,
                        "detail": format!("checked {cid}")
                    }));
                } else {
                    checks.push(json!({
                        "id": cid,
                        "layer": layer,
                        "status": "not_applicable",
                        "points_awarded": 0,
                        "points_possible": 0,
                        "detail": "surface not active"
                    }));
                }
            }
            let score = (10 * earned + (max_app / 2))
                .checked_div(max_app)
                .unwrap_or(10);
            dim_applicability.push((score, max_app > 0));
            dims.insert(
                dim_id.to_string(),
                json!({
                    "score": score,
                    "checks": checks
                }),
            );
        }

        let total_score = crate::probes::compute_total_score_over_applicable(&dim_applicability);
        let inv = |ok: bool| {
            json!({
                "status": if ok { "pass" } else { "fail" },
                "evidence": "test invariant"
            })
        };

        let (sr_default, sp_default, retry_default) = match &scenario_results {
            Some(list) => (
                list.len() as u64,
                list.iter().filter(|v| v["outcome"] == "pass").count() as u64,
                list.iter().filter(|v| v["is_retry"] == true).count() as u64,
            ),
            None => (3, 3, 0),
        };
        let mut baf = json!({
            "scenarios_run": scenarios_run_override.unwrap_or(sr_default),
            "scenarios_passed": scenarios_passed_override.unwrap_or(sp_default),
            "total_jobs": sr_default,
            "failed_jobs": sr_default.saturating_sub(sp_default),
            "retry_count": retry_count_override.unwrap_or(retry_default),
            "schema_errors": 0,
            "median_latency_ms": 12.0,
            "p95_latency_ms": 25.0,
            "tool_calls_by_capability": { "core": 3 },
            "benchmark_version": "1.0.0",
            "model_id": "test-model",
            "model_config": { "temperature": 0.0 },
            "fixtures_digest": format!("sha256:{}", "f".repeat(64)),
            "token_budget": 100000,
            "time_budget_s": 120
        });
        if let Some(list) = scenario_results {
            baf.as_object_mut()
                .unwrap()
                .insert("scenario_results".to_string(), Value::Array(list));
        }

        let is_gui = surfaces["gui"].as_bool() == Some(true);
        let is_media = surfaces["media"].as_bool() == Some(true);
        let is_streams = surfaces["streams"].as_bool() == Some(true);
        let sr_eff = scenarios_run_override.unwrap_or(sr_default);
        let sp_eff = scenarios_passed_override.unwrap_or(sp_default);
        let rc_eff = retry_count_override.unwrap_or(retry_default);
        let fj_eff = sr_default.saturating_sub(sp_default);
        let friction_ok = sr_eff >= 3 && sp_eff == sr_eff && rc_eff == 0 && fj_eff == 0;
        let tier = if conformance_passed && total_score >= 95 && friction_ok {
            "platinum"
        } else if conformance_passed && total_score >= 90 {
            "gold"
        } else {
            "none"
        };

        json!({
            "schema_version": "1.0.0",
            "standard_version": "1.0.0",
            "rubric_digest": crate::trust::rubric_digest_sha256(),
            "protocol_version": "1.0.0",
            "assessed_at": "2026-12-23T00:00:00Z",
            "app": {
                "org": org,
                "name": name,
                "version": "1.0.0",
                "commit_sha": commit_sha,
                "repository": format!("https://github.com/{org}/{name}"),
                "platforms": ["linux"]
            },
            "app_surfaces": surfaces,
            "verification": {
                "status": "self_assessed",
                "evidence_class": "live_production",
                "assessment_context": "local_development"
            },
            "conformance": {
                "passed": conformance_passed,
                "runner_version": "0.1.0",
                "profiles_tested": ["axp.core"],
                "tool_coverage": "with_application_tools"
            },
            "platinum_invariants": {
                "axp_conformance_pass": inv(conformance_passed),
                "ci_conformance_wired": inv(conformance_passed),
                "zero_external_harness": inv(conformance_passed),
                "pure_axp_gui_ux_audit": if is_gui { inv(conformance_passed) } else { json!({ "status": "not_applicable", "evidence": "headless" }) },
                "no_inline_base64_media": inv(conformance_passed),
                "no_noop_stubs": inv(conformance_passed),
                "unified_state_coherence": inv(conformance_passed),
                "blind_agent_self_audit_pass": inv(conformance_passed && friction_ok)
            },
            "dimensions": Value::Object(dims),
            "ui_ux_audit": {
                "status": if is_gui { if conformance_passed { "pass" } else { "fail" } } else { "not_applicable" },
                "ui_tree_measured": if is_gui { Some(conformance_passed) } else { None },
                "capture_redacted_before_crop": if is_gui { Some(conformance_passed) } else { None },
                "capture_via_artifact": if is_gui { Some(conformance_passed) } else { None },
                "stub_count": 0,
                "perception_checks_passed": if is_gui { Some(1) } else { None }
            },
            "media_artifact_audit": {
                "status": if is_media || is_streams { if conformance_passed { "pass" } else { "fail" } } else { "not_applicable" },
                "inline_base64_violations": 0,
                "byte_range_verified": if is_media { Some(conformance_passed) } else { None },
                "digest_verified": if is_media { Some(conformance_passed) } else { None },
                "stream_resume_verified": if is_streams { Some(conformance_passed) } else { None }
            },
            "blind_agent_friction": baf,
            "tickets": [],
            "capabilities": {
                "headless_operation": true,
                "live_synchronization": true,
                "self_describing": true,
                "human_takeover": false,
                "undo_and_recovery": true,
                "artifact_management": true,
                "long_running_jobs": true,
                "os_sandboxed": false,
                "durable_sessions": true
            },
            "computed_verdict": {
                "tier": tier,
                "total_score": total_score,
                "platinum_eligible": tier == "platinum",
                "disqualifiers": if tier == "platinum" { json!([]) } else { json!(["not platinum eligible"]) }
            }
        })
    }

    fn gui_mutations_surfaces() -> Value {
        json!({ "gui": true, "media": false, "streams": false, "mutations": true, "human_codriving": false })
    }

    fn headless_surfaces() -> Value {
        json!({ "gui": false, "media": false, "streams": false, "mutations": true, "human_codriving": false })
    }

    fn media_gui_surfaces() -> Value {
        json!({ "gui": true, "media": true, "streams": false, "mutations": true, "human_codriving": false })
    }

    fn three_distinct_passing_scenarios() -> Vec<Value> {
        vec![
            scenario_rec("open-project", 1, "att-1", "pass", false, true),
            scenario_rec("edit-entity", 2, "att-2", "pass", false, true),
            scenario_rec("export-artifact", 3, "att-3", "pass", false, true),
        ]
    }

    #[test]
    fn g4_schema_accepts_scenario_results_and_rejects_bare_scenario_ids() {
        let validator = audit_report_validator();
        let valid = make_valid_report(
            "acme",
            "app-one",
            "1111111111111111111111111111111111111112",
            gui_mutations_surfaces(),
            true,
            Some(three_distinct_passing_scenarios()),
            None,
            None,
            None,
        );
        let errs: Vec<String> = validator
            .iter_errors(&valid)
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect();
        assert!(
            errs.is_empty(),
            "expected valid report against schema, got: {errs:?}"
        );

        let mut with_legacy = valid.clone();
        with_legacy["blind_agent_friction"]
            .as_object_mut()
            .unwrap()
            .insert("scenario_ids".to_string(), json!(["a", "b", "c"]));
        assert!(
            !validator.is_valid(&with_legacy),
            "schema must reject unknown property scenario_ids"
        );
    }

    #[test]
    fn g4_missing_scenario_results_retained_in_research_excluded_from_freeze() {
        let validator = audit_report_validator();
        let rep = make_valid_report(
            "acme",
            "legacy-app",
            "1234567890abcdef1234567890abcdef12345671",
            gui_mutations_surfaces(),
            true,
            None,
            Some(3),
            Some(3),
            Some(0),
        );
        assert!(validator.is_valid(&rep));
        let cal = run_calibration(&[rep], None);
        assert_eq!(cal.research_entries.len(), 1);
        assert_eq!(cal.entries.len(), 0);
        assert!(!cal.ready_to_freeze_weights);
        assert!(
            cal.rejected_inputs[0]
                .reasons
                .iter()
                .any(|r| r.contains("scenario_results"))
        );
    }

    #[test]
    fn g4_duplicate_definition_and_retries_excluded_from_freeze() {
        let retries = vec![
            scenario_rec("same-scenario", 0xaa, "att-1", "pass", false, true),
            scenario_rec("same-scenario-renamed", 0xaa, "att-2", "pass", true, true),
            scenario_rec("same-scenario-again", 0xaa, "att-3", "pass", true, true),
        ];
        let rep = make_valid_report(
            "acme",
            "retry-app",
            "1234567890abcdef1234567890abcdef12345672",
            gui_mutations_surfaces(),
            true,
            Some(retries),
            None,
            None,
            None,
        );
        let derived = derive_and_validate_scenario_counts(&rep).unwrap();
        assert_eq!(derived.total_attempts, 3);
        assert_eq!(derived.total_unique_scenarios, 1);
        assert_eq!(derived.passing_attempts, 3);
        assert_eq!(derived.unique_passing_scenarios, 1);
        assert_eq!(derived.eligible_unique_passing_scenarios, 1);
        assert_eq!(derived.retries, 2);

        let cal = run_calibration(&[rep], None);
        assert_eq!(cal.entries.len(), 0);
        assert_eq!(cal.research_entries.len(), 1);
        assert!(
            cal.rejected_inputs[0]
                .reasons
                .iter()
                .any(|r| r.contains("fewer than 3 eligible unique passing scenarios"))
        );
    }

    #[test]
    fn g4_three_scenarios_with_only_one_passing_excluded_from_freeze() {
        let list = vec![
            scenario_rec("s1", 1, "att-1", "pass", false, true),
            scenario_rec("s2", 2, "att-2", "fail", false, true),
            scenario_rec("s3", 3, "att-3", "unverified", false, true),
        ];
        let rep = make_valid_report(
            "acme",
            "partial-app",
            "1234567890abcdef1234567890abcdef12345673",
            gui_mutations_surfaces(),
            true,
            Some(list),
            None,
            None,
            None,
        );
        let derived = derive_and_validate_scenario_counts(&rep).unwrap();
        assert_eq!(derived.total_unique_scenarios, 3);
        assert_eq!(derived.unique_passing_scenarios, 1);
        assert_eq!(derived.failed_scenarios, 1);
        assert_eq!(derived.unverified_scenarios, 1);

        let cal = run_calibration(&[rep], None);
        assert_eq!(cal.entries.len(), 0);
        assert_eq!(cal.research_entries.len(), 1);
    }

    #[test]
    fn g4_inconsistent_aggregate_counters_rejected() {
        let rep = make_valid_report(
            "acme",
            "mismatch-app",
            "1234567890abcdef1234567890abcdef12345674",
            gui_mutations_surfaces(),
            true,
            Some(vec![
                scenario_rec("s1", 1, "att-1", "pass", false, true),
                scenario_rec("s2", 2, "att-2", "fail", true, true),
                scenario_rec("s3", 3, "att-3", "pass", false, true),
            ]),
            Some(3),
            Some(3), // contradicts 2 passing attempts
            Some(0), // contradicts 1 retry
        );
        let errs = derive_and_validate_scenario_counts(&rep).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("scenarios_passed")));
        assert!(errs.iter().any(|e| e.contains("retry_count")));

        let cal = run_calibration(&[rep], None);
        assert_eq!(cal.entries.len(), 0);
        assert!(!cal.ready_to_freeze_weights);
    }

    #[test]
    fn g4_diversity_and_failed_app_retention_rules() {
        let validator = audit_report_validator();
        let make_n = |idx: u8, name: &str, surfaces: Value, passed: bool| {
            let r = make_valid_report(
                "acme",
                name,
                &format!("1234567890abcdef1234567890abcdef123456{:02x}", idx),
                surfaces,
                passed,
                Some(three_distinct_passing_scenarios()),
                None,
                None,
                None,
            );
            assert!(validator.is_valid(&r));
            r
        };

        // 4 identical GUI+mutations apps pass scenario gate but fail surface diversity.
        let homogeneous = vec![
            make_n(0x10, "app1", gui_mutations_surfaces(), true),
            make_n(0x11, "app2", gui_mutations_surfaces(), true),
            make_n(0x12, "app3", gui_mutations_surfaces(), true),
            make_n(0x13, "app4", gui_mutations_surfaces(), true),
        ];
        let cal_homo = run_calibration(&homogeneous, None);
        assert_eq!(cal_homo.distinct_apps, 4);
        assert!(!cal_homo.ready_to_freeze_weights);
        assert!(
            cal_homo
                .notes
                .iter()
                .any(|n| n.contains("surface diversity"))
        );

        // 3 eligible diverse apps -> insufficient distinct apps.
        let three_diverse = vec![
            make_n(0x20, "app1", gui_mutations_surfaces(), true),
            make_n(0x21, "app2", headless_surfaces(), true),
            make_n(0x22, "app3", media_gui_surfaces(), true),
        ];
        let cal_three = run_calibration(&three_diverse, None);
        assert_eq!(cal_three.distinct_apps, 3);
        assert!(!cal_three.ready_to_freeze_weights);

        // 4 eligible diverse apps + 1 failed app (retained in research, excluded from freeze) -> ready_for_review.
        let mut full_set = three_diverse;
        full_set.push(make_n(0x23, "app4", headless_surfaces(), true));
        full_set.push(make_n(0x24, "failed-app", gui_mutations_surfaces(), false));
        let cal_full = run_calibration(&full_set, None);
        assert_eq!(cal_full.distinct_apps, 4);
        assert_eq!(cal_full.research_distinct_apps, 5);
        assert!(cal_full.ready_to_freeze_weights);
        assert_eq!(cal_full.status, "ready_for_review");
        assert_eq!(cal_full.rejected_inputs.len(), 1);
        assert_eq!(cal_full.rejected_inputs[0].app_id, "acme/failed-app");
    }
}
