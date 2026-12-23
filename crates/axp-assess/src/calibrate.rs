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

/// Evaluate a collection of audit-report JSON documents through the calibration pipeline.
/// - `research_entries` retains all structurally valid, non-synthetic reports (including failed or
///   incomplete applications) for discrimination and weight-perturbation sensitivity analysis.
/// - `entries` and `ready_to_freeze_weights` strictly gate normative weight freeze on authentic,
///   rubric-valid, conformance-passing, >=3-scenario applications (verified against `policy` when
///   `verification.status == "verified"`).
pub fn run_calibration(
    reports: &[Value],
    policy: Option<&crate::trust::TrustPolicy>,
) -> CalibrationReport {
    let mut distinct_eligible = BTreeSet::new();
    let mut distinct_research = BTreeSet::new();
    let mut seen_commits = BTreeSet::new();
    let mut surfaces_represented = BTreeSet::new();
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
        if rep["conformance"]["passed"].as_bool() != Some(true) {
            freeze_reasons.push("conformance.passed is not true".to_string());
        }
        let sr_chk = rep["blind_agent_friction"]["scenarios_run"]
            .as_u64()
            .unwrap_or(0);
        let sp_chk = rep["blind_agent_friction"]["scenarios_passed"]
            .as_u64()
            .unwrap_or(0);
        // Section G: when explicit `scenario_ids` are provided, count distinct scenario identities
        // instead of trusting potentially repeated counters.
        let unique_scenario_count =
            rep["blind_agent_friction"]["scenario_ids"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .collect::<BTreeSet<_>>()
                        .len() as u64
                });
        if let Some(uniq) = unique_scenario_count
            && uniq < 3
        {
            freeze_reasons.push(format!(
                "fewer than 3 unique scenario identities ({uniq} unique)"
            ));
        }
        if sr_chk < 3 {
            freeze_reasons.push("fewer than 3 runtime scenarios_run".to_string());
        }
        if sp_chk < 3 || sp_chk > sr_chk {
            freeze_reasons.push(format!(
                "insufficient successful scenario execution (passed={sp_chk}, run={sr_chk})"
            ));
        }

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
        let sr = rep["blind_agent_friction"]["scenarios_run"]
            .as_u64()
            .unwrap_or(0);
        let sp = rep["blind_agent_friction"]["scenarios_passed"]
            .as_u64()
            .unwrap_or(0);
        let w95 = round2(wilson_lower_bound_95(sp, sr));

        let freeze_eligible = freeze_reasons.is_empty();
        let entry = CalibrationEntry {
            org,
            app,
            commit_sha,
            normative_score,
            geometric_score: geom,
            wilson_95_lb_pct: w95,
            unique_scenarios_run: sr,
            unique_scenarios_passed: sp,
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
    let has_surface_diversity =
        surfaces_represented.contains("gui") && surfaces_represented.contains("mutations");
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
        notes.push(
            "Normative freeze dataset lacks required surface diversity (must cover at least gui and mutations)."
                .to_string(),
        );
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
        assert_eq!(on_disk["geometric_mean"], expected["geometric_mean"]);
        assert_eq!(on_disk["wilson_95_lb_pct"], expected["wilson_95_lb_pct"]);
    }
}
