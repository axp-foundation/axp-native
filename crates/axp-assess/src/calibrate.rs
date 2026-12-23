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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensitivityRow {
    pub dimension: String,
    pub weight_delta_pct: f64,
    pub max_score_shift: f64,
    pub rank_order_preserved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub schema_version: String,
    pub status: String,
    pub distinct_apps: usize,
    pub required_distinct_apps: usize,
    pub ready_to_freeze_weights: bool,
    pub entries: Vec<CalibrationEntry>,
    pub sensitivity: Vec<SensitivityRow>,
    pub notes: Vec<String>,
}

/// Evaluate a collection of audit-report JSON documents through the calibration pipeline.
pub fn run_calibration(reports: &[Value]) -> CalibrationReport {
    let mut distinct = BTreeSet::new();
    let mut entries = Vec::new();
    let mut dim_vectors: Vec<Vec<(String, f64)>> = Vec::new();

    for rep in reports {
        let org = rep["app"]["org"].as_str().unwrap_or("unknown").to_string();
        let app = rep["app"]["name"].as_str().unwrap_or("unknown").to_string();
        let commit_sha = rep["app"]["commit_sha"].as_str().unwrap_or("").to_string();
        distinct.insert(format!("{org}/{app}"));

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

        dim_vectors.push(dvec);
        entries.push(CalibrationEntry {
            org,
            app,
            commit_sha,
            normative_score,
            geometric_score: geom,
            wilson_95_lb_pct: w95,
            unique_scenarios_run: sr,
            unique_scenarios_passed: sp,
            tier,
            surfaces,
        });
    }

    // Weight-perturbation sensitivity analysis (+20% on each dimension).
    let base_order: Vec<usize> = rank_indices(
        &entries
            .iter()
            .map(|e| e.geometric_score)
            .collect::<Vec<_>>(),
    );
    let mut sensitivity = Vec::new();
    for dim_id in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
        let mut shifted_scores = Vec::with_capacity(dim_vectors.len());
        let mut max_shift = 0.0f64;
        for (idx, dvec) in dim_vectors.iter().enumerate() {
            let weighted: Vec<(f64, f64)> = dvec
                .iter()
                .map(|(k, v)| (*v, if k == dim_id { 1.2 } else { 1.0 }))
                .collect();
            let s = round2(weighted_geometric_mean(&weighted));
            let shift = (s - entries[idx].geometric_score).abs();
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

    let required = 4usize;
    let ready = distinct.len() >= required;
    let mut notes = Vec::new();
    if !ready {
        notes.push(format!(
            "Calibration requires >= {required} distinct real applications; only {} provided. Weights MUST NOT be frozen.",
            distinct.len()
        ));
    }

    CalibrationReport {
        schema_version: "1.0".to_string(),
        status: if ready {
            "ready_for_review".to_string()
        } else {
            "insufficient_real_apps".to_string()
        },
        distinct_apps: distinct.len(),
        required_distinct_apps: required,
        ready_to_freeze_weights: ready,
        entries,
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
    fn calibration_flags_insufficient_apps_and_computes_sensitivity() {
        let rep1 = json!({
            "app": { "org": "org", "name": "app-a", "commit_sha": "a".repeat(40) },
            "app_surfaces": { "gui": true, "mutations": true },
            "dimensions": {
                "D1": { "score": 10, "checks": [{ "status": "pass" }] },
                "D2": { "score": 10, "checks": [{ "status": "pass" }] },
                "D3": { "score": 5, "checks": [{ "status": "pass" }] }
            },
            "computed_verdict": { "total_score": 83, "tier": "silver" },
            "blind_agent_friction": { "scenarios_run": 10, "scenarios_passed": 10 }
        });
        let rep2 = json!({
            "app": { "org": "org", "name": "app-b", "commit_sha": "b".repeat(40) },
            "app_surfaces": { "gui": false, "mutations": true },
            "dimensions": {
                "D1": { "score": 9, "checks": [{ "status": "pass" }] },
                "D2": { "score": 9, "checks": [{ "status": "pass" }] },
                "D3": { "score": 9, "checks": [{ "status": "pass" }] }
            },
            "computed_verdict": { "total_score": 90, "tier": "gold" },
            "blind_agent_friction": { "scenarios_run": 3, "scenarios_passed": 3 }
        });
        let cal = run_calibration(&[rep1, rep2]);
        assert_eq!(cal.status, "insufficient_real_apps");
        assert!(!cal.ready_to_freeze_weights);
        assert_eq!(cal.distinct_apps, 2);
        // Geometric mean penalizes app-a's weak D3=50 (79.37) vs balanced app-b (90.00).
        assert!(cal.entries[1].geometric_score > cal.entries[0].geometric_score);
        assert_eq!(cal.entries[0].wilson_95_lb_pct, 72.25);
        assert_eq!(cal.entries[1].wilson_95_lb_pct, 43.85);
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
