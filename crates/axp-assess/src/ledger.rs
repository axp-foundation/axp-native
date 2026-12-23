//! Obligation-level ledger validator (`spec/ledger.json`).
//! Ensures no missing IDs, no duplicate IDs, every embedded `rubric.json` check & invariant
//! is tracked, every referenced enforcement file exists, and no `implemented` row lacks tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");

#[derive(Debug, Clone, Deserialize)]
pub struct ObligationLedger {
    pub schema_version: String,
    pub baseline_commit: String,
    pub rows: Vec<ObligationRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ObligationRow {
    pub id: String,
    pub source_clause: String,
    pub applicability: String,
    pub category: String,
    pub component: String,
    pub enforcement: String,
    pub evidence: String,
    /// Engineering verification maturity level (`V0`..`V5`), distinct from E0..E3 evidence assurance.
    pub verification_level: String,
    /// Exact defective application behaviour exercised while keeping self-audit identical (required for V3+).
    #[serde(default)]
    pub behavioural_defect_fixture: String,
    /// Separate upstream dependency if blocked outside `axp-native` (e.g. `ml-rust/axp`).
    #[serde(default)]
    pub upstream_dependency: Option<String>,
    pub positive_tests: Vec<String>,
    pub negative_tests: Vec<String>,
    pub ci_job: String,
    pub status: String,
    pub remaining_work: String,
}

pub fn validate_ledger(ledger: &ObligationLedger, repo_root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    if ledger.schema_version != "1.0" {
        errors.push(format!(
            "unsupported ledger schema_version '{}'",
            ledger.schema_version
        ));
    }
    if ledger.baseline_commit.len() != 40 {
        errors.push(format!(
            "invalid baseline_commit '{}'",
            ledger.baseline_commit
        ));
    }

    let valid_statuses = [
        "implemented",
        "partial",
        "deferred",
        "unverified",
        "blocked",
    ];
    let valid_categories = [
        "black_box_cert",
        "engineering_review",
        "governance",
        "calibration",
        "static_coverage",
    ];
    let valid_vlevels = ["V0", "V1", "V2", "V3", "V4", "V5"];
    let mut seen_ids = BTreeSet::new();
    let mut covered_clauses = BTreeSet::new();

    // Collect all real test symbols/files in the repository so phantom test names fail CI.
    let repo_test_corpus = collect_test_corpus(repo_root);
    let mut test_ref_counts: BTreeMap<String, usize> = BTreeMap::new();

    for row in &ledger.rows {
        if row.id.trim().is_empty() {
            errors.push("ledger row has empty id".to_string());
        } else if !seen_ids.insert(row.id.clone()) {
            errors.push(format!("duplicate ledger id '{}'", row.id));
        }
        if !valid_statuses.contains(&row.status.as_str()) {
            errors.push(format!("{}: invalid status '{}'", row.id, row.status));
        }
        if !valid_categories.contains(&row.category.as_str()) {
            errors.push(format!("{}: invalid category '{}'", row.id, row.category));
        }
        if !valid_vlevels.contains(&row.verification_level.as_str()) {
            errors.push(format!(
                "{}: invalid verification_level '{}' (expected V0..V5)",
                row.id, row.verification_level
            ));
        }
        if matches!(row.verification_level.as_str(), "V3" | "V4" | "V5")
            && row.behavioural_defect_fixture.trim().is_empty()
        {
            errors.push(format!(
                "{}: verification_level={} requires non-empty behavioural_defect_fixture",
                row.id, row.verification_level
            ));
        }
        if let Some(ref dep) = row.upstream_dependency
            && dep.trim().is_empty()
        {
            errors.push(format!(
                "{}: upstream_dependency must be null or a non-empty description",
                row.id
            ));
        }
        // Prevent conflating V2 (evidence-processing test) with implemented V3+ behavioural verification
        // on black-box certification rows.
        if row.category == "black_box_cert"
            && row.status == "implemented"
            && matches!(row.verification_level.as_str(), "V0" | "V1" | "V2")
        {
            errors.push(format!(
                "{}: black_box_cert row at {} cannot be marked status=implemented (must remain partial until V3 behavioural regression exists)",
                row.id, row.verification_level
            ));
        }
        if row.source_clause.trim().is_empty()
            || row.applicability.trim().is_empty()
            || row.component.trim().is_empty()
            || row.evidence.trim().is_empty()
            || row.ci_job.trim().is_empty()
        {
            errors.push(format!("{}: missing required metadata fields", row.id));
        }
        if row.status != "implemented" && row.remaining_work.trim().is_empty() {
            errors.push(format!(
                "{}: non-implemented row must document remaining_work",
                row.id
            ));
        }
        if !row.enforcement.is_empty() && row.enforcement != "N/A" {
            let file_part = row
                .enforcement
                .split(':')
                .next()
                .unwrap_or(&row.enforcement);
            if !repo_root.join(file_part).exists() {
                errors.push(format!(
                    "{}: enforcement path '{}' does not exist",
                    row.id, file_part
                ));
            }
        }
        for t in row.positive_tests.iter().chain(row.negative_tests.iter()) {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                errors.push(format!("{}: empty test reference", row.id));
                continue;
            }
            *test_ref_counts.entry(trimmed.to_string()).or_insert(0) += 1;
            if !test_reference_exists(trimmed, repo_root, &repo_test_corpus) {
                errors.push(format!(
                    "{}: referenced test '{}' does not exist in repository",
                    row.id, trimmed
                ));
            }
        }
        if row.status == "implemented" {
            if row.positive_tests.is_empty() {
                errors.push(format!(
                    "{}: status=implemented requires >= 1 positive_test",
                    row.id
                ));
            }
            if row.negative_tests.is_empty() {
                errors.push(format!(
                    "{}: status=implemented requires >= 1 negative_test",
                    row.id
                ));
            }
            if row.positive_tests.len() == 1
                && row.negative_tests.len() == 1
                && row.positive_tests[0] == row.negative_tests[0]
                && !row.positive_tests[0].contains("pairs")
                && !row.positive_tests[0].contains("vs_")
                && !row.positive_tests[0].contains("detects_")
                && !row.positive_tests[0].contains("rejects_")
                && !row.positive_tests[0].contains("separates_")
                && !row.positive_tests[0].contains("test.mjs")
                && !row.positive_tests[0].contains("verify-vectors.mjs")
            {
                errors.push(format!(
                    "{}: positive_tests and negative_tests cite the same single generic test '{}' without paired positive/negative coverage",
                    row.id, row.positive_tests[0]
                ));
            }
        }
        covered_clauses.insert(row.id.clone());
    }

    // Verify every Platinum invariant in embedded rubric.json has a dedicated ledger row.
    if let Ok(rubric) = serde_json::from_str::<Value>(RUBRIC_JSON) {
        if let Some(invs) = rubric["platinum_invariants"].as_array() {
            for inv in invs {
                let id = inv["id"].as_str().unwrap_or("");
                let code = inv["code"].as_str().unwrap_or("");
                if !id.is_empty()
                    && !covered_clauses.contains(id)
                    && !covered_clauses.contains(code)
                {
                    errors.push(format!(
                        "rubric invariant '{code}' ('{id}') missing from spec/ledger.json"
                    ));
                }
            }
        }
        if let Some(dims) = rubric["dimensions"].as_array() {
            for dim in dims {
                if let Some(did) = dim["id"].as_str()
                    && !covered_clauses.contains(did)
                {
                    errors.push(format!(
                        "rubric dimension '{did}' missing from spec/ledger.json"
                    ));
                }
                if let Some(checks) = dim["checks"].as_array() {
                    for chk in checks {
                        if let Some(cid) = chk["id"].as_str()
                            && !covered_clauses.contains(cid)
                        {
                            errors.push(format!(
                                "rubric check '{cid}' missing from spec/ledger.json"
                            ));
                        }
                    }
                }
            }
        }
    }

    errors
}

fn collect_test_corpus(repo_root: &Path) -> String {
    let mut out = String::new();
    let dirs = [
        repo_root.join("crates/axp-assess/src"),
        repo_root.join("crates/axp-coverage/src"),
        repo_root.join("crates/axp-coverage-codegraph/src"),
        repo_root.join("crates/axp-coverage-codegraph/tests"),
    ];
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("rs")
                    && let Ok(text) = fs::read_to_string(&p)
                {
                    out.push_str(&text);
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn test_reference_exists(reference: &str, repo_root: &Path, corpus: &str) -> bool {
    if reference.ends_with(".mjs") || reference.contains('/') {
        let file_part = reference.split('#').next().unwrap_or(reference);
        return repo_root.join(file_part).exists();
    }
    let fn_name = reference.rsplit("::").next().unwrap_or(reference);
    if fn_name.is_empty() {
        return false;
    }
    corpus.contains(&format!("fn {fn_name}("))
}
