//! Obligation-level ledger validator (`spec/ledger.json`).
//! Ensures no missing IDs, no duplicate IDs, every embedded `rubric.json` check & invariant
//! is tracked, every referenced enforcement file exists, and no `implemented` row lacks tests.

use std::collections::BTreeSet;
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
    let mut seen_ids = BTreeSet::new();
    let mut covered_clauses = BTreeSet::new();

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
