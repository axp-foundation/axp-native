//! Obligation-level ledger validator (`spec/ledger.json`).
//! Ensures no missing IDs, no duplicate IDs, every embedded `rubric.json` check & invariant
//! is tracked, every referenced enforcement file exists, and no `implemented` row lacks tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckBehaviouralSummary {
    pub check_id: String,
    pub verification_level: String,
    pub status: String,
    pub observed_property: String,
    pub positive_cases: Vec<String>,
    pub negative_cases: Vec<String>,
    pub lying_self_audit_tested: bool,
    pub independently_detected: bool,
    pub remaining_gaps: String,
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
    let rubric_checks: BTreeSet<String> = rubric_check_entries()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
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
        // For black_box_cert rows claiming V3+, enforce paired existing tests and no unresolved blocker.
        if row.category == "black_box_cert"
            && matches!(row.verification_level.as_str(), "V3" | "V4" | "V5")
        {
            if row.positive_tests.is_empty() {
                errors.push(format!(
                    "{}: black_box_cert at {} requires >= 1 positive_test",
                    row.id, row.verification_level
                ));
            }
            if row.negative_tests.is_empty() {
                errors.push(format!(
                    "{}: black_box_cert at {} requires >= 1 negative_test",
                    row.id, row.verification_level
                ));
            }
            let remaining = row.remaining_work.trim();
            if row.status == "implemented"
                && row.upstream_dependency.is_some()
                && !remaining.is_empty()
                && !remaining.eq_ignore_ascii_case("none")
            {
                errors.push(format!(
                    "{}: status=implemented conflicts with upstream_dependency and unresolved remaining_work '{}'",
                    row.id, remaining
                ));
            }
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
        let mut row_existing_tests = Vec::new();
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
            } else {
                row_existing_tests.push(trimmed);
            }
        }
        // Per-check assertion traceability for V3+ black_box_cert rubric check rows.
        if row.category == "black_box_cert"
            && matches!(row.verification_level.as_str(), "V3" | "V4" | "V5")
            && rubric_checks.contains(&row.id)
            && !row_existing_tests.is_empty()
            && !row_existing_tests
                .iter()
                .any(|t| test_reference_contains_token(t, &row.id, repo_root, &repo_test_corpus))
        {
            errors.push(format!(
                "{}: no referenced test body/file contains check id token '{}'",
                row.id, row.id
            ));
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

fn extract_rust_fn_body<'a>(corpus: &'a str, fn_name: &str) -> Option<&'a str> {
    let needle = format!("fn {fn_name}(");
    let start = corpus.find(&needle)?;
    let rest = &corpus[start..];
    let brace_rel = rest.find('{')?;
    let body_start = start + brace_rel;
    let mut depth = 0usize;
    for (offset, ch) in corpus[body_start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&corpus[body_start..=body_start + offset]);
                }
            }
            _ => {}
        }
    }
    Some(&corpus[body_start..])
}

fn test_reference_contains_token(
    reference: &str,
    token: &str,
    repo_root: &Path,
    corpus: &str,
) -> bool {
    if reference.ends_with(".mjs") || reference.contains('/') {
        let file_part = reference.split('#').next().unwrap_or(reference);
        return fs::read_to_string(repo_root.join(file_part))
            .map(|text| text.contains(token))
            .unwrap_or(false);
    }
    let fn_name = reference.rsplit("::").next().unwrap_or(reference);
    if fn_name.is_empty() {
        return false;
    }
    extract_rust_fn_body(corpus, fn_name)
        .map(|body| body.contains(token))
        .unwrap_or(false)
}

fn rubric_check_entries() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(rubric) = serde_json::from_str::<Value>(RUBRIC_JSON)
        && let Some(dims) = rubric["dimensions"].as_array()
    {
        for dim in dims {
            if let Some(checks) = dim["checks"].as_array() {
                for chk in checks {
                    if let Some(cid) = chk["id"].as_str() {
                        let desc = chk["title"]
                            .as_str()
                            .or_else(|| chk["description"].as_str())
                            .unwrap_or("")
                            .to_string();
                        out.push((cid.to_string(), desc));
                    }
                }
            }
        }
    }
    out
}

pub fn generate_behavioural_summary(
    ledger: &ObligationLedger,
    _repo_root: &Path,
) -> Vec<CheckBehaviouralSummary> {
    let by_id: BTreeMap<&str, &ObligationRow> =
        ledger.rows.iter().map(|r| (r.id.as_str(), r)).collect();

    rubric_check_entries()
        .into_iter()
        .map(|(check_id, fallback_desc)| {
            if let Some(row) = by_id.get(check_id.as_str()) {
                let vlevel = row.verification_level.clone();
                let is_v3_plus = matches!(vlevel.as_str(), "V3" | "V4" | "V5");
                let lying_self_audit_tested =
                    is_v3_plus && !row.behavioural_defect_fixture.trim().is_empty();
                let independently_detected = matches!(vlevel.as_str(), "V4" | "V5")
                    || (is_v3_plus && row.status == "implemented");
                let observed_property = if row.evidence.trim().is_empty() {
                    fallback_desc
                } else {
                    row.evidence.clone()
                };
                CheckBehaviouralSummary {
                    check_id,
                    verification_level: vlevel,
                    status: row.status.clone(),
                    observed_property,
                    positive_cases: row.positive_tests.clone(),
                    negative_cases: row.negative_tests.clone(),
                    lying_self_audit_tested,
                    independently_detected,
                    remaining_gaps: row.remaining_work.clone(),
                }
            } else {
                CheckBehaviouralSummary {
                    check_id,
                    verification_level: "V0".to_string(),
                    status: "unverified".to_string(),
                    observed_property: fallback_desc,
                    positive_cases: Vec::new(),
                    negative_cases: Vec::new(),
                    lying_self_audit_tested: false,
                    independently_detected: false,
                    remaining_gaps: "missing from ledger".to_string(),
                }
            }
        })
        .collect()
}

pub fn render_behavioural_summary_markdown(rows: &[CheckBehaviouralSummary]) -> String {
    let escape_cell = |s: &str| s.replace('|', "\\|").replace('\n', " ");

    let mut out = String::new();
    out.push_str("| Check ID | V-Level | Status | Observed Property | Positive Cases | Negative Cases | Lying Self-Audit Tested | Independently Detected | Remaining Gaps |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");

    let mut v_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for lvl in ["V0", "V1", "V2", "V3", "V4", "V5"] {
        v_counts.insert(lvl, 0);
    }
    let mut status_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for row in rows {
        *v_counts.entry(row.verification_level.as_str()).or_insert(0) += 1;
        *status_counts.entry(row.status.as_str()).or_insert(0) += 1;
        let pos = row.positive_cases.join(", ");
        let neg = row.negative_cases.join(", ");
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            escape_cell(&row.check_id),
            escape_cell(&row.verification_level),
            escape_cell(&row.status),
            escape_cell(&row.observed_property),
            escape_cell(&pos),
            escape_cell(&neg),
            row.lying_self_audit_tested,
            row.independently_detected,
            escape_cell(&row.remaining_gaps),
        ));
    }

    out.push_str("\n### Counts by Verification Level\n");
    for (lvl, count) in &v_counts {
        out.push_str(&format!("- {lvl}: {count}\n"));
    }
    out.push_str("\n### Counts by Status\n");
    for (status, count) in &status_counts {
        out.push_str(&format!("- {status}: {count}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_repo(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("axp_ledger_{label}_{nanos}"));
        let src_dir = dir.join("crates/axp-assess/src");
        fs::create_dir_all(&src_dir).expect("create temp repo dirs");
        dir
    }

    fn make_row(id: &str, category: &str, vlevel: &str, status: &str) -> ObligationRow {
        ObligationRow {
            id: id.to_string(),
            source_clause: "spec/v1.0/rubric.json".to_string(),
            applicability: "always".to_string(),
            category: category.to_string(),
            component: "axp-assess".to_string(),
            enforcement: "crates/axp-assess/src/probes.rs".to_string(),
            evidence: format!("evidence for {id}"),
            verification_level: vlevel.to_string(),
            behavioural_defect_fixture: if matches!(vlevel, "V3" | "V4" | "V5") {
                format!("defect fixture for {id}")
            } else {
                String::new()
            },
            upstream_dependency: None,
            positive_tests: vec!["pos_test".to_string()],
            negative_tests: vec!["neg_test".to_string()],
            ci_job: "cargo-test".to_string(),
            status: status.to_string(),
            remaining_work: if status == "implemented" {
                "None".to_string()
            } else {
                "needs V3 fixture".to_string()
            },
        }
    }

    fn make_full_valid_ledger() -> ObligationLedger {
        let rubric: Value = serde_json::from_str(RUBRIC_JSON).expect("parse rubric");
        let mut rows = Vec::new();
        if let Some(invs) = rubric["platinum_invariants"].as_array() {
            for inv in invs {
                if let Some(id) = inv["id"].as_str() {
                    rows.push(make_row(id, "governance", "V3", "implemented"));
                }
            }
        }
        if let Some(dims) = rubric["dimensions"].as_array() {
            for dim in dims {
                if let Some(did) = dim["id"].as_str() {
                    rows.push(make_row(did, "governance", "V3", "implemented"));
                }
                if let Some(checks) = dim["checks"].as_array() {
                    for chk in checks {
                        if let Some(cid) = chk["id"].as_str() {
                            rows.push(make_row(cid, "black_box_cert", "V3", "implemented"));
                        }
                    }
                }
            }
        }
        ObligationLedger {
            schema_version: "1.0".to_string(),
            baseline_commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
            rows,
        }
    }

    fn write_matching_repo_files(repo: &Path) {
        let src = repo.join("crates/axp-assess/src");
        fs::write(src.join("probes.rs"), "// stub\n").expect("write probes.rs");
        let mut tokens = String::new();
        for (cid, _) in rubric_check_entries() {
            tokens.push_str(&format!("    let _ = \"{cid}\";\n"));
        }
        let test_src = format!("fn pos_test() {{\n{tokens}}}\nfn neg_test() {{\n{tokens}}}\n");
        fs::write(src.join("tests.rs"), test_src).expect("write tests.rs");
    }

    #[test]
    fn valid_ledger_passes_validation() {
        let repo = make_temp_repo("valid");
        write_matching_repo_files(&repo);
        let ledger = make_full_valid_ledger();
        let errors = validate_ledger(&ledger, &repo);
        let _ = fs::remove_dir_all(&repo);
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn missing_referenced_test_fails() {
        let repo = make_temp_repo("missing_test");
        write_matching_repo_files(&repo);
        let mut ledger = make_full_valid_ledger();
        ledger.rows[0].positive_tests = vec!["nonexistent_test_fn".to_string()];
        let errors = validate_ledger(&ledger, &repo);
        let _ = fs::remove_dir_all(&repo);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("nonexistent_test_fn") && e.contains("does not exist")),
            "expected missing test error, got: {errors:?}"
        );
    }

    #[test]
    fn black_box_cert_v2_implemented_fails() {
        let repo = make_temp_repo("v2_impl");
        write_matching_repo_files(&repo);
        let mut ledger = make_full_valid_ledger();
        let row = ledger
            .rows
            .iter_mut()
            .find(|r| r.category == "black_box_cert")
            .expect("black_box_cert row");
        row.verification_level = "V2".to_string();
        row.status = "implemented".to_string();
        let errors = validate_ledger(&ledger, &repo);
        let _ = fs::remove_dir_all(&repo);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cannot be marked status=implemented")),
            "expected V2 implemented error, got: {errors:?}"
        );
    }

    #[test]
    fn v3_row_with_empty_behavioural_defect_fixture_fails() {
        let repo = make_temp_repo("v3_empty_fixture");
        write_matching_repo_files(&repo);
        let mut ledger = make_full_valid_ledger();
        let row = ledger
            .rows
            .iter_mut()
            .find(|r| r.category == "black_box_cert")
            .expect("black_box_cert row");
        row.behavioural_defect_fixture = String::new();
        let errors = validate_ledger(&ledger, &repo);
        let _ = fs::remove_dir_all(&repo);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("requires non-empty behavioural_defect_fixture")),
            "expected empty behavioural_defect_fixture error, got: {errors:?}"
        );
    }

    #[test]
    fn generate_behavioural_summary_covers_all_51_checks_and_counts() {
        let repo = make_temp_repo("summary");
        let mut ledger = make_full_valid_ledger();
        let mut v2_count = 0usize;
        for row in ledger
            .rows
            .iter_mut()
            .filter(|r| r.category == "black_box_cert")
        {
            if v2_count < 3 {
                row.verification_level = "V2".to_string();
                row.status = "partial".to_string();
                row.behavioural_defect_fixture = String::new();
                v2_count += 1;
            }
        }
        let summary = generate_behavioural_summary(&ledger, &repo);
        let _ = fs::remove_dir_all(&repo);
        assert_eq!(summary.len(), 51, "expected 51 rubric checks");
        let md = render_behavioural_summary_markdown(&summary);
        assert!(
            md.contains("- V2: 3"),
            "expected V2 count in markdown:\n{md}"
        );
        assert!(
            md.contains("- V3: 48"),
            "expected V3 count in markdown:\n{md}"
        );
        assert!(
            md.contains("- partial: 3"),
            "expected partial count in markdown:\n{md}"
        );
        assert!(
            md.contains("- implemented: 48"),
            "expected implemented count in markdown:\n{md}"
        );
    }
}
