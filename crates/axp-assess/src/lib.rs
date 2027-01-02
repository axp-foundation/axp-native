//! `axp-assess` library — AXP Native 1.0 live probes, evidence verification, trust policy,
//! scenario/counterfactual runners, calibration, and optional AXP Coverage 1.0 integration.

use serde_json::Value;

pub mod anas;
pub mod calibrate;
#[cfg(test)]
mod closure_tests;
pub mod config;
pub mod conformance;
pub mod evidence;
pub mod external_evidence;
pub mod fixture_plan;
pub mod ledger;
pub mod mutation_calibration;
pub mod probes;
pub mod protocol_schema;
#[cfg(test)]
mod rubric_regressions;
pub mod scenarios;
pub mod supervisor;
#[cfg(test)]
mod tamper_tests;
pub mod trust;
pub mod ux_check;
#[cfg(test)]
mod work_order_tests;

pub const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");
pub const AUDIT_REPORT_SCHEMA: &str =
    include_str!("../../../spec/schemas/audit-report.schema.json");
pub const PROFILE_SCHEMA: &str = include_str!("../../../spec/schemas/profile.schema.json");
pub const COVERAGE_REPORT_SCHEMA: &str =
    include_str!("../../../spec/coverage/coverage-report.schema.json");
pub const EXPOSURE_POLICY_SCHEMA: &str =
    include_str!("../../../spec/coverage/exposure-policy.schema.json");

/// Portable AXP Native evidence bundle kinds supported by standalone verification.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EvidenceBundleKind {
    ScenarioEvidence,
    ExternalEvidence,
    ConformanceEvidence,
    CiEvidence,
    RecoveryEvidence,
}

/// Independently verify a portable evidence bundle (`ScenarioEvidence`, `ExternalAssessmentEvidence`,
/// `ConformanceEvidence`, `CiEvidence`, or `RecoveryEvidence`) structurally, semantically, and
/// (when `policy` is provided) cryptographically against a verifier-controlled `TrustPolicy`.
pub fn verify_evidence_bundle(
    kind: EvidenceBundleKind,
    raw_json: &str,
    policy: Option<&trust::TrustPolicy>,
    now_unix: u64,
) -> Result<Vec<String>, String> {
    let mut errors = Vec::new();
    match kind {
        EvidenceBundleKind::ScenarioEvidence => {
            let ev: scenarios::ScenarioEvidence = serde_json::from_str(raw_json)
                .map_err(|e| format!("parse ScenarioEvidence: {e}"))?;
            if ev.schema_version != "1.0" {
                errors.push(format!(
                    "/schema_version: unsupported '{}', expected '1.0'",
                    ev.schema_version
                ));
            }
            if ev.suite_id.trim().is_empty() {
                errors.push("/suite_id: must be non-empty".to_string());
            }
            if ev.assessment_run_id.trim().is_empty() {
                errors.push("/assessment_run_id: must be non-empty".to_string());
            }
            if ev.primary_session_id == ev.observer_session_id {
                errors.push(
                    "/observer_session_id: observer session must be distinct from primary_session_id"
                        .to_string(),
                );
            }
            let distinct_observer = !ev.observer_session_id.trim().is_empty()
                && ev.observer_session_id != ev.primary_session_id;
            let mut passed_recomputed = 0usize;
            for obs in &ev.observations {
                let pred_results: Vec<(String, bool, bool, bool)> = obs
                    .predicate_observations
                    .iter()
                    .map(|p| {
                        (
                            p.op.clone(),
                            p.recomputed_ok,
                            p.already_satisfied,
                            p.semantic_changed,
                        )
                    })
                    .collect();
                let unaff_results: Vec<(String, bool)> = obs
                    .unaffected_observations
                    .iter()
                    .map(|u| (u.uri.clone(), u.preserved))
                    .collect();
                let control_step = scenarios::is_proven_control_step(&ev, obs);
                let recomputed = evidence::recompute_step_verdict(&evidence::RawStepCheckInput {
                    terminal_status: &obs.terminal_status,
                    job_id: obs.job_id.as_deref().unwrap_or(""),
                    contract_read_only: obs.contract_read_only,
                    dry_run: obs.dry_run,
                    expect_denied: obs.expect_denied,
                    predicate_results: &pred_results,
                    unaffected_results: &unaff_results,
                    claimed_passed: obs.passed && !control_step,
                    claimed_postcondition_verified: obs.postcondition_verified && !control_step,
                    claimed_independent_mutation_verified: obs.independent_mutation_verified,
                    distinct_observer,
                });
                if recomputed.recomputed_passed || (control_step && obs.passed) {
                    passed_recomputed += 1;
                }
                for c in recomputed.integrity_errors {
                    errors.push(format!("/observations/{}: {c}", obs.step_id));
                }
            }
            if ev.total_steps != ev.observations.len() {
                errors.push(format!(
                    "/total_steps: claimed {} != observations.len() {}",
                    ev.total_steps,
                    ev.observations.len()
                ));
            }
            if ev.passed_steps != passed_recomputed {
                errors.push(format!(
                    "/passed_steps: claimed {} != recomputed {}",
                    ev.passed_steps, passed_recomputed
                ));
            }
            if let Some(pol) = policy {
                let mut unsigned = ev.clone();
                unsigned.auth = None;
                let payload = serde_json::to_vec(&unsigned).unwrap_or_default();
                match ev.auth.as_ref() {
                    Some(auth) => {
                        if let Err(e) = trust::verify_evidence_auth(&payload, auth, pol, now_unix) {
                            errors.push(format!("/auth: {e}"));
                        }
                    }
                    None => errors.push(
                        "/auth: missing cryptographic EvidenceAuth required by --trust-policy"
                            .to_string(),
                    ),
                }
            }
        }
        EvidenceBundleKind::ExternalEvidence => {
            let ev: external_evidence::ExternalAssessmentEvidence = serde_json::from_str(raw_json)
                .map_err(|e| format!("parse ExternalAssessmentEvidence: {e}"))?;
            let expected_rubric = trust::rubric_digest_sha256();
            let verified = external_evidence::evaluate_external_evidence(
                &ev,
                &ev.candidate_commit_sha,
                &expected_rubric,
                None,
                None,
                policy,
                now_unix,
            );
            for e in verified.binding_errors {
                errors.push(format!("/external_evidence: {e}"));
            }
            for c in verified.contradictions {
                errors.push(format!("/external_evidence: {c}"));
            }
        }
        EvidenceBundleKind::ConformanceEvidence => {
            let ev: conformance::ConformanceEvidence = serde_json::from_str(raw_json)
                .map_err(|e| format!("parse ConformanceEvidence: {e}"))?;
            if let Err(e) = conformance::validate_conformance_evidence(
                &ev,
                &ev.candidate_commit_sha,
                policy,
                now_unix,
            ) {
                errors.push(format!("/conformance_evidence: {e}"));
            }
        }
        EvidenceBundleKind::CiEvidence => {
            let ev: conformance::CiEvidence =
                serde_json::from_str(raw_json).map_err(|e| format!("parse CiEvidence: {e}"))?;
            if let Err(e) = conformance::validate_ci_evidence(&ev, &ev.commit_sha, policy, now_unix)
            {
                errors.push(format!("/ci_evidence: {e}"));
            }
        }
        EvidenceBundleKind::RecoveryEvidence => {
            let ev: supervisor::RecoveryEvidence = serde_json::from_str(raw_json)
                .map_err(|e| format!("parse RecoveryEvidence: {e}"))?;
            if ev.schema_version != "1.0" {
                errors.push(format!(
                    "/schema_version: unsupported '{}', expected '1.0'",
                    ev.schema_version
                ));
            }
            if ev.endpoint.trim().is_empty() {
                errors.push("/endpoint: must be non-empty".to_string());
            }
            if ev
                .assessment_run_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                errors.push("/assessment_run_id: must be non-empty".to_string());
            }
            match (ev.child1_pid, ev.child2_pid) {
                (Some(p1), Some(p2)) if p1 > 0 && p2 > 0 && p1 != p2 => {}
                (p1, p2) => errors.push(format!(
                    "/child_pid: expected distinct non-zero process IDs across restart (before={p1:?}, after={p2:?})"
                )),
            }
            let recomputed_pass = ev.mutation_verified_before_restart
                && ev.state_persisted
                && ev.artifact_persisted
                && ev.expired_permissions_not_restored;
            if ev.passed && !recomputed_pass {
                errors.push(
                    "/passed: claimed passed=true contradicts underlying recovery observations"
                        .to_string(),
                );
            }
            if let Some(pol) = policy {
                let mut unsigned = ev.clone();
                unsigned.auth = None;
                let payload = serde_json::to_vec(&unsigned).unwrap_or_default();
                match ev.auth.as_ref() {
                    Some(auth) => {
                        if let Err(e) = trust::verify_evidence_auth(&payload, auth, pol, now_unix) {
                            errors.push(format!("/auth: {e}"));
                        }
                    }
                    None => errors.push(
                        "/auth: missing cryptographic EvidenceAuth required by --trust-policy"
                            .to_string(),
                    ),
                }
            }
        }
    }
    Ok(errors)
}

#[cfg(test)]
pub(crate) fn verify_audit_report_semantics(instance: &Value) -> Vec<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_audit_report_semantics_with_policy(instance, None, now)
}

/// Independently recompute dimension scores, total score, invariants, scoring trace, and tier verdict
/// from the underlying evidence in an `audit-report.json` so tampered verdicts fail `verify`.
pub fn verify_audit_report_semantics_with_policy(
    instance: &Value,
    policy: Option<&trust::TrustPolicy>,
    now_unix: u64,
) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(rubric) = serde_json::from_str::<Value>(RUBRIC_JSON) else {
        errors.push("failed to parse embedded rubric.json".to_string());
        return errors;
    };

    // Build authoritative check -> points map directly from embedded rubric.json.
    let mut dim_scores = std::collections::BTreeMap::new();
    let mut dim_applicability = Vec::new();
    if let (Some(rubric_dims), Some(dims)) = (
        rubric["dimensions"].as_array(),
        instance["dimensions"].as_object(),
    ) {
        for rdim in rubric_dims {
            let dim_id = rdim["id"].as_str().unwrap_or("");
            let Some(d) = dims.get(dim_id) else {
                errors.push(format!("/dimensions/{dim_id}: missing dimension"));
                continue;
            };
            let claimed_score = d["score"].as_u64().unwrap_or(0);
            let mut report_checks = std::collections::BTreeMap::new();
            if let Some(checks) = d["checks"].as_array() {
                for chk in checks {
                    if let Some(cid) = chk["id"].as_str()
                        && report_checks.insert(cid, chk).is_some()
                    {
                        errors.push(format!(
                            "/dimensions/{dim_id}/checks: duplicate check id `{cid}`"
                        ));
                    }
                }
            }
            let mut earned = 0u64;
            let mut max_app = 0u64;
            if let Some(rchecks) = rdim["checks"].as_array() {
                for rchk in rchecks {
                    let cid = rchk["id"].as_str().unwrap_or("");
                    let auth_pts = rchk["points"].as_u64().unwrap_or(0);
                    let Some(chk) = report_checks.get(cid) else {
                        errors.push(format!(
                            "/dimensions/{dim_id}/checks: missing authoritative rubric check `{cid}`"
                        ));
                        max_app += auth_pts;
                        continue;
                    };
                    let st = chk["status"].as_str().unwrap_or("fail");
                    // Reject forged N/A on unconditional checks or checks whose declared surface is active.
                    if st == "not_applicable" {
                        let applies_when = rchk.get("applies_when").and_then(Value::as_str);
                        let forged_na = match applies_when {
                            None => true,
                            Some(cond) => {
                                let surfaces = &instance["app_surfaces"];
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
                        if forged_na {
                            errors.push(format!(
                                "/dimensions/{dim_id}/checks/{cid}: forged not_applicable on applicable check"
                            ));
                        }
                    }
                    let claimed_possible = chk["points_possible"].as_u64().unwrap_or(0);
                    let claimed_awarded = chk["points_awarded"].as_u64().unwrap_or(0);
                    let expected_possible = if st == "not_applicable" { 0 } else { auth_pts };
                    let expected_awarded = if st == "pass" { auth_pts } else { 0 };
                    if claimed_possible != expected_possible {
                        errors.push(format!(
                            "/dimensions/{dim_id}/checks/{cid}/points_possible: claimed {claimed_possible}, authoritative rubric requires {expected_possible}"
                        ));
                    }
                    if claimed_awarded != expected_awarded {
                        errors.push(format!(
                            "/dimensions/{dim_id}/checks/{cid}/points_awarded: claimed {claimed_awarded}, authoritative rubric requires {expected_awarded} for status `{st}`"
                        ));
                    }
                    if st != "not_applicable" {
                        max_app += auth_pts;
                        if st == "pass" {
                            earned += auth_pts;
                        }
                    }
                }
            }
            // Reject unexpected check IDs not defined in the authoritative rubric dimension.
            if let Some(rchecks) = rdim["checks"].as_array() {
                let valid_ids: std::collections::BTreeSet<&str> =
                    rchecks.iter().filter_map(|c| c["id"].as_str()).collect();
                for cid in report_checks.keys() {
                    if !valid_ids.contains(cid) {
                        errors.push(format!(
                            "/dimensions/{dim_id}/checks: unexpected non-rubric check id `{cid}`"
                        ));
                    }
                }
            }
            let recomputed = (10 * earned + (max_app / 2))
                .checked_div(max_app)
                .unwrap_or(10);
            if claimed_score != recomputed {
                errors.push(format!(
                    "/dimensions/{dim_id}/score: claimed {claimed_score} does not match authoritative rubric recomputation {recomputed} ({earned}/{max_app})"
                ));
            }
            dim_scores.insert(dim_id.to_string(), recomputed);
            dim_applicability.push((recomputed, max_app > 0));
        }
    }

    let recomputed_total = probes::compute_total_score_over_applicable(&dim_applicability);
    let claimed_total = instance["computed_verdict"]["total_score"]
        .as_u64()
        .unwrap_or(0);
    if claimed_total != recomputed_total {
        errors.push(format!(
            "/computed_verdict/total_score: claimed {claimed_total} does not match recomputed {recomputed_total}"
        ));
    }

    let inv = &instance["platinum_invariants"];
    let inv_pass = |k: &str| inv[k]["status"].as_str() == Some("pass");
    let has_gui = instance["app_surfaces"]["gui"].as_bool().unwrap_or(false);
    let hi_4_ok = inv_pass("pure_axp_gui_ux_audit")
        || (!has_gui && inv["pure_axp_gui_ux_audit"]["status"].as_str() == Some("not_applicable"));
    let blocking_tickets = instance["tickets"].as_array().is_some_and(|ts| {
        ts.iter()
            .any(|t| t["severity"].as_str() == Some("blocking"))
    });
    let all_invariants_pass = inv_pass("axp_conformance_pass")
        && inv_pass("ci_conformance_wired")
        && inv_pass("zero_external_harness")
        && hi_4_ok
        && inv_pass("no_inline_base64_media")
        && inv_pass("no_noop_stubs")
        && inv_pass("unified_state_coherence")
        && inv_pass("blind_agent_self_audit_pass")
        && !blocking_tickets;

    let conformance_passed = instance["conformance"]["passed"].as_bool().unwrap_or(false);
    // Cross-field consistency: media_artifact_audit.digest_verified=false contradicts HI-5 pass.
    if inv_pass("no_inline_base64_media")
        && instance["media_artifact_audit"]["digest_verified"].as_bool() == Some(false)
    {
        errors.push(
            "/media_artifact_audit/digest_verified: false contradicts /platinum_invariants/no_inline_base64_media/status (pass)"
                .to_string(),
        );
    }
    // Cross-field consistency: conformance.passed MUST agree with HI-1 axp_conformance_pass.
    if conformance_passed != inv_pass("axp_conformance_pass") {
        errors.push(format!(
            "/conformance/passed: {} contradicts /platinum_invariants/axp_conformance_pass/status ({:?})",
            conformance_passed,
            inv["axp_conformance_pass"]["status"].as_str()
        ));
    }
    let (raw_recomputed_tier, raw_recomputed_plat) = probes::resolve_tier_from_rubric(
        &rubric,
        conformance_passed,
        recomputed_total,
        &dim_scores,
        all_invariants_pass,
    );
    // Section F: Legacy report downgrade safety — missing `tool_coverage` NEVER defaults to `with_application_tools`.
    let conf_tool_cov = instance["conformance"]["tool_coverage"]
        .as_str()
        .unwrap_or("unknown_legacy");
    let conf_elig = evidence::evaluate_conformance_eligibility(
        conformance_passed,
        conf_tool_cov,
        conf_tool_cov == "cli_attestation_only",
        policy.is_some(),
    );
    if let Some(claimed_max) = instance["computed_verdict"]["max_permitted_tier"].as_str()
        && claimed_max != conf_elig.max_permitted_tier
    {
        errors.push(format!(
            "/computed_verdict/max_permitted_tier: claimed `{claimed_max}` does not match recomputed `{}`",
            conf_elig.max_permitted_tier
        ));
    }
    let recomputed_tier =
        evidence::apply_tier_cap(raw_recomputed_tier, conf_elig.max_permitted_tier);
    let recomputed_plat = raw_recomputed_plat
        && conf_elig.max_permitted_tier == "platinum"
        && recomputed_tier == "platinum";
    let claimed_tier = instance["computed_verdict"]["tier"].as_str().unwrap_or("");
    let claimed_plat = instance["computed_verdict"]["platinum_eligible"]
        .as_bool()
        .unwrap_or(false);
    if claimed_tier != recomputed_tier {
        errors.push(format!(
            "/computed_verdict/tier: claimed `{claimed_tier}` does not match recomputed `{recomputed_tier}` (max_permitted_tier=`{}`)",
            conf_elig.max_permitted_tier
        ));
    }
    if claimed_plat != recomputed_plat {
        errors.push(format!(
            "/computed_verdict/platinum_eligible: claimed `{claimed_plat}` does not match recomputed `{recomputed_plat}`"
        ));
    }
    // Section F & Amendment 3: Missing or unit/mock `evidence_class` or `assessment_context`
    // can NEVER upgrade verification status or earn Platinum certification.
    let effective_ev_class = instance["verification"]["evidence_class"]
        .as_str()
        .unwrap_or("unit_test");
    let effective_ctx = instance["verification"]["assessment_context"]
        .as_str()
        .unwrap_or("local_development");
    if matches!(effective_ev_class, "unit_test" | "integration_mock") {
        if instance["verification"]["status"].as_str() == Some("verified") {
            errors.push(format!(
                "/verification/evidence_class: '{effective_ev_class}' (or missing) cannot carry verification.status=verified"
            ));
        }
        if claimed_plat {
            errors.push(format!(
                "/verification/evidence_class: '{effective_ev_class}' (or missing) cannot earn platinum_eligible=true"
            ));
        }
    }
    if effective_ctx == "local_development"
        && instance["verification"]["status"].as_str() == Some("verified")
    {
        errors.push(
            "/verification/assessment_context: 'local_development' (or missing) cannot carry verification.status=verified"
                .to_string(),
        );
    }
    // Section G: Full scoring_trace recomputation against authoritative rubric, dimensions, and verification metadata.
    if let Some(trace) = instance.get("scoring_trace").and_then(Value::as_array) {
        let mut seen_trace_ids = std::collections::BTreeSet::new();
        let expected_assurance = if effective_ctx == "independently_verified"
            || instance["verification"]["status"].as_str() == Some("verified")
        {
            "E2"
        } else {
            "E1"
        };
        let mut expected_rubric_ids = std::collections::BTreeSet::new();
        if let Some(rdims) = rubric["dimensions"].as_array() {
            for rdim in rdims {
                if let Some(rchecks) = rdim["checks"].as_array() {
                    for rchk in rchecks {
                        if let Some(cid) = rchk["id"].as_str() {
                            expected_rubric_ids.insert(cid.to_string());
                        }
                    }
                }
            }
        }
        for entry in trace {
            let rid = entry["requirement_id"].as_str().unwrap_or("");
            let dim_id = entry["dimension"].as_str().unwrap_or("");
            if !seen_trace_ids.insert(rid.to_string()) {
                errors.push(format!(
                    "/scoring_trace/{rid}: duplicate requirement_id in scoring_trace"
                ));
                continue;
            }
            let refs = entry["evidence_refs"].as_array();
            let valid_refs = refs.is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|v| {
                        v.as_str().is_some_and(|s| {
                            s.starts_with("probe:")
                                || s.starts_with("scenario:")
                                || s.starts_with("external:")
                                || s.starts_with("recovery:")
                        })
                    })
            });
            if !valid_refs {
                errors.push(format!(
                    "/scoring_trace/{rid}: missing or invalid evidence_refs"
                ));
            }
            if let Some(tc) = entry["evidence_class"].as_str()
                && tc != effective_ev_class
            {
                errors.push(format!(
                    "/scoring_trace/{rid}: evidence_class `{tc}` contradicts report verification.evidence_class `{effective_ev_class}`"
                ));
            }
            if let Some(al) = entry["assurance_level"].as_str()
                && al != expected_assurance
                && !(expected_assurance == "E2" && al == "E3")
            {
                errors.push(format!(
                    "/scoring_trace/{rid}: assurance_level `{al}` contradicts report assessment_context `{effective_ctx}` (expected `{expected_assurance}`)"
                ));
            }
            if let Some(d_checks) = instance["dimensions"][dim_id]["checks"].as_array()
                && let Some(chk) = d_checks.iter().find(|c| c["id"].as_str() == Some(rid))
            {
                let st = chk["status"].as_str().unwrap_or("fail");
                if entry["recomputed_verdict"].as_str() != Some(st) {
                    errors.push(format!(
                        "/scoring_trace/{rid}: recomputed_verdict {:?} != dimension check status `{st}`",
                        entry["recomputed_verdict"].as_str()
                    ));
                }
                let expected_app = if st == "not_applicable" {
                    "not_applicable"
                } else {
                    "applicable"
                };
                if entry["applicability"].as_str() != Some(expected_app) {
                    errors.push(format!(
                        "/scoring_trace/{rid}: applicability {:?} contradicts check status `{st}` (expected `{expected_app}`)",
                        entry["applicability"].as_str()
                    ));
                }
                if chk["points_awarded"].as_u64() != entry["points_earned"].as_u64() {
                    errors.push(format!(
                        "/scoring_trace/{rid}: points_earned {:?} != dimension points_awarded {:?}",
                        entry["points_earned"].as_u64(),
                        chk["points_awarded"].as_u64()
                    ));
                }
                if chk["points_possible"].as_u64() != entry["points_available"].as_u64() {
                    errors.push(format!(
                        "/scoring_trace/{rid}: points_available {:?} != dimension points_possible {:?}",
                        entry["points_available"].as_u64(),
                        chk["points_possible"].as_u64()
                    ));
                }
                if entry["blocking"].as_bool() != Some(st == "fail") {
                    errors.push(format!(
                        "/scoring_trace/{rid}: blocking {:?} contradicts status `{st}`",
                        entry["blocking"].as_bool()
                    ));
                }
                let has_withheld = entry["withheld_reason"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty());
                if st == "pass" && has_withheld {
                    errors.push(format!(
                        "/scoring_trace/{rid}: contradictory withheld_reason on passing check"
                    ));
                }
                if entry["expected_predicate"]
                    .as_str()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    errors.push(format!(
                        "/scoring_trace/{rid}: empty expected_predicate in scoring_trace"
                    ));
                }
            } else {
                errors.push(format!(
                    "/scoring_trace/{rid}: unknown requirement_id or dimension `{dim_id}`"
                ));
            }
        }
        for req_id in &expected_rubric_ids {
            if !seen_trace_ids.contains(req_id) {
                errors.push(format!(
                    "/scoring_trace: missing authoritative rubric requirement `{req_id}`"
                ));
            }
        }
    }

    if let Err(err) = trust::verify_report_trust(instance, policy, now_unix) {
        errors.push(format!("/verification: {err}"));
    }

    if claimed_plat {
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

    errors
}

#[cfg(test)]
mod upstream_gap_tests {
    use super::*;
    use serde_json::json;

    fn test_seed_hex() -> String {
        trust::hex_encode(&[0x55u8; 32])
    }

    fn test_trust_policy_for_seed(seed_hex: &str, project: &str) -> trust::TrustPolicy {
        let auth = trust::sign_evidence_payload(b"probe", seed_hex, "ci-key-1").unwrap();
        trust::TrustPolicy {
            policy_version: "1.0".to_string(),
            require_non_expired: true,
            allow_self_assessed: true,
            revoked_key_ids: vec![],
            revoked_digests: vec![],
            trusted_signers: vec![trust::TrustedSigner {
                key_id: "ci-key-1".to_string(),
                public_key: auth.public_key,
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_projects: vec![project.to_string()],
                allowed_workflows: vec!["ci.yml".to_string()],
                not_before: Some("2026-01-01T00:00:00Z".to_string()),
                not_after: Some("2028-01-01T00:00:00Z".to_string()),
                revoked: false,
            }],
        }
    }

    #[test]
    fn gap2_sign_report_preserves_verification_fields_and_passes_audit_report_schema() {
        let srv = probes::tests::spawn_mock_axp_server(probes::tests::MockDefects::default());
        let opts = probes::tests::base_test_opts(srv.endpoint.clone(), None);
        let mut rep = probes::run_live_probes(&opts).unwrap();
        drop(srv);

        rep["verification"]["evidence_class"] = json!("live_production");
        rep["verification"]["assessment_context"] = json!("independently_verified");

        let seed = test_seed_hex();
        trust::sign_report(
            &mut rep,
            &seed,
            "ci-key-1",
            "https://token.actions.githubusercontent.com",
            "ci.yml",
            "run-77",
            Some("2027-06-01T00:00:00Z"),
        )
        .unwrap();

        assert_eq!(rep["valid_until"], "2027-06-01T00:00:00Z");
        assert!(
            rep["verification"].get("valid_until").is_none(),
            "verification.valid_until must not be emitted"
        );
        assert_eq!(rep["verification"]["status"], "verified");
        assert_eq!(rep["verification"]["evidence_class"], "live_production");
        assert_eq!(
            rep["verification"]["assessment_context"],
            "independently_verified"
        );

        let schema_val: Value = serde_json::from_str(AUDIT_REPORT_SCHEMA).unwrap();
        let validator = jsonschema::draft202012::new(&schema_val).unwrap();
        let schema_errs: Vec<String> = validator
            .iter_errors(&rep)
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect();
        assert!(
            schema_errs.is_empty(),
            "signed report must validate cleanly against audit-report.schema.json: {schema_errs:?}"
        );

        let policy = test_trust_policy_for_seed(&seed, "axp-foundation/demo");
        let now = trust::parse_rfc3339_utc("2026-12-24T00:00:00Z").unwrap();
        assert!(trust::verify_report_trust(&rep, Some(&policy), now).is_ok());
    }

    #[test]
    fn gap3_standalone_verify_evidence_bundles_all_five_kinds() {
        let seed = test_seed_hex();
        let policy = test_trust_policy_for_seed(&seed, "*");
        let now = trust::parse_rfc3339_utc("2026-12-24T00:00:00Z").unwrap();

        // 1. ConformanceEvidence
        let mut conf = conformance::ConformanceEvidence {
            schema_version: "1.0".into(),
            candidate_commit_sha: "a".repeat(40),
            endpoint: "http://127.0.0.1:9999".into(),
            protocol_version: "1.0.0".into(),
            negotiated_resources: vec![],
            invoked_args: vec!["--tool".into(), "demo.read".into()],
            tool_coverage: "with_application_tools".into(),
            runner_binary: "/usr/bin/axp-conformance".into(),
            runner_sha256: format!("sha256:{}", "1".repeat(64)),
            exit_code: 0,
            passed: true,
            output_sha256: format!("sha256:{}", "2".repeat(64)),
            auth: None,
        };
        let unsigned_conf = serde_json::to_string(&conf).unwrap();
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::ConformanceEvidence,
                &unsigned_conf,
                None,
                now
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            !verify_evidence_bundle(
                EvidenceBundleKind::ConformanceEvidence,
                &unsigned_conf,
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );
        conf.auth = Some(
            trust::sign_evidence_payload(&conf.canonical_payload(), &seed, "ci-key-1").unwrap(),
        );
        let signed_conf = serde_json::to_string(&conf).unwrap();
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::ConformanceEvidence,
                &signed_conf,
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );

        // 2. CiEvidence
        let mut ci = conformance::CiEvidence {
            schema_version: "1.0".into(),
            provider: "github-actions".into(),
            repository: "axp-foundation/demo".into(),
            workflow: "ci.yml".into(),
            run_id: "run-1".into(),
            commit_sha: "a".repeat(40),
            conformance_job_passed: true,
            required_for_release_branch: true,
            branch_protection_verified: true,
            auth: None,
        };
        ci.auth =
            Some(trust::sign_evidence_payload(&ci.canonical_payload(), &seed, "ci-key-1").unwrap());
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::CiEvidence,
                &serde_json::to_string(&ci).unwrap(),
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );

        // 3. RecoveryEvidence (valid signed + contradictory passed=true rejected)
        let mut rec = supervisor::RecoveryEvidence {
            schema_version: "1.0".into(),
            candidate_commit_sha: Some("a".repeat(40)),
            assessment_run_id: Some("run-rec-1".into()),
            fixture_id: Some("fix-1".into()),
            endpoint: "http://127.0.0.1:9999".into(),
            child1_pid: Some(1001),
            child2_pid: Some(1002),
            baseline_value: Some(json!("before")),
            committed_value: Some("v-1".into()),
            post_restart_value: Some(json!("v-1")),
            pre_restart_rev: Some(1),
            post_restart_rev: Some(2),
            mutation_verified_before_restart: true,
            state_persisted: true,
            artifact_persisted: true,
            artifact_sha256: Some(format!("sha256:{}", "3".repeat(64))),
            expired_permissions_not_restored: true,
            ephemeral_declared: false,
            passed: true,
            failure_reason: None,
            detail: "ok".into(),
            auth: None,
        };
        let payload = serde_json::to_vec(&rec).unwrap();
        rec.auth = Some(trust::sign_evidence_payload(&payload, &seed, "ci-key-1").unwrap());
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::RecoveryEvidence,
                &serde_json::to_string(&rec).unwrap(),
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );
        let mut bad_rec = rec.clone();
        bad_rec.state_persisted = false;
        bad_rec.auth = None;
        let bad_errs = verify_evidence_bundle(
            EvidenceBundleKind::RecoveryEvidence,
            &serde_json::to_string(&bad_rec).unwrap(),
            None,
            now,
        )
        .unwrap();
        assert!(bad_errs.iter().any(|e| e.contains("/passed")));

        // 4. ScenarioEvidence
        let mut sc = scenarios::ScenarioEvidence {
            schema_version: "1.0".into(),
            suite_id: "suite-1".into(),
            endpoint: "http://127.0.0.1:9999".into(),
            exploratory: false,
            candidate_commit_sha: Some("a".repeat(40)),
            executable_sha256: Some(format!("sha256:{}", "4".repeat(64))),
            deployment_identity: None,
            assessment_run_id: "run-sc-1".into(),
            rubric_digest: trust::rubric_digest_sha256(),
            scenario_suite_sha256: format!("sha256:{}", "5".repeat(64)),
            fixture_plan_digest: None,
            fixture_digest: None,
            negotiated_resources: vec![],
            primary_session_id: "s1".into(),
            observer_session_id: "s2".into(),
            total_steps: 0,
            passed_steps: 0,
            distinct_capabilities: vec![],
            distinct_operations: vec![],
            distinct_variants: vec![],
            reused_job_ids_detected: vec![],
            observations: vec![],
            expected_step_ids: vec![],
            evidence_class_claimed: None,
            launch_context: None,
            runner_identity: None,
            auth: None,
        };
        let sc_payload = serde_json::to_vec(&sc).unwrap();
        sc.auth = Some(trust::sign_evidence_payload(&sc_payload, &seed, "ci-key-1").unwrap());
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::ScenarioEvidence,
                &serde_json::to_string(&sc).unwrap(),
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );

        // 5. ExternalAssessmentEvidence
        let mut ext = external_evidence::ExternalAssessmentEvidence {
            schema_version: "1.0".into(),
            runner_id: "ext-runner-1".into(),
            candidate_commit_sha: "a".repeat(40),
            executable_sha256: Some(format!("sha256:{}", "6".repeat(64))),
            deployment_identity: None,
            assessment_run_id: "run-ext-1".into(),
            rubric_digest: trust::rubric_digest_sha256(),
            scenario_suite_sha256: format!("sha256:{}", "7".repeat(64)),
            fixture_digest: None,
            timestamp_utc: "2026-12-24T00:00:00Z".into(),
            evidence_class_hint: None,
            blind_agent_runs: vec![],
            gui_perception_runs: vec![],
            interaction_runs: vec![],
            blind_agent_metadata: None,
            auth: None,
        };
        let ext_payload = external_evidence::canonical_external_evidence_payload(&ext);
        ext.auth = Some(trust::sign_evidence_payload(&ext_payload, &seed, "ci-key-1").unwrap());
        assert!(
            verify_evidence_bundle(
                EvidenceBundleKind::ExternalEvidence,
                &serde_json::to_string(&ext).unwrap(),
                Some(&policy),
                now
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn gap4_secure_key_loader_reads_file_and_rejects_ambiguous_or_bad_hex() {
        let seed = test_seed_hex();
        let tmp = std::env::temp_dir().join(format!("axp-key-test-{}.hex", std::process::id()));
        std::fs::write(&tmp, format!("{seed}\n")).unwrap();
        let loaded = trust::load_signing_key(Some(&tmp), None).unwrap();
        assert_eq!(loaded, seed);
        assert!(trust::load_signing_key(Some(&tmp), Some("SOME_ENV")).is_err());
        std::fs::write(&tmp, "not-valid-hex").unwrap();
        assert!(trust::load_signing_key(Some(&tmp), None).is_err());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn gap5_test_report_signing_rejects_e1_and_promotes_e2_to_verified() {
        let seed = test_seed_hex();
        let policy = test_trust_policy_for_seed(&seed, "axp-foundation/demo");
        let pol_path =
            std::env::temp_dir().join(format!("axp-gap5-pol-{}.json", std::process::id()));
        std::fs::write(&pol_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

        let srv = probes::tests::spawn_mock_axp_server(probes::tests::MockDefects::default());
        let mut opts = probes::tests::base_test_opts(srv.endpoint.clone(), None);
        opts.trust_policy_path = Some(pol_path.clone());
        opts.report_signing = Some(probes::ReportSigningConfig {
            signing_key_hex: seed.clone(),
            key_id: "ci-key-1".into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            workflow: "ci.yml".into(),
            run_id: "run-e1".into(),
            valid_until: Some("2027-06-01T00:00:00Z".into()),
        });
        // Without cryptographically verified scenario evidence + pins, assessment_context is E1 -> MUST fail closed.
        let err = probes::run_live_probes(&opts).unwrap_err();
        assert!(
            err.contains("local_development (E1)"),
            "expected fail-closed E1 rejection, got: {err}"
        );

        // Now supply cryptographically verified ScenarioEvidence + all required manifest pins -> E2 -> promotes to verified!
        let exe_sha = format!("sha256:{}", "a".repeat(64));
        let suite_sha = format!("sha256:{}", "b".repeat(64));
        let run_id = "run-e2-verified".to_string();
        let mut sc = scenarios::ScenarioEvidence {
            schema_version: "1.0".into(),
            suite_id: "suite-e2".into(),
            endpoint: srv.endpoint.clone(),
            exploratory: false,
            candidate_commit_sha: Some(opts.commit_sha.clone()),
            executable_sha256: Some(exe_sha.clone()),
            deployment_identity: None,
            assessment_run_id: run_id.clone(),
            rubric_digest: trust::rubric_digest_sha256(),
            scenario_suite_sha256: suite_sha.clone(),
            fixture_plan_digest: None,
            fixture_digest: None,
            negotiated_resources: vec![probes::SessionResource {
                kind: "workspace".into(),
                id: "default".into(),
            }],
            primary_session_id: "s1".into(),
            observer_session_id: "s2".into(),
            total_steps: 0,
            passed_steps: 0,
            distinct_capabilities: vec![],
            distinct_operations: vec![],
            distinct_variants: vec![],
            reused_job_ids_detected: vec![],
            observations: vec![],
            expected_step_ids: vec![],
            evidence_class_claimed: None,
            launch_context: None,
            runner_identity: None,
            auth: None,
        };
        let sc_payload = serde_json::to_vec(&sc).unwrap();
        sc.auth = Some(trust::sign_evidence_payload(&sc_payload, &seed, "ci-key-1").unwrap());
        let sc_path = std::env::temp_dir().join(format!("axp-gap5-sc-{}.json", std::process::id()));
        std::fs::write(&sc_path, serde_json::to_string_pretty(&sc).unwrap()).unwrap();

        opts.scenario_evidence_path = Some(sc_path.clone());
        opts.expected_executable_sha256 = Some(exe_sha);
        opts.expected_scenario_suite_sha256 = Some(suite_sha);
        opts.expected_run_id = Some(run_id);
        let rep = probes::run_live_probes(&opts).unwrap();
        drop(srv);
        let _ = std::fs::remove_file(&pol_path);
        let _ = std::fs::remove_file(&sc_path);

        assert_eq!(rep["verification"]["status"], "verified");
        assert_eq!(
            rep["verification"]["assessment_context"],
            "independently_verified"
        );
        assert_eq!(rep["valid_until"], "2027-06-01T00:00:00Z");
        assert!(rep["verification"].get("valid_until").is_none());

        let schema_val: Value = serde_json::from_str(AUDIT_REPORT_SCHEMA).unwrap();
        let validator = jsonschema::draft202012::new(&schema_val).unwrap();
        let schema_errs: Vec<String> = validator
            .iter_errors(&rep)
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect();
        assert!(schema_errs.is_empty(), "schema errors: {schema_errs:?}");

        let now = trust::parse_rfc3339_utc("2026-12-24T00:00:00Z").unwrap();
        let sem_errs = verify_audit_report_semantics_with_policy(&rep, Some(&policy), now);
        assert!(sem_errs.is_empty(), "semantic errors: {sem_errs:?}");
    }
}
