//! Deterministic Evidence Eligibility Authority for AXP Native Assessment.
//!
//! Single source of truth used by `test`, `verify`, `calibrate`, tier resolution,
//! HI-1..HI-8, dimension scoring, recovery verification, and scenario verification.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical evidence provenance class ordered from weakest (`UnitTest`)
/// to strongest (`IndependentChallenge`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    UnitTest,
    IntegrationMock,
    LiveProduction,
    IndependentChallenge,
}

impl EvidenceClass {
    /// Stable snake_case identifier for diagnostics and reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnitTest => "unit_test",
            Self::IntegrationMock => "integration_mock",
            Self::LiveProduction => "live_production",
            Self::IndependentChallenge => "independent_challenge",
        }
    }
}

/// Raw provenance metadata from which [`EvidenceClass`] is deterministically derived.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvenanceContext {
    pub runner_identity: Option<String>,
    pub launch_context: Option<String>,
    pub deployment_identity: Option<String>,
    pub executable_sha256: Option<String>,
    pub fixture_owned_by_assessor: bool,
    pub has_independent_challenge: bool,
    pub has_cryptographic_trust: bool,
}

/// Result of deriving an [`EvidenceClass`] strictly from [`ProvenanceContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedEvidenceClass {
    pub derived: EvidenceClass,
    pub claimed: Option<EvidenceClass>,
    pub integrity_errors: Vec<String>,
    pub eligible_for_production_credit: bool,
    pub eligible_for_independent_challenge_credit: bool,
}

fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_approved_deployment_identity(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "local" | "mock" | "test" | "unit" | "none" | "unknown" | "placeholder"
    )
}

fn is_unit_harness(runner: &str) -> bool {
    let lower = runner.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "unit_test" | "unit_harness" | "cargo_test" | "pytest" | "jest" | "vitest" | "mocha"
    ) || lower.contains("unit_test")
        || lower.contains("unit-harness")
        || lower.contains("unit_harness")
}

/// Derives [`EvidenceClass`] strictly from `ctx` (never from `claimed`).
///
/// If `claimed` has a strictly higher rank than `derived`, an
/// `evidence_class_promotion_rejected` integrity error is recorded and credit
/// eligibility is withheld.
pub fn derive_evidence_class(
    ctx: &ProvenanceContext,
    claimed: Option<EvidenceClass>,
) -> DerivedEvidenceClass {
    let launch_lower = ctx
        .launch_context
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase());
    let runner_is_unit = ctx.runner_identity.as_deref().is_some_and(is_unit_harness);

    let has_valid_exec_digest = ctx
        .executable_sha256
        .as_deref()
        .is_some_and(is_valid_sha256_digest);
    let has_valid_deployment = ctx
        .deployment_identity
        .as_deref()
        .is_some_and(is_approved_deployment_identity);
    let has_production_identity = has_valid_exec_digest || has_valid_deployment;

    let derived = if launch_lower.as_deref() == Some("unit_test") || runner_is_unit {
        EvidenceClass::UnitTest
    } else if launch_lower
        .as_deref()
        .is_some_and(|l| l.contains("mock") || l.contains("--unsafe-disable-grants"))
    {
        EvidenceClass::IntegrationMock
    } else if has_production_identity
        && ctx.fixture_owned_by_assessor
        && ctx.has_independent_challenge
    {
        EvidenceClass::IndependentChallenge
    } else if has_production_identity {
        EvidenceClass::LiveProduction
    } else {
        EvidenceClass::IntegrationMock
    };

    let mut integrity_errors = Vec::new();
    if let Some(c) = claimed
        && c > derived
    {
        integrity_errors.push(format!(
            "evidence_class_promotion_rejected: claimed {} exceeds derived {}",
            c.as_str(),
            derived.as_str()
        ));
    }

    if launch_lower
        .as_deref()
        .is_some_and(|context| context.contains("--unsafe-disable-grants"))
    {
        integrity_errors.push("ANAS-19.10: launch disables grant enforcement".into());
    }
    let no_errors = integrity_errors.is_empty();
    let eligible_for_production_credit = no_errors
        && matches!(
            derived,
            EvidenceClass::LiveProduction | EvidenceClass::IndependentChallenge
        );
    let eligible_for_independent_challenge_credit =
        no_errors && derived == EvidenceClass::IndependentChallenge;

    DerivedEvidenceClass {
        derived,
        claimed,
        integrity_errors,
        eligible_for_production_credit,
        eligible_for_independent_challenge_credit,
    }
}

/// Top-level trust context for an assessment run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentContext {
    LocalDevelopment,
    IndependentlyVerified,
}

/// Resolves whether an assessment is `IndependentlyVerified` or `LocalDevelopment`.
pub fn resolve_assessment_context(
    has_trust_policy: bool,
    all_required_bindings_present: bool,
    crypto_verified: bool,
) -> AssessmentContext {
    if has_trust_policy && all_required_bindings_present && crypto_verified {
        AssessmentContext::IndependentlyVerified
    } else {
        AssessmentContext::LocalDevelopment
    }
}

/// Conformance eligibility outcome under Board Policy #2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceEligibility {
    pub hi_1_status: &'static str,
    pub max_permitted_tier: &'static str,
    pub eligible_for_calibration_freeze: bool,
    pub reason: String,
}

/// Evaluates HI-1 status, tier cap, and calibration-freeze eligibility from conformance inputs.
pub fn evaluate_conformance_eligibility(
    conformance_passed: bool,
    tool_coverage: &str,
    cli_attestation_only: bool,
    trust_verified: bool,
) -> ConformanceEligibility {
    if !conformance_passed {
        return ConformanceEligibility {
            hi_1_status: "fail",
            max_permitted_tier: "none",
            eligible_for_calibration_freeze: false,
            reason: "conformance did not pass".to_string(),
        };
    }

    if cli_attestation_only {
        return ConformanceEligibility {
            hi_1_status: "pass",
            max_permitted_tier: "compatible",
            eligible_for_calibration_freeze: false,
            reason: "CLI attestation without pinned runner or bound evidence cannot establish independently verified conformance; capped at compatible".to_string(),
        };
    }

    match tool_coverage {
        "protocol_only_no_tools" => ConformanceEligibility {
            hi_1_status: "pass",
            max_permitted_tier: "compatible",
            eligible_for_calibration_freeze: false,
            reason: "protocol-only conformance (--no-tools) establishes compatible tier at most"
                .to_string(),
        },
        "with_application_tools" => ConformanceEligibility {
            hi_1_status: "pass",
            max_permitted_tier: "platinum",
            eligible_for_calibration_freeze: true,
            reason: if trust_verified {
                "conformance passed with application tools and verified cryptographic trust"
                    .to_string()
            } else {
                "conformance passed with application tools (cryptographic trust not verified)"
                    .to_string()
            },
        },
        other => ConformanceEligibility {
            hi_1_status: "unverified",
            max_permitted_tier: "compatible",
            eligible_for_calibration_freeze: false,
            reason: format!("unknown tool_coverage '{other}'; failing closed at compatible tier"),
        },
    }
}

const TIER_ORDER: [&str; 6] = ["none", "compatible", "bronze", "silver", "gold", "platinum"];

fn tier_rank(tier: &str) -> (usize, &'static str) {
    let lower = tier.trim().to_ascii_lowercase();
    for (idx, &name) in TIER_ORDER.iter().enumerate() {
        if lower == name {
            return (idx, name);
        }
    }
    (0, "none")
}

/// Caps `resolved_tier` so it never exceeds `max_permitted_tier`.
pub fn apply_tier_cap(resolved_tier: &str, max_permitted_tier: &str) -> &'static str {
    let (resolved_idx, resolved_norm) = tier_rank(resolved_tier);
    let (max_idx, max_norm) = tier_rank(max_permitted_tier);
    if resolved_idx <= max_idx {
        resolved_norm
    } else {
        max_norm
    }
}

/// Structured per-requirement scoring trace entry (Amendment 11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoringTraceEntry {
    pub requirement_id: String,
    pub dimension: String,
    pub applicability: String,
    pub evidence_refs: Vec<String>,
    pub evidence_class: String,
    pub assurance_level: String,
    pub expected_predicate: String,
    pub observed_result: String,
    pub recomputed_verdict: String,
    pub points_earned: u64,
    pub points_available: u64,
    pub withheld_reason: Option<String>,
    pub blocking: bool,
}

/// Formats one check or all checks from `report["scoring_trace"]`, falling back
/// to `report["dimensions"]` for older reports.
pub fn render_check_explanation(report: &Value, check_id: Option<&str>) -> Result<String, String> {
    if let Some(trace) = report.get("scoring_trace").and_then(Value::as_array) {
        let mut out = String::new();
        let mut matched = 0usize;

        for entry in trace {
            let req_id = entry
                .get("requirement_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(target) = check_id
                && req_id != target
            {
                continue;
            }
            matched += 1;

            let dim = entry
                .get("dimension")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let applicability = entry
                .get("applicability")
                .and_then(Value::as_str)
                .unwrap_or("applicable");
            let evidence_class = entry
                .get("evidence_class")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let assurance = entry
                .get("assurance_level")
                .and_then(Value::as_str)
                .unwrap_or("E0");
            let expected = entry
                .get("expected_predicate")
                .and_then(Value::as_str)
                .unwrap_or("");
            let observed = entry
                .get("observed_result")
                .and_then(Value::as_str)
                .unwrap_or("");
            let verdict = entry
                .get("recomputed_verdict")
                .and_then(Value::as_str)
                .unwrap_or("unverified");
            let earned = entry
                .get("points_earned")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let available = entry
                .get("points_available")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let blocking = entry
                .get("blocking")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let withheld = entry.get("withheld_reason").and_then(Value::as_str);
            let refs = entry
                .get("evidence_refs")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();

            let _ = writeln!(
                out,
                "{req_id} [{dim}] verdict={verdict} points={earned}/{available} class={evidence_class} assurance={assurance} applicability={applicability} blocking={blocking}"
            );
            if !expected.is_empty() {
                let _ = writeln!(out, "  expected: {expected}");
            }
            if !observed.is_empty() {
                let _ = writeln!(out, "  observed: {observed}");
            }
            if !refs.is_empty() {
                let _ = writeln!(out, "  evidence_refs: {refs}");
            }
            if let Some(reason) = withheld {
                let _ = writeln!(out, "  withheld_reason: {reason}");
            }
        }

        if let Some(target) = check_id
            && matched == 0
        {
            return Err(format!("check '{target}' not found in scoring_trace"));
        }
        return Ok(out);
    }

    if let Some(dims) = report.get("dimensions").and_then(Value::as_array) {
        let mut out = String::new();
        let mut matched = 0usize;

        for dim in dims {
            let dim_id = dim
                .get("id")
                .or_else(|| dim.get("dimension"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let checks = dim.get("checks").and_then(Value::as_array);

            if let Some(checks) = checks {
                for check in checks {
                    let cid = check
                        .get("id")
                        .or_else(|| check.get("requirement_id"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    if let Some(target) = check_id
                        && cid != target
                    {
                        continue;
                    }
                    matched += 1;
                    let status = check
                        .get("status")
                        .or_else(|| check.get("verdict"))
                        .and_then(Value::as_str)
                        .unwrap_or("unverified");
                    let earned = check.get("earned").and_then(Value::as_u64).unwrap_or(0);
                    let max = check.get("max").and_then(Value::as_u64).unwrap_or(0);
                    let _ = writeln!(
                        out,
                        "{cid} [{dim_id}] status={status} points={earned}/{max}"
                    );
                }
            } else if check_id.is_none() || check_id == Some(dim_id) {
                matched += 1;
                let score = dim.get("score").and_then(Value::as_u64).unwrap_or(0);
                let max = dim.get("max").and_then(Value::as_u64).unwrap_or(0);
                let _ = writeln!(out, "{dim_id} score={score}/{max}");
            }
        }

        if let Some(target) = check_id
            && matched == 0
        {
            return Err(format!("check '{target}' not found in dimensions"));
        }
        return Ok(out);
    }

    Err("report contains neither 'scoring_trace' nor 'dimensions'".to_string())
}

/// Raw step-level observations for independent verdict recomputation (Amendment 2).
#[derive(Debug, Clone)]
pub struct RawStepCheckInput<'a> {
    pub terminal_status: &'a str,
    pub job_id: &'a str,
    pub contract_read_only: bool,
    pub dry_run: bool,
    pub expect_denied: bool,
    /// Tuples of `(op, ok, already_satisfied, semantic_changed)`.
    pub predicate_results: &'a [(String, bool, bool, bool)],
    /// Tuples of `(control_id, unchanged)`.
    pub unaffected_results: &'a [(String, bool)],
    pub claimed_passed: bool,
    pub claimed_postcondition_verified: bool,
    pub claimed_independent_mutation_verified: bool,
    pub distinct_observer: bool,
}

/// Recomputed step verdict produced without trusting any `claimed_*` flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecomputedStepVerdict {
    pub recomputed_passed: bool,
    pub is_invariance: bool,
    pub is_legitimate_already_satisfied: bool,
    pub awards_functional_credit: bool,
    pub awards_mutation_credit: bool,
    pub reason: Option<String>,
    pub integrity_errors: Vec<String>,
}

/// Recomputes a step verdict strictly from raw predicate and control observations.
///
/// Any contradiction between `claimed_*` fields and recomputed booleans records a
/// `claim_contradiction` integrity error and withholds all credit.
pub fn recompute_step_verdict(input: &RawStepCheckInput<'_>) -> RecomputedStepVerdict {
    let is_invariance = input.dry_run || input.contract_read_only;
    let all_unaffected_ok = input.unaffected_results.iter().all(|(_, ok)| *ok);

    let mut recomputed_passed = false;
    let mut is_legitimate_already_satisfied = false;
    let mut awards_functional_credit = false;
    let mut awards_mutation_credit = false;
    let mut reason = None;

    if input.expect_denied {
        if input.terminal_status != "exited" && all_unaffected_ok {
            recomputed_passed = true;
        } else if input.terminal_status == "exited" {
            reason = Some("expected denial but step exited normally".to_string());
        } else {
            reason = Some("unaffected control changed on denied step".to_string());
        }
    } else if input.terminal_status != "exited" {
        reason = Some(format!(
            "terminal_status '{}' is not 'exited'",
            input.terminal_status
        ));
    } else if input.job_id.trim().is_empty() {
        reason = Some("missing non-empty job_id".to_string());
    } else if !all_unaffected_ok {
        reason = Some("one or more unaffected controls were modified".to_string());
    } else if input.predicate_results.is_empty() {
        reason = Some("no predicate results recorded".to_string());
    } else {
        let all_predicates_ok = input.predicate_results.iter().all(|(_, ok, _, _)| *ok);
        if is_invariance {
            if all_predicates_ok {
                recomputed_passed = true;
                // `dry_run: true` only proves preview invariance — it skips executing the
                // underlying mutation and MUST NEVER earn HI-6 functional execution credit.
                awards_functional_credit = input.contract_read_only && !input.dry_run;
            } else {
                reason = Some("one or more invariance predicates failed".to_string());
            }
        } else {
            let has_value_predicate = input.predicate_results.iter().any(|(op, _, _, _)| {
                !matches!(
                    op.as_str(),
                    "revision_gt" | "unchanged" | "unchanged_from_before"
                )
            });
            let any_semantic_changed = input
                .predicate_results
                .iter()
                .any(|(_, _, _, changed)| *changed);
            let any_already_satisfied = input
                .predicate_results
                .iter()
                .any(|(_, _, already, _)| *already);

            if !has_value_predicate {
                reason = Some("mutation lacks a non-revision value predicate".to_string());
            } else if !all_predicates_ok {
                reason = Some("one or more mutation predicates failed".to_string());
            } else if any_semantic_changed {
                recomputed_passed = true;
                awards_functional_credit = true;
                awards_mutation_credit =
                    input.distinct_observer && !input.unaffected_results.is_empty();
            } else if any_already_satisfied {
                is_legitimate_already_satisfied = true;
                reason = Some("already_satisfied_requires_fresh_transition".to_string());
            } else {
                reason = Some("mutation produced no semantic state change".to_string());
            }
        }
    }

    let mut integrity_errors = Vec::new();
    if input.claimed_passed != recomputed_passed {
        integrity_errors.push(format!(
            "claim_contradiction: claimed_passed={} != recomputed_passed={recomputed_passed}",
            input.claimed_passed
        ));
    }
    if input.claimed_postcondition_verified && !recomputed_passed {
        integrity_errors.push(
            "claim_contradiction: claimed_postcondition_verified=true but recomputed_passed=false"
                .to_string(),
        );
    }
    if input.claimed_independent_mutation_verified && !awards_mutation_credit {
        integrity_errors.push(
            "claim_contradiction: claimed_independent_mutation_verified=true but awards_mutation_credit=false"
                .to_string(),
        );
    }

    if !integrity_errors.is_empty() {
        awards_functional_credit = false;
        awards_mutation_credit = false;
    }

    RecomputedStepVerdict {
        recomputed_passed,
        is_invariance,
        is_legitimate_already_satisfied,
        awards_functional_credit,
        awards_mutation_credit,
        reason,
        integrity_errors,
    }
}

/// Evaluates HI-7 cross-session coherence without any `!has_gui_cap` bypass (Amendment 5).
pub fn evaluate_hi7_coherence(
    has_mutations: bool,
    cross_session_ok: bool,
    cross_session_failed: bool,
    independent_mutation_verified: bool,
    readonly_counterfactual_verified: bool,
) -> (&'static str, String) {
    if cross_session_failed {
        return (
            "fail",
            "cross-session coherence check failed between sessions".to_string(),
        );
    }

    if has_mutations {
        if cross_session_ok && independent_mutation_verified {
            (
                "pass",
                "cross-session coherence verified with independent mutation observation"
                    .to_string(),
            )
        } else {
            (
                "unverified",
                "mutations require both cross_session_ok and independent_mutation_verified"
                    .to_string(),
            )
        }
    } else if cross_session_ok && readonly_counterfactual_verified {
        (
            "pass",
            "read-only cross-session coherence verified with counterfactual check".to_string(),
        )
    } else {
        (
            "unverified",
            "read-only coherence requires both cross_session_ok and readonly_counterfactual_verified"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const VALID_SHA256: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn derive_evidence_class_unit_test_and_promotion_rejection() {
        let ctx = ProvenanceContext {
            runner_identity: Some("cargo_test".to_string()),
            launch_context: None,
            deployment_identity: Some("prod-cluster-1".to_string()),
            executable_sha256: Some(VALID_SHA256.to_string()),
            fixture_owned_by_assessor: true,
            has_independent_challenge: true,
            has_cryptographic_trust: true,
        };
        let res = derive_evidence_class(&ctx, Some(EvidenceClass::LiveProduction));
        assert_eq!(res.derived, EvidenceClass::UnitTest);
        assert!(!res.eligible_for_production_credit);
        assert!(!res.eligible_for_independent_challenge_credit);
        assert_eq!(res.integrity_errors.len(), 1);
        assert!(
            res.integrity_errors[0].contains("evidence_class_promotion_rejected"),
            "unexpected error: {:?}",
            res.integrity_errors
        );
    }

    #[test]
    fn derive_evidence_class_mock_defaults_conservatively() {
        let ctx = ProvenanceContext::default();
        let res = derive_evidence_class(&ctx, Some(EvidenceClass::IndependentChallenge));
        assert_eq!(res.derived, EvidenceClass::IntegrationMock);
        assert!(!res.eligible_for_production_credit);
        assert!(!res.integrity_errors.is_empty());
    }

    #[test]
    fn launch_overrides_disqualify_even_with_a_candidate_digest() {
        for launch in ["integration_mock", "candidate --unsafe-disable-grants"] {
            let ctx = ProvenanceContext {
                executable_sha256: Some(VALID_SHA256.into()),
                launch_context: Some(launch.into()),
                has_independent_challenge: true,
                fixture_owned_by_assessor: true,
                ..Default::default()
            };
            let decision = derive_evidence_class(&ctx, Some(EvidenceClass::LiveProduction));
            assert!(
                !decision.eligible_for_production_credit && !decision.integrity_errors.is_empty()
            );
        }
    }

    #[test]
    fn derive_evidence_class_live_production_and_independent_challenge() {
        let live_ctx = ProvenanceContext {
            executable_sha256: Some(VALID_SHA256.to_string()),
            ..Default::default()
        };
        let live = derive_evidence_class(&live_ctx, Some(EvidenceClass::LiveProduction));
        assert_eq!(live.derived, EvidenceClass::LiveProduction);
        assert!(live.eligible_for_production_credit);
        assert!(!live.eligible_for_independent_challenge_credit);
        assert!(live.integrity_errors.is_empty());

        let challenge_ctx = ProvenanceContext {
            deployment_identity: Some("staging-prod-eu-west-1".to_string()),
            fixture_owned_by_assessor: true,
            has_independent_challenge: true,
            ..Default::default()
        };
        let ch = derive_evidence_class(&challenge_ctx, Some(EvidenceClass::IndependentChallenge));
        assert_eq!(ch.derived, EvidenceClass::IndependentChallenge);
        assert!(ch.eligible_for_production_credit);
        assert!(ch.eligible_for_independent_challenge_credit);
        assert!(ch.integrity_errors.is_empty());
    }

    #[test]
    fn resolve_assessment_context_requires_all_three() {
        assert_eq!(
            resolve_assessment_context(true, true, true),
            AssessmentContext::IndependentlyVerified
        );
        assert_eq!(
            resolve_assessment_context(false, true, true),
            AssessmentContext::LocalDevelopment
        );
        assert_eq!(
            resolve_assessment_context(true, false, true),
            AssessmentContext::LocalDevelopment
        );
        assert_eq!(
            resolve_assessment_context(true, true, false),
            AssessmentContext::LocalDevelopment
        );
    }

    #[test]
    fn conformance_eligibility_policy_matrix() {
        let fail = evaluate_conformance_eligibility(false, "with_application_tools", false, true);
        assert_eq!(fail.hi_1_status, "fail");
        assert_eq!(fail.max_permitted_tier, "none");
        assert!(!fail.eligible_for_calibration_freeze);

        let cli = evaluate_conformance_eligibility(true, "with_application_tools", true, true);
        assert_eq!(cli.hi_1_status, "pass");
        assert_eq!(cli.max_permitted_tier, "compatible");
        assert!(!cli.eligible_for_calibration_freeze);

        let proto = evaluate_conformance_eligibility(true, "protocol_only_no_tools", false, true);
        assert_eq!(proto.hi_1_status, "pass");
        assert_eq!(proto.max_permitted_tier, "compatible");
        assert!(!proto.eligible_for_calibration_freeze);

        let full = evaluate_conformance_eligibility(true, "with_application_tools", false, true);
        assert_eq!(full.hi_1_status, "pass");
        assert_eq!(full.max_permitted_tier, "platinum");
        assert!(full.eligible_for_calibration_freeze);

        let unknown = evaluate_conformance_eligibility(true, "mystery", false, true);
        assert_eq!(unknown.hi_1_status, "unverified");
        assert_eq!(unknown.max_permitted_tier, "compatible");
        assert!(!unknown.eligible_for_calibration_freeze);
    }

    #[test]
    fn apply_tier_cap_respects_order() {
        assert_eq!(apply_tier_cap("platinum", "compatible"), "compatible");
        assert_eq!(apply_tier_cap("bronze", "gold"), "bronze");
        assert_eq!(apply_tier_cap("gold", "none"), "none");
        assert_eq!(apply_tier_cap("unknown", "platinum"), "none");
    }

    #[test]
    fn render_check_explanation_handles_trace_and_legacy_dimensions() {
        let report = json!({
            "scoring_trace": [{
                "requirement_id": "HI-1",
                "dimension": "conformance",
                "applicability": "applicable",
                "evidence_refs": ["ev-1"],
                "evidence_class": "live_production",
                "assurance_level": "E2",
                "expected_predicate": "conformance_passed == true",
                "observed_result": "passed",
                "recomputed_verdict": "pass",
                "points_earned": 10,
                "points_available": 10,
                "withheld_reason": null,
                "blocking": true
            }]
        });
        let single = render_check_explanation(&report, Some("HI-1")).unwrap();
        assert!(single.contains("HI-1 [conformance] verdict=pass points=10/10"));
        assert!(render_check_explanation(&report, Some("MISSING")).is_err());

        let legacy = json!({
            "dimensions": [{
                "id": "D1",
                "checks": [{"id": "C1", "status": "pass", "earned": 5, "max": 5}]
            }]
        });
        let legacy_out = render_check_explanation(&legacy, Some("C1")).unwrap();
        assert!(legacy_out.contains("C1 [D1] status=pass points=5/5"));
    }

    #[test]
    fn recompute_step_verdict_mutation_and_already_satisfied() {
        let preds = vec![("eq".to_string(), true, false, true)];
        let unaffected = vec![("other".to_string(), true)];
        let ok = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-1",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &preds,
            unaffected_results: &unaffected,
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: true,
            distinct_observer: true,
        });
        assert!(ok.recomputed_passed);
        assert!(ok.awards_functional_credit);
        assert!(ok.awards_mutation_credit);
        assert!(ok.integrity_errors.is_empty());

        let already = vec![("eq".to_string(), true, true, false)];
        let already_res = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-2",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &already,
            unaffected_results: &unaffected,
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        assert!(!already_res.recomputed_passed);
        assert!(already_res.is_legitimate_already_satisfied);
        assert!(!already_res.awards_functional_credit);
        assert!(!already_res.awards_mutation_credit);
        assert!(!already_res.integrity_errors.is_empty());
    }

    #[test]
    fn recompute_step_verdict_invariance_and_denied() {
        let preds = vec![("unchanged".to_string(), true, false, false)];
        let inv = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-3",
            contract_read_only: true,
            dry_run: false,
            expect_denied: false,
            predicate_results: &preds,
            unaffected_results: &[],
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: false,
            distinct_observer: false,
        });
        assert!(inv.recomputed_passed);
        assert!(inv.is_invariance);
        assert!(inv.awards_functional_credit);
        assert!(!inv.awards_mutation_credit);

        // dry_run: true on a mutating capability passes invariance but MUST NOT earn functional credit
        let dry = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-dry",
            contract_read_only: false,
            dry_run: true,
            expect_denied: false,
            predicate_results: &preds,
            unaffected_results: &[],
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        assert!(dry.recomputed_passed);
        assert!(dry.is_invariance);
        assert!(
            !dry.awards_functional_credit,
            "dry_run: true must never award HI-6 functional execution credit"
        );
        assert!(!dry.awards_mutation_credit);

        let denied = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "failed",
            job_id: "job-4",
            contract_read_only: false,
            dry_run: false,
            expect_denied: true,
            predicate_results: &[],
            unaffected_results: &[("ctrl".to_string(), true)],
            claimed_passed: true,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: false,
        });
        assert!(denied.recomputed_passed);
        assert!(!denied.awards_functional_credit);
        assert!(!denied.awards_mutation_credit);
        assert!(denied.integrity_errors.is_empty());
    }

    #[test]
    fn evaluate_hi7_coherence_matrix() {
        assert_eq!(
            evaluate_hi7_coherence(true, true, true, true, true).0,
            "fail"
        );
        assert_eq!(
            evaluate_hi7_coherence(true, true, false, true, false).0,
            "pass"
        );
        assert_eq!(
            evaluate_hi7_coherence(true, true, false, false, true).0,
            "unverified"
        );
        assert_eq!(
            evaluate_hi7_coherence(false, true, false, false, true).0,
            "pass"
        );
        assert_eq!(
            evaluate_hi7_coherence(false, true, false, false, false).0,
            "unverified"
        );
    }
}
