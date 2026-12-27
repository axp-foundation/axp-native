//! External Assessment Evidence Boundary (Section B).
//!
//! Independently verifies and recomputes verdicts for the 11 assessment checks
//! that previously relied on `--self-audit`:
//! - `d1.blind_discovery_success`
//! - `d2.semantic_execution_coverage`
//! - `d4.contextual_next_actions`
//! - `d4.zero_docs_onboarding`
//! - `d5.job_lifecycle_contract`
//! - `d5.concurrent_job_resilience`
//! - `d6.frame_locked_masked_capture`
//! - `d6.deterministic_perception_metrics`
//! - `d6.independent_checker_audit`
//! - `d8.co_driving_conflict_audit`
//! - `HI-8`

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::calibrate::ScenarioResultRecord;
use crate::evidence::{EvidenceClass, ProvenanceContext, derive_evidence_class};
use crate::trust::{EvidenceAuth, TrustPolicy, parse_rfc3339_utc, verify_evidence_auth};

/// Schema version required for external assessment evidence bundles.
pub const EXTERNAL_EVIDENCE_SCHEMA_VERSION: &str = "1.0";

/// Ordered list of the 11 checks governed by the external evidence boundary.
#[cfg(test)]
pub const EXTERNAL_CHECK_IDS: [&str; 11] = [
    "d1.blind_discovery_success",
    "d2.semantic_execution_coverage",
    "d4.contextual_next_actions",
    "d4.zero_docs_onboarding",
    "d5.job_lifecycle_contract",
    "d5.concurrent_job_resilience",
    "d6.frame_locked_masked_capture",
    "d6.deterministic_perception_metrics",
    "d6.independent_checker_audit",
    "d8.co_driving_conflict_audit",
    "HI-8",
];

/// Outcome for a single external assessment check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalCheckOutcome {
    Pass,
    Fail,
    Unverified,
}

impl ExternalCheckOutcome {
    /// Stable lowercase identifier for reports and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unverified => "unverified",
        }
    }
}

/// Top-level external assessment evidence bundle produced outside the candidate repo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalAssessmentEvidence {
    pub schema_version: String,
    pub runner_id: String,
    pub candidate_commit_sha: String,
    #[serde(default)]
    pub executable_sha256: Option<String>,
    #[serde(default)]
    pub deployment_identity: Option<String>,
    pub assessment_run_id: String,
    pub rubric_digest: String,
    pub scenario_suite_sha256: String,
    #[serde(default)]
    pub fixture_digest: Option<String>,
    pub timestamp_utc: String,
    /// Optional caller hint; NEVER used to promote the derived [`EvidenceClass`].
    #[serde(default)]
    pub evidence_class_hint: Option<String>,
    #[serde(default)]
    pub blind_agent_runs: Vec<BlindAgentScenarioRecord>,
    #[serde(default)]
    pub gui_perception_runs: Vec<GuiPerceptionRecord>,
    #[serde(default)]
    pub interaction_runs: Vec<InteractionRecord>,
    /// Optional real benchmark & model execution metadata supplied by the external runner.
    /// Never fabricated by `axp-assess`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blind_agent_metadata: Option<BlindAgentMetadata>,
    #[serde(default)]
    pub auth: Option<EvidenceAuth>,
}

/// Real benchmark and model configuration metadata recorded by an external blind-agent runner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindAgentMetadata {
    pub benchmark_version: String,
    pub model_id: String,
    pub model_config: Value,
    pub fixtures_digest: String,
    pub token_budget: u64,
    pub time_budget_s: u64,
}

/// Raw record for one blind-agent scenario attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindAgentScenarioRecord {
    pub scenario_id: String,
    pub definition_digest: String,
    pub fixture_id: String,
    pub attempt_id: String,
    pub session_id: String,
    #[serde(default)]
    pub is_retry: bool,
    #[serde(default)]
    pub discovered_without_docs: bool,
    #[serde(default)]
    pub contextual_next_action_used: bool,
    #[serde(default)]
    pub independent_checker_expected: Value,
    #[serde(default)]
    pub independent_checker_observed: Value,
    #[serde(default)]
    pub jobs: Vec<BlindAgentJobRecord>,
    #[serde(default)]
    pub claimed_passed: Option<bool>,
}

/// Raw record for a single job executed within a blind-agent scenario attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindAgentJobRecord {
    pub job_id: String,
    pub capability: String,
    pub terminal_status: String,
    #[serde(default)]
    pub schema_error: bool,
    #[serde(default)]
    pub latency_ms: f64,
    #[serde(default)]
    pub raw_observations: Vec<Value>,
}

/// Bounding box geometry observed in a GUI perception capture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Raw record for one GUI/perception artifact evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiPerceptionRecord {
    pub artifact_id: String,
    pub artifact_sha256: String,
    pub frame_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub observed_geometry: Vec<ObservedBox>,
    #[serde(default)]
    pub redacted_regions_verified: bool,
    #[serde(default)]
    pub mask_before_crop_hash_distinct: bool,
    #[serde(default)]
    pub perception_expected: Value,
    #[serde(default)]
    pub perception_observed: Value,
    #[serde(default)]
    pub claimed_passed: Option<bool>,
}

/// Raw event within an interaction trace (`job_lifecycle`, `concurrency`, or `co_driving`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractionEvent {
    pub seq: u64,
    pub actor: String,
    pub job_id: String,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub state_before: Value,
    #[serde(default)]
    pub state_after: Value,
    pub outcome: String,
}

/// Raw trace for one interaction contract verification run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractionRecord {
    pub kind: String,
    pub session_id: String,
    #[serde(default)]
    pub ordered_events: Vec<InteractionEvent>,
    #[serde(default)]
    pub claimed_passed: Option<bool>,
}

/// Recomputed friction metrics derived strictly from raw `blind_agent_runs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecomputedFrictionSummary {
    pub unique_scenarios_run: u64,
    pub unique_scenarios_passed: u64,
    pub total_jobs: u64,
    pub failed_jobs: u64,
    pub retry_count: u64,
    pub schema_errors: u64,
    pub median_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub friction_budgets_ok: bool,
    pub scenario_results: Vec<ScenarioResultRecord>,
}

/// Deterministic verdict produced by [`evaluate_external_evidence`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalEvidenceVerdict {
    pub derived_evidence_class: EvidenceClass,
    pub binding_errors: Vec<String>,
    pub contradictions: Vec<String>,
    pub recomputed_friction: RecomputedFrictionSummary,
    pub check_outcomes: BTreeMap<String, ExternalCheckOutcome>,
}

impl ExternalEvidenceVerdict {
    /// Lookup outcome for a specific check ID.
    pub fn outcome(&self, check_id: &str) -> ExternalCheckOutcome {
        self.check_outcomes
            .get(check_id)
            .copied()
            .unwrap_or(ExternalCheckOutcome::Unverified)
    }
}

/// Canonical JSON signing payload for an [`ExternalAssessmentEvidence`] bundle (excludes `auth`).
pub fn canonical_external_evidence_payload(ev: &ExternalAssessmentEvidence) -> Vec<u8> {
    let mut val = serde_json::to_value(ev).unwrap_or(Value::Null);
    if let Some(obj) = val.as_object_mut() {
        obj.remove("auth");
    }
    serde_json::to_vec(&val).unwrap_or_default()
}

fn normalize_digest(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix("sha256:").unwrap_or(trimmed)
}

fn parse_evidence_class_hint(raw: &str) -> Option<EvidenceClass> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "unit_test" => Some(EvidenceClass::UnitTest),
        "integration_mock" => Some(EvidenceClass::IntegrationMock),
        "live_production" => Some(EvidenceClass::LiveProduction),
        "independent_challenge" => Some(EvidenceClass::IndependentChallenge),
        _ => None,
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn is_terminal_outcome(outcome: &str, state_after: &Value) -> bool {
    let is_term = |s: &str| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "exited" | "completed" | "cancelled" | "canceled" | "failed" | "terminal"
        )
    };
    if is_term(outcome) {
        return true;
    }
    state_after
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(is_term)
}

fn has_corruption_marker(outcome: &str, state_after: &Value) -> bool {
    let lower = outcome.trim().to_ascii_lowercase();
    if [
        "corrupt",
        "deadlock",
        "panic",
        "crash",
        "lost_update",
        "clobbered",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return true;
    }
    state_after
        .get("corrupted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn is_human_actor(actor: &str) -> bool {
    let lower = actor.trim().to_ascii_lowercase();
    lower.contains("human") || lower.contains("user")
}

fn is_agent_actor(actor: &str) -> bool {
    let lower = actor.trim().to_ascii_lowercase();
    lower.contains("agent")
        || lower.contains("ai")
        || lower.contains("assistant")
        || lower.contains("bot")
}

fn validate_interaction_common(rec: &InteractionRecord) -> bool {
    if rec.session_id.trim().is_empty() || rec.ordered_events.len() < 2 {
        return false;
    }
    for ev in &rec.ordered_events {
        if ev.actor.trim().is_empty() || ev.job_id.trim().is_empty() || ev.outcome.trim().is_empty()
        {
            return false;
        }
    }
    rec.ordered_events
        .windows(2)
        .all(|w| w[1].seq > w[0].seq && w[1].timestamp_ms >= w[0].timestamp_ms)
}

fn evaluate_interaction_record(rec: &InteractionRecord) -> bool {
    if !validate_interaction_common(rec) {
        return false;
    }
    match rec.kind.trim() {
        "job_lifecycle" => rec
            .ordered_events
            .iter()
            .any(|e| is_terminal_outcome(&e.outcome, &e.state_after)),
        "concurrency" => {
            let distinct_jobs: BTreeSet<&str> =
                rec.ordered_events.iter().map(|e| e.job_id.trim()).collect();
            let no_corruption = rec
                .ordered_events
                .iter()
                .all(|e| !has_corruption_marker(&e.outcome, &e.state_after));
            distinct_jobs.len() >= 2 && no_corruption
        }
        "co_driving" => {
            let has_human = rec.ordered_events.iter().any(|e| is_human_actor(&e.actor));
            let has_agent = rec.ordered_events.iter().any(|e| is_agent_actor(&e.actor));
            let no_corruption = rec
                .ordered_events
                .iter()
                .all(|e| !has_corruption_marker(&e.outcome, &e.state_after));
            has_human && has_agent && no_corruption
        }
        _ => false,
    }
}

/// Evaluates an [`ExternalAssessmentEvidence`] bundle deterministically and fail-closed.
///
/// Any manifest binding mismatch or trust-policy signature failure populates `binding_errors`
/// and ensures NONE of the 11 checks can return [`ExternalCheckOutcome::Pass`].
///
/// `now_unix` is the time of the verifier. The time in the bundle is chosen by its signer,
/// so it must not decide whether the key of that signer has expired.
pub fn evaluate_external_evidence(
    ev: &ExternalAssessmentEvidence,
    expected_commit: &str,
    expected_rubric: &str,
    expected_run_id: Option<&str>,
    expected_exe: Option<&str>,
    policy: Option<&TrustPolicy>,
    now_unix: u64,
) -> ExternalEvidenceVerdict {
    let mut binding_errors = Vec::new();
    let mut contradictions = Vec::new();

    if ev.schema_version != EXTERNAL_EVIDENCE_SCHEMA_VERSION {
        binding_errors.push(format!(
            "unsupported schema_version '{}' (expected '{EXTERNAL_EVIDENCE_SCHEMA_VERSION}')",
            ev.schema_version
        ));
    }
    if ev.runner_id.trim().is_empty() {
        binding_errors.push("missing runner_id".to_string());
    }
    if ev.assessment_run_id.trim().is_empty() {
        binding_errors.push("missing assessment_run_id".to_string());
    }
    if ev.scenario_suite_sha256.trim().is_empty() {
        binding_errors.push("missing scenario_suite_sha256".to_string());
    }
    let parsed_ts = parse_rfc3339_utc(&ev.timestamp_utc);
    if ev.timestamp_utc.trim().is_empty() || parsed_ts.is_none() {
        binding_errors.push(format!(
            "invalid or missing timestamp_utc '{}'",
            ev.timestamp_utc
        ));
    }
    if ev.candidate_commit_sha.trim().is_empty() || ev.candidate_commit_sha != expected_commit {
        binding_errors.push(format!(
            "candidate_commit_sha '{}' does not match expected '{expected_commit}'",
            ev.candidate_commit_sha
        ));
    }
    if ev.rubric_digest.trim().is_empty() || ev.rubric_digest != expected_rubric {
        binding_errors.push(format!(
            "rubric_digest '{}' does not match expected '{expected_rubric}'",
            ev.rubric_digest
        ));
    }
    if let Some(run_id) = expected_run_id
        && ev.assessment_run_id != run_id
    {
        binding_errors.push(format!(
            "assessment_run_id '{}' does not match expected '{run_id}'",
            ev.assessment_run_id
        ));
    }
    if let Some(exe) = expected_exe
        && ev.executable_sha256.as_deref() != Some(exe)
    {
        binding_errors.push(format!(
            "executable_sha256 '{}' does not match expected '{exe}'",
            ev.executable_sha256.as_deref().unwrap_or("<missing>")
        ));
    }

    let mut crypto_verified = false;
    if let Some(pol) = policy {
        match ev.auth.as_ref() {
            None => {
                binding_errors.push("missing auth envelope required by trust policy".to_string())
            }
            Some(auth) => {
                let payload = canonical_external_evidence_payload(ev);
                match verify_evidence_auth(&payload, auth, pol, now_unix) {
                    Ok(()) => crypto_verified = true,
                    Err(e) => binding_errors.push(format!("trust policy verification failed: {e}")),
                }
            }
        }
    }

    let ctx = ProvenanceContext {
        runner_identity: Some(ev.runner_id.clone()),
        launch_context: Some("external_assessment".to_string()),
        deployment_identity: ev.deployment_identity.clone(),
        executable_sha256: ev.executable_sha256.clone(),
        fixture_owned_by_assessor: !ev.scenario_suite_sha256.trim().is_empty(),
        has_independent_challenge: policy.is_some() && crypto_verified,
        has_cryptographic_trust: crypto_verified,
    };
    let hinted_class = ev
        .evidence_class_hint
        .as_deref()
        .and_then(parse_evidence_class_hint);
    let derived_cls = derive_evidence_class(&ctx, hinted_class);
    // Do NOT treat evidence_class_hint promotion attempts as trusted; keep derived class strictly.

    // --- Recompute Blind-Agent Scenarios ---
    let mut unique_outcome: BTreeMap<String, bool> = BTreeMap::new();
    let mut unique_discovered_ok: BTreeMap<String, bool> = BTreeMap::new();
    let mut unique_contextual_ok: BTreeMap<String, bool> = BTreeMap::new();
    let mut total_jobs: u64 = 0;
    let mut failed_jobs: u64 = 0;
    let mut retry_count: u64 = 0;
    let mut schema_errors: u64 = 0;
    let mut latencies_ms: Vec<f64> = Vec::new();
    let mut scenario_results: Vec<ScenarioResultRecord> = Vec::new();
    let mut any_blind_contradiction = false;

    for rec in &ev.blind_agent_runs {
        if rec.is_retry {
            retry_count += 1;
        }
        let ids_valid = !rec.scenario_id.trim().is_empty()
            && !rec.definition_digest.trim().is_empty()
            && !rec.fixture_id.trim().is_empty()
            && !rec.attempt_id.trim().is_empty()
            && !rec.session_id.trim().is_empty();

        let mut all_jobs_exited = !rec.jobs.is_empty();
        let mut any_raw_obs = false;
        for job in &rec.jobs {
            total_jobs += 1;
            if job.schema_error {
                schema_errors += 1;
            }
            let job_ok = job.terminal_status == "exited" && !job.schema_error;
            if !job_ok {
                failed_jobs += 1;
                all_jobs_exited = false;
            }
            if !job.raw_observations.is_empty() {
                any_raw_obs = true;
            }
            if job.latency_ms.is_finite() && job.latency_ms >= 0.0 {
                latencies_ms.push(job.latency_ms);
            }
        }

        let checker_ok = !rec.independent_checker_expected.is_null()
            && !rec.independent_checker_observed.is_null()
            && rec.independent_checker_observed == rec.independent_checker_expected;

        let passed = ids_valid && all_jobs_exited && any_raw_obs && checker_ok;
        let has_contradiction = rec.claimed_passed == Some(true) && !passed;
        if has_contradiction {
            any_blind_contradiction = true;
            contradictions.push(format!(
                "blind_agent scenario '{}' (attempt '{}') claimed_passed=true contradicts recomputed failure (ids_valid={ids_valid}, all_jobs_exited={all_jobs_exited}, any_raw_obs={any_raw_obs}, checker_ok={checker_ok})",
                rec.scenario_id, rec.attempt_id
            ));
        }

        let digest_key = normalize_digest(&rec.definition_digest).to_string();
        if !digest_key.is_empty() {
            // Precedence: pass > fail across attempts of the same scenario definition.
            let prev = unique_outcome.get(&digest_key).copied().unwrap_or(false);
            unique_outcome.insert(digest_key.clone(), prev || passed);

            if passed {
                let d_prev = unique_discovered_ok
                    .get(&digest_key)
                    .copied()
                    .unwrap_or(false);
                unique_discovered_ok
                    .insert(digest_key.clone(), d_prev || rec.discovered_without_docs);

                let c_prev = unique_contextual_ok
                    .get(&digest_key)
                    .copied()
                    .unwrap_or(false);
                unique_contextual_ok.insert(digest_key, c_prev || rec.contextual_next_action_used);
            }
        }

        scenario_results.push(ScenarioResultRecord {
            scenario_id: rec.scenario_id.clone(),
            definition_digest: rec.definition_digest.clone(),
            fixture_id: rec.fixture_id.clone(),
            assessment_run_id: ev.assessment_run_id.clone(),
            attempt_id: rec.attempt_id.clone(),
            outcome: if passed {
                "pass".to_string()
            } else {
                "fail".to_string()
            },
            is_retry: rec.is_retry,
            eligible: binding_errors.is_empty() && !has_contradiction && passed,
            evidence_ref: Some(format!(
                "external:{}:{}",
                ev.assessment_run_id, rec.attempt_id
            )),
        });
    }

    latencies_ms.sort_by(f64::total_cmp);
    let median_latency_ms = percentile_sorted(&latencies_ms, 0.50);
    let p95_latency_ms = percentile_sorted(&latencies_ms, 0.95);

    let unique_scenarios_run = unique_outcome.len() as u64;
    let unique_scenarios_passed = unique_outcome.values().filter(|&&ok| ok).count() as u64;
    let any_scenario_failed = unique_outcome.values().any(|&ok| !ok);
    let friction_budgets_ok = unique_scenarios_passed >= 3
        && !any_scenario_failed
        && failed_jobs == 0
        // PLATINUM.md: retry_count / total_jobs is at most 0.10.
        && retry_count.saturating_mul(10) <= total_jobs
        && schema_errors == 0
        && !any_blind_contradiction;

    let recomputed_friction = RecomputedFrictionSummary {
        unique_scenarios_run,
        unique_scenarios_passed,
        total_jobs,
        failed_jobs,
        retry_count,
        schema_errors,
        median_latency_ms,
        p95_latency_ms,
        friction_budgets_ok,
        scenario_results,
    };

    // --- Recompute GUI/Perception ---
    let mut gui_frame_locked_all_ok = !ev.gui_perception_runs.is_empty();
    let mut gui_metrics_all_ok = !ev.gui_perception_runs.is_empty();
    for rec in &ev.gui_perception_runs {
        let base_ok = !rec.artifact_id.trim().is_empty()
            && !rec.artifact_sha256.trim().is_empty()
            && !rec.frame_id.trim().is_empty();
        let geom_ok = !rec.observed_geometry.is_empty()
            && rec.observed_geometry.iter().any(|b| {
                b.width.is_finite() && b.height.is_finite() && b.width > 0.0 && b.height > 0.0
            });
        let frame_ok = base_ok
            && geom_ok
            && rec.redacted_regions_verified
            && rec.mask_before_crop_hash_distinct;
        let metrics_ok = base_ok
            && geom_ok
            && !rec.perception_expected.is_null()
            && !rec.perception_observed.is_null()
            && rec.perception_expected == rec.perception_observed;

        if rec.claimed_passed == Some(true) && !(frame_ok && metrics_ok) {
            contradictions.push(format!(
                "gui_perception artifact '{}' (frame '{}') claimed_passed=true contradicts recomputed failure (frame_ok={frame_ok}, metrics_ok={metrics_ok})",
                rec.artifact_id, rec.frame_id
            ));
        }

        gui_frame_locked_all_ok &= frame_ok;
        gui_metrics_all_ok &= metrics_ok;
    }

    // --- Recompute Interactions ---
    let mut lifecycle_count = 0usize;
    let mut lifecycle_all_ok = true;
    let mut concurrency_count = 0usize;
    let mut concurrency_all_ok = true;
    let mut codriving_count = 0usize;
    let mut codriving_all_ok = true;

    for rec in &ev.interaction_runs {
        let ok = evaluate_interaction_record(rec);
        if rec.claimed_passed == Some(true) && !ok {
            contradictions.push(format!(
                "interaction '{}' (session '{}') claimed_passed=true contradicts recomputed failure",
                rec.kind, rec.session_id
            ));
        }
        match rec.kind.trim() {
            "job_lifecycle" => {
                lifecycle_count += 1;
                lifecycle_all_ok &= ok;
            }
            "concurrency" => {
                concurrency_count += 1;
                concurrency_all_ok &= ok;
            }
            "co_driving" => {
                codriving_count += 1;
                codriving_all_ok &= ok;
            }
            _ => {}
        }
    }

    // --- Derive Check Outcomes ---
    let blind_empty = ev.blind_agent_runs.is_empty();
    let all_discovered_ok = unique_scenarios_passed >= 1
        && !any_scenario_failed
        && unique_outcome
            .iter()
            .filter(|(_, ok)| **ok)
            .all(|(k, _)| unique_discovered_ok.get(k).copied().unwrap_or(false));
    let all_contextual_ok = unique_scenarios_passed >= 1
        && !any_scenario_failed
        && unique_outcome
            .iter()
            .filter(|(_, ok)| **ok)
            .all(|(k, _)| unique_contextual_ok.get(k).copied().unwrap_or(false));

    let raw_outcome = |empty: bool, passed: bool| -> ExternalCheckOutcome {
        if empty {
            ExternalCheckOutcome::Unverified
        } else if passed {
            ExternalCheckOutcome::Pass
        } else {
            ExternalCheckOutcome::Fail
        }
    };

    let has_binding_errors = !binding_errors.is_empty();
    let gate = |o: ExternalCheckOutcome| -> ExternalCheckOutcome {
        if has_binding_errors && o == ExternalCheckOutcome::Pass {
            ExternalCheckOutcome::Fail
        } else {
            o
        }
    };

    let mut check_outcomes = BTreeMap::new();
    check_outcomes.insert(
        "d1.blind_discovery_success".to_string(),
        gate(raw_outcome(blind_empty, all_discovered_ok)),
    );
    check_outcomes.insert(
        "d2.semantic_execution_coverage".to_string(),
        gate(raw_outcome(
            blind_empty,
            unique_scenarios_passed >= 1
                && !any_scenario_failed
                && failed_jobs == 0
                && schema_errors == 0,
        )),
    );
    check_outcomes.insert(
        "d4.contextual_next_actions".to_string(),
        gate(raw_outcome(blind_empty, all_contextual_ok)),
    );
    check_outcomes.insert(
        "d4.zero_docs_onboarding".to_string(),
        gate(raw_outcome(blind_empty, all_discovered_ok)),
    );
    check_outcomes.insert(
        "d5.job_lifecycle_contract".to_string(),
        gate(raw_outcome(lifecycle_count == 0, lifecycle_all_ok)),
    );
    check_outcomes.insert(
        "d5.concurrent_job_resilience".to_string(),
        gate(raw_outcome(concurrency_count == 0, concurrency_all_ok)),
    );
    check_outcomes.insert(
        "d6.frame_locked_masked_capture".to_string(),
        gate(raw_outcome(
            ev.gui_perception_runs.is_empty(),
            gui_frame_locked_all_ok,
        )),
    );
    check_outcomes.insert(
        "d6.deterministic_perception_metrics".to_string(),
        gate(raw_outcome(
            ev.gui_perception_runs.is_empty(),
            gui_metrics_all_ok,
        )),
    );
    check_outcomes.insert(
        "d6.independent_checker_audit".to_string(),
        gate(raw_outcome(
            blind_empty,
            unique_scenarios_passed >= 1 && !any_scenario_failed && !any_blind_contradiction,
        )),
    );
    check_outcomes.insert(
        "d8.co_driving_conflict_audit".to_string(),
        gate(raw_outcome(codriving_count == 0, codriving_all_ok)),
    );
    check_outcomes.insert(
        "HI-8".to_string(),
        gate(raw_outcome(blind_empty, friction_budgets_ok)),
    );

    ExternalEvidenceVerdict {
        derived_evidence_class: derived_cls.derived,
        binding_errors,
        contradictions,
        recomputed_friction,
        check_outcomes,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::trust::{TrustedSigner, sign_evidence_payload};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const RUBRIC: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const EXE_DIGEST: &str =
        "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const NOW_UNIX: u64 = 1_798_027_200; // 2026-12-23T12:00:00Z
    const SIGNING_KEY_HEX: &str =
        "0101010101010101010101010101010101010101010101010101010101010101";

    fn make_job(id: &str) -> BlindAgentJobRecord {
        BlindAgentJobRecord {
            job_id: id.to_string(),
            capability: "canvas.draw".to_string(),
            terminal_status: "exited".to_string(),
            schema_error: false,
            latency_ms: 42.0,
            raw_observations: vec![json!({"op": "ok", "job": id})],
        }
    }

    fn make_scenario(idx: usize, job_count: usize) -> BlindAgentScenarioRecord {
        let jobs = (0..job_count)
            .map(|j| make_job(&format!("s{idx}-j{j}")))
            .collect();
        BlindAgentScenarioRecord {
            scenario_id: format!("scenario-{idx}"),
            definition_digest: format!("sha256:{:064x}", idx),
            fixture_id: format!("fixture-{idx}"),
            attempt_id: format!("attempt-{idx}"),
            session_id: format!("session-{idx}"),
            is_retry: false,
            discovered_without_docs: true,
            contextual_next_action_used: true,
            independent_checker_expected: json!({"state": idx}),
            independent_checker_observed: json!({"state": idx}),
            jobs,
            claimed_passed: Some(true),
        }
    }

    fn valid_bundle() -> ExternalAssessmentEvidence {
        ExternalAssessmentEvidence {
            schema_version: "1.0".to_string(),
            runner_id: "independent-runner-1".to_string(),
            candidate_commit_sha: COMMIT.to_string(),
            executable_sha256: Some(EXE_DIGEST.to_string()),
            deployment_identity: Some("ci-external-verifier".to_string()),
            assessment_run_id: "run-001".to_string(),
            rubric_digest: RUBRIC.to_string(),
            scenario_suite_sha256:
                "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                    .to_string(),
            fixture_digest: Some(
                "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                    .to_string(),
            ),
            timestamp_utc: "2026-12-23T12:00:00Z".to_string(),
            evidence_class_hint: None,
            blind_agent_runs: vec![
                make_scenario(1, 20), // 20 jobs in 1 scenario MUST count as 1 unique scenario
                make_scenario(2, 1),
                make_scenario(3, 2),
            ],
            gui_perception_runs: vec![GuiPerceptionRecord {
                artifact_id: "art-1".to_string(),
                artifact_sha256:
                    "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                        .to_string(),
                frame_id: "frame-1".to_string(),
                revision: 7,
                observed_geometry: vec![ObservedBox {
                    x: 10.0,
                    y: 20.0,
                    width: 100.0,
                    height: 50.0,
                }],
                redacted_regions_verified: true,
                mask_before_crop_hash_distinct: true,
                perception_expected: json!({"boxes": 1}),
                perception_observed: json!({"boxes": 1}),
                claimed_passed: Some(true),
            }],
            interaction_runs: vec![
                InteractionRecord {
                    kind: "job_lifecycle".to_string(),
                    session_id: "sess-lc".to_string(),
                    ordered_events: vec![
                        InteractionEvent {
                            seq: 1,
                            actor: "agent".to_string(),
                            job_id: "j1".to_string(),
                            timestamp_ms: 100,
                            state_before: json!({"status": "pending"}),
                            state_after: json!({"status": "running"}),
                            outcome: "started".to_string(),
                        },
                        InteractionEvent {
                            seq: 2,
                            actor: "agent".to_string(),
                            job_id: "j1".to_string(),
                            timestamp_ms: 150,
                            state_before: json!({"status": "running"}),
                            state_after: json!({"status": "exited"}),
                            outcome: "exited".to_string(),
                        },
                    ],
                    claimed_passed: Some(true),
                },
                InteractionRecord {
                    kind: "concurrency".to_string(),
                    session_id: "sess-conc".to_string(),
                    ordered_events: vec![
                        InteractionEvent {
                            seq: 1,
                            actor: "agent".to_string(),
                            job_id: "j1".to_string(),
                            timestamp_ms: 200,
                            state_before: json!({}),
                            state_after: json!({"status": "running"}),
                            outcome: "started".to_string(),
                        },
                        InteractionEvent {
                            seq: 2,
                            actor: "agent".to_string(),
                            job_id: "j2".to_string(),
                            timestamp_ms: 200,
                            state_before: json!({}),
                            state_after: json!({"status": "exited"}),
                            outcome: "exited".to_string(),
                        },
                    ],
                    claimed_passed: Some(true),
                },
                InteractionRecord {
                    kind: "co_driving".to_string(),
                    session_id: "sess-co".to_string(),
                    ordered_events: vec![
                        InteractionEvent {
                            seq: 1,
                            actor: "human".to_string(),
                            job_id: "j1".to_string(),
                            timestamp_ms: 300,
                            state_before: json!({"x": 0}),
                            state_after: json!({"x": 1}),
                            outcome: "applied".to_string(),
                        },
                        InteractionEvent {
                            seq: 2,
                            actor: "agent".to_string(),
                            job_id: "j2".to_string(),
                            timestamp_ms: 350,
                            state_before: json!({"x": 1}),
                            state_after: json!({"x": 2}),
                            outcome: "applied".to_string(),
                        },
                    ],
                    claimed_passed: Some(true),
                },
            ],
            blind_agent_metadata: None,
            auth: None,
        }
    }

    fn policy_for_key(public_key: &str) -> TrustPolicy {
        TrustPolicy {
            policy_version: "1.0".to_string(),
            require_non_expired: true,
            allow_self_assessed: false,
            revoked_key_ids: vec![],
            revoked_digests: vec![],
            trusted_signers: vec![TrustedSigner {
                key_id: "ext-key-1".to_string(),
                public_key: public_key.to_string(),
                allowed_issuers: vec!["verifier".to_string()],
                allowed_projects: vec!["*".to_string()],
                allowed_workflows: vec!["*".to_string()],
                not_before: None,
                not_after: None,
                revoked: false,
            }],
        }
    }

    #[test]
    fn valid_raw_bundle_passes_and_deduplicates_20_job_scenario() {
        let ev = valid_bundle();
        let verdict = evaluate_external_evidence(
            &ev,
            COMMIT,
            RUBRIC,
            Some("run-001"),
            Some(EXE_DIGEST),
            None,
            NOW_UNIX,
        );

        assert!(verdict.binding_errors.is_empty());
        assert!(verdict.contradictions.is_empty());
        assert_eq!(verdict.recomputed_friction.unique_scenarios_run, 3);
        assert_eq!(verdict.recomputed_friction.unique_scenarios_passed, 3);
        assert_eq!(verdict.recomputed_friction.total_jobs, 23);
        assert_eq!(verdict.recomputed_friction.failed_jobs, 0);
        assert!(verdict.recomputed_friction.friction_budgets_ok);

        for id in EXTERNAL_CHECK_IDS {
            assert_eq!(
                verdict.outcome(id),
                ExternalCheckOutcome::Pass,
                "expected check '{id}' to pass"
            );
        }
    }

    #[test]
    fn empty_runs_are_unverified() {
        let mut ev = valid_bundle();
        ev.blind_agent_runs.clear();
        ev.gui_perception_runs.clear();
        ev.interaction_runs.clear();

        let verdict = evaluate_external_evidence(&ev, COMMIT, RUBRIC, None, None, None, NOW_UNIX);
        assert!(verdict.binding_errors.is_empty());
        for id in EXTERNAL_CHECK_IDS {
            assert_eq!(
                verdict.outcome(id),
                ExternalCheckOutcome::Unverified,
                "expected check '{id}' to be unverified"
            );
        }
    }

    #[test]
    fn claimed_pass_contradicting_independent_checker_fails_with_contradiction() {
        let mut ev = valid_bundle();
        ev.blind_agent_runs[0].independent_checker_observed = json!({"state": 999});
        ev.blind_agent_runs[0].claimed_passed = Some(true);

        let verdict = evaluate_external_evidence(&ev, COMMIT, RUBRIC, None, None, None, NOW_UNIX);
        assert!(!verdict.contradictions.is_empty());
        assert_eq!(
            verdict.outcome("d6.independent_checker_audit"),
            ExternalCheckOutcome::Fail
        );
        assert_eq!(verdict.outcome("HI-8"), ExternalCheckOutcome::Fail);
        assert_eq!(verdict.recomputed_friction.unique_scenarios_passed, 2);
        assert!(!verdict.recomputed_friction.scenario_results[0].eligible);
    }

    #[test]
    fn wrong_bindings_or_missing_signature_withhold_all_checks() {
        let mut ev = valid_bundle();
        let payload = canonical_external_evidence_payload(&ev);
        let auth = sign_evidence_payload(&payload, SIGNING_KEY_HEX, "ext-key-1").unwrap();
        let policy = policy_for_key(&auth.public_key);

        // Missing signature under TrustPolicy
        let missing_sig =
            evaluate_external_evidence(&ev, COMMIT, RUBRIC, None, None, Some(&policy), NOW_UNIX);
        assert!(!missing_sig.binding_errors.is_empty());
        for id in EXTERNAL_CHECK_IDS {
            assert_ne!(missing_sig.outcome(id), ExternalCheckOutcome::Pass);
        }

        // Valid signature, wrong commit
        ev.auth = Some(auth);
        let wrong_commit = evaluate_external_evidence(
            &ev,
            "deadbeef",
            RUBRIC,
            None,
            None,
            Some(&policy),
            NOW_UNIX,
        );
        assert!(!wrong_commit.binding_errors.is_empty());
        for id in EXTERNAL_CHECK_IDS {
            assert_ne!(wrong_commit.outcome(id), ExternalCheckOutcome::Pass);
        }

        // Valid signature, wrong rubric
        let wrong_rubric = evaluate_external_evidence(
            &ev,
            COMMIT,
            "sha256:0000",
            None,
            None,
            Some(&policy),
            NOW_UNIX,
        );
        assert!(!wrong_rubric.binding_errors.is_empty());
        for id in EXTERNAL_CHECK_IDS {
            assert_ne!(wrong_rubric.outcome(id), ExternalCheckOutcome::Pass);
        }

        // Control: valid signature + matching bindings passes
        let ok = evaluate_external_evidence(
            &ev,
            COMMIT,
            RUBRIC,
            Some("run-001"),
            Some(EXE_DIGEST),
            Some(&policy),
            NOW_UNIX,
        );
        assert!(ok.binding_errors.is_empty());
        assert_eq!(ok.outcome("HI-8"), ExternalCheckOutcome::Pass);

        // The key was valid at the time written in the bundle, but has expired since.
        let mut expired = policy;
        expired.trusted_signers[0].not_after = Some("2026-12-24T00:00:00Z".to_string());
        let late = evaluate_external_evidence(
            &ev,
            COMMIT,
            RUBRIC,
            None,
            None,
            Some(&expired),
            NOW_UNIX + 7 * 86_400,
        );
        assert!(late.binding_errors.iter().any(|e| e.contains("expired")));
        assert_ne!(late.outcome("HI-8"), ExternalCheckOutcome::Pass);
    }

    #[test]
    fn too_many_retries_break_the_friction_budget() {
        let mut ev = valid_bundle();
        for run in &mut ev.blind_agent_runs {
            run.is_retry = true;
        }
        // 3 retries of 23 jobs is more than 10 %.
        let verdict = evaluate_external_evidence(&ev, COMMIT, RUBRIC, None, None, None, NOW_UNIX);
        assert_eq!(verdict.recomputed_friction.retry_count, 3);
        assert!(!verdict.recomputed_friction.friction_budgets_ok);
        assert_ne!(verdict.outcome("HI-8"), ExternalCheckOutcome::Pass);
    }

    #[test]
    fn zero_size_gui_geometry_and_non_monotonic_interaction_seq_fail() {
        let mut ev = valid_bundle();
        ev.gui_perception_runs[0].observed_geometry = vec![ObservedBox {
            x: 0.0,
            y: 0.0,
            width: 0.0,
            height: 0.0,
        }];
        // Non-monotonic seq in job_lifecycle (seq 2 -> 2)
        ev.interaction_runs[0].ordered_events[1].seq = 1;

        let verdict = evaluate_external_evidence(&ev, COMMIT, RUBRIC, None, None, None, NOW_UNIX);
        assert_eq!(
            verdict.outcome("d6.frame_locked_masked_capture"),
            ExternalCheckOutcome::Fail
        );
        assert_eq!(
            verdict.outcome("d6.deterministic_perception_metrics"),
            ExternalCheckOutcome::Fail
        );
        assert_eq!(
            verdict.outcome("d5.job_lifecycle_contract"),
            ExternalCheckOutcome::Fail
        );
        assert_eq!(verdict.contradictions.len(), 2);
    }
}
