//! Generic declarative scenario runner for AXP 1.0 domain-effect proofs (`HI-4`, `HI-5`, `HI-6`, `HI-7`, `HI-8`).
//!
//! Executes parameterized capabilities against a live AXP 1.0 server, opens an independent second
//! observer session to verify targeted mutations and unaffected controls, polls `job.status` to
//! terminal completion, rejects reused job IDs across distinct steps, and tracks capability,
//! operation, and variant coverage separately.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::probes::{
    AxpClient, SessionResource, SessionResourceSpec, TerminalJobOutcome, read_state_snapshots_pub,
    run_capability_to_terminal_pub,
};
use crate::trust::{EvidenceAuth, hex_encode, rubric_digest_sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioSuite {
    pub schema_version: String,
    pub suite_id: String,
    #[serde(default)]
    pub fixture_digest: Option<String>,
    #[serde(default)]
    pub grants: Vec<String>,
    pub steps: Vec<ScenarioStep>,
}

/// Optional binding context tying `ScenarioEvidence` to a specific candidate, executable, and run.
#[derive(Debug, Clone, Default)]
pub struct ScenarioRunContext {
    pub candidate_commit_sha: Option<String>,
    pub executable_sha256: Option<String>,
    pub assessment_run_id: Option<String>,
    pub fixture_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioStep {
    pub id: String,
    pub capability: String,
    #[serde(default)]
    pub operation: Option<String>,
    pub variant: String,
    pub params: Value,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub use_unprivileged_session: bool,
    pub expect_status: String,
    #[serde(default)]
    pub expect_error_code: Option<i64>,
    #[serde(default)]
    pub observe_state_uris: Vec<String>,
    #[serde(default)]
    pub unaffected_state_uris: Vec<String>,
    #[serde(default)]
    pub predicates: Vec<StatePredicate>,
    #[serde(default)]
    pub replay_of_step_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub canonical_params_sha256: Option<String>,
    #[serde(default)]
    pub target_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatePredicate {
    pub uri: String,
    #[serde(default)]
    pub pointer: Option<String>,
    pub op: String,
    #[serde(default)]
    pub expected: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepObservation {
    pub step_id: String,
    pub capability: String,
    pub operation: String,
    pub variant: String,
    pub params_sha256: String,
    pub job_id: Option<String>,
    pub terminal_status: String,
    pub error_code: Option<i64>,
    pub passed: bool,
    pub postcondition_verified: bool,
    pub unaffected_preserved: bool,
    #[serde(default)]
    pub predicates_evaluated: usize,
    #[serde(default)]
    pub unaffected_checked: usize,
    #[serde(default)]
    pub independent_mutation_verified: bool,
    /// Explicit semantic mutation outcome: `changed`, `unchanged`, `already_satisfied`, `failed`, or `unverified`.
    #[serde(default)]
    pub mutation_outcome: String,
    pub detail: String,
    #[serde(default)]
    pub replay_of_step_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub canonical_params_sha256: Option<String>,
    #[serde(default)]
    pub target_uri: Option<String>,
}

/// Assessor-controlled manifest binding a scenario run to a specific candidate, executable,
/// protocol/profile/standard version, rubric, negotiated resources, grants, suite, and fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentManifest {
    pub schema_version: String,
    pub candidate_app: String,
    pub candidate_commit_sha: String,
    #[serde(default)]
    pub executable_sha256: Option<String>,
    pub assessment_run_id: String,
    pub protocol_version: String,
    #[serde(default)]
    pub negotiated_profiles: Vec<String>,
    pub standard_version: String,
    pub rubric_digest: String,
    #[serde(default)]
    pub negotiated_resources: Vec<SessionResource>,
    #[serde(default)]
    pub grants: Vec<String>,
    #[serde(default)]
    pub fixture_plan_digest: Option<String>,
    pub scenario_suite_sha256: String,
    #[serde(default)]
    pub fixture_digest: Option<String>,
    #[serde(default)]
    pub exploratory: bool,
}

impl ScenarioEvidence {
    /// Returns `true` only when every non-exploratory manifest pin is present and non-empty.
    #[cfg(test)]
    pub fn is_fully_bound(&self) -> bool {
        !self.exploratory
            && self
                .candidate_commit_sha
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            && self
                .executable_sha256
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            && !self.assessment_run_id.is_empty()
            && !self.rubric_digest.is_empty()
            && !self.scenario_suite_sha256.is_empty()
            && self
                .fixture_digest
                .as_deref()
                .is_some_and(|s| !s.is_empty())
    }
}

/// Recompute duplicate job IDs across `observations`.
///
/// A reused `job_id` is permitted only as a legitimate `idempotency_replay` referencing an earlier
/// observation with the same `job_id`, `capability`, `operation`, `params_sha256`, `target_uri`,
/// and a non-empty matching `idempotency_key`.
pub fn recompute_duplicate_job_ids(observations: &[StepObservation]) -> Vec<String> {
    let mut first_by_job_id: BTreeMap<&str, &StepObservation> = BTreeMap::new();
    let mut by_step_id: BTreeMap<&str, &StepObservation> = BTreeMap::new();
    let mut duplicates = Vec::new();

    for obs in observations {
        if let Some(jid) = obs.job_id.as_deref() {
            if first_by_job_id.contains_key(jid) {
                let valid_replay = obs.variant == "idempotency_replay"
                    && obs.replay_of_step_id.as_deref().is_some_and(|orig_id| {
                        by_step_id.get(orig_id).is_some_and(|orig| {
                            orig.job_id.as_deref() == Some(jid)
                                && orig.capability == obs.capability
                                && orig.operation == obs.operation
                                && orig.params_sha256 == obs.params_sha256
                                && orig.target_uri == obs.target_uri
                                && obs.idempotency_key.as_deref().is_some_and(|k| {
                                    !k.is_empty() && orig.idempotency_key.as_deref() == Some(k)
                                })
                        })
                    });
                if !valid_replay {
                    duplicates.push(jid.to_string());
                }
            } else {
                first_by_job_id.insert(jid, obs);
            }
        }
        by_step_id.insert(obs.step_id.as_str(), obs);
    }

    duplicates
}

/// Verify `ScenarioEvidence` against an assessor-controlled `AssessmentManifest`.
/// Returns a list of binding/integrity errors; empty means fully verified.
pub fn verify_scenario_evidence_against_manifest(
    ev: &ScenarioEvidence,
    manifest: &AssessmentManifest,
    expected_step_ids: Option<&[String]>,
) -> Vec<String> {
    let mut errors = Vec::new();

    if manifest.schema_version != "1.0" {
        errors.push(format!(
            "unsupported manifest schema_version '{}'",
            manifest.schema_version
        ));
    }
    if ev.schema_version != "1.0" {
        errors.push(format!(
            "unsupported evidence schema_version '{}'",
            ev.schema_version
        ));
    }
    if manifest.exploratory || ev.exploratory {
        errors.push(
            "exploratory run cannot satisfy non-exploratory manifest verification".to_string(),
        );
    }
    if manifest.candidate_commit_sha.is_empty() {
        errors.push("manifest candidate_commit_sha is empty".to_string());
    } else if ev.candidate_commit_sha.as_deref() != Some(manifest.candidate_commit_sha.as_str()) {
        errors.push(format!(
            "candidate_commit_sha mismatch: expected '{}', got {:?}",
            manifest.candidate_commit_sha, ev.candidate_commit_sha
        ));
    }
    if let Some(expected_exe) = &manifest.executable_sha256
        && ev.executable_sha256.as_deref() != Some(expected_exe.as_str())
    {
        errors.push(format!(
            "executable_sha256 mismatch: expected '{}', got {:?}",
            expected_exe, ev.executable_sha256
        ));
    }
    if manifest.assessment_run_id.is_empty() || ev.assessment_run_id != manifest.assessment_run_id {
        errors.push(format!(
            "assessment_run_id mismatch: expected '{}', got '{}'",
            manifest.assessment_run_id, ev.assessment_run_id
        ));
    }
    if manifest.rubric_digest.is_empty() || ev.rubric_digest != manifest.rubric_digest {
        errors.push(format!(
            "rubric_digest mismatch: expected '{}', got '{}'",
            manifest.rubric_digest, ev.rubric_digest
        ));
    }
    if ev.negotiated_resources != manifest.negotiated_resources {
        errors.push("negotiated_resources mismatch against manifest".to_string());
    }
    if manifest.scenario_suite_sha256.is_empty()
        || ev.scenario_suite_sha256 != manifest.scenario_suite_sha256
    {
        errors.push(format!(
            "scenario_suite_sha256 mismatch: expected '{}', got '{}'",
            manifest.scenario_suite_sha256, ev.scenario_suite_sha256
        ));
    }
    if let Some(expected_fix) = &manifest.fixture_digest
        && ev.fixture_digest.as_deref() != Some(expected_fix.as_str())
    {
        errors.push(format!(
            "fixture_digest mismatch: expected '{}', got {:?}",
            expected_fix, ev.fixture_digest
        ));
    }
    if ev.primary_session_id.is_empty()
        || ev.observer_session_id.is_empty()
        || ev.primary_session_id == ev.observer_session_id
    {
        errors.push(
            "observer session must be non-empty and distinct from primary session".to_string(),
        );
    }
    if let Some(expected_ids) = expected_step_ids {
        let present: BTreeSet<&str> = ev.observations.iter().map(|o| o.step_id.as_str()).collect();
        for id in expected_ids {
            if !present.contains(id.as_str()) {
                errors.push(format!("missing expected step '{id}'"));
            }
        }
    }
    let dups = recompute_duplicate_job_ids(&ev.observations);
    if !dups.is_empty() {
        errors.push(format!("duplicate/unverified reused job_ids: {dups:?}"));
    }

    errors
}

fn canonical_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), canonical_json_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_params_sha256(params: &Value) -> String {
    let canon = canonical_json_value(params);
    let bytes = serde_json::to_vec(&canon).unwrap_or_default();
    format!("sha256:{}", hex_encode(&Sha256::digest(&bytes)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioEvidence {
    pub schema_version: String,
    pub suite_id: String,
    pub endpoint: String,
    /// Exploratory runs (missing verifier manifest pins) are labelled and excluded from verified HI-6/HI-7.
    #[serde(default)]
    pub exploratory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_sha256: Option<String>,
    #[serde(default)]
    pub assessment_run_id: String,
    #[serde(default)]
    pub rubric_digest: String,
    #[serde(default)]
    pub scenario_suite_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_digest: Option<String>,
    #[serde(default)]
    pub negotiated_resources: Vec<SessionResource>,
    pub primary_session_id: String,
    pub observer_session_id: String,
    pub total_steps: usize,
    pub passed_steps: usize,
    pub distinct_capabilities: Vec<String>,
    pub distinct_operations: Vec<String>,
    pub distinct_variants: Vec<String>,
    pub reused_job_ids_detected: Vec<String>,
    pub observations: Vec<StepObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EvidenceAuth>,
}

/// Execute a declarative `ScenarioSuite` against `endpoint` using two independent AXP 1.0 sessions
/// (primary actor + independent observer) plus an optional unprivileged session for denial tests.
#[cfg(test)]
pub fn run_scenario_suite(
    endpoint: &str,
    token: Option<&str>,
    resources: &SessionResourceSpec,
    timeout_secs: u64,
    suite: &ScenarioSuite,
) -> Result<ScenarioEvidence, String> {
    run_scenario_suite_with_context(
        endpoint,
        token,
        resources,
        timeout_secs,
        suite,
        &ScenarioRunContext::default(),
    )
}

/// Execute a declarative `ScenarioSuite` with explicit candidate/executable/run/fixture bindings.
pub fn run_scenario_suite_with_context(
    endpoint: &str,
    token: Option<&str>,
    resources: &SessionResourceSpec,
    timeout_secs: u64,
    suite: &ScenarioSuite,
    ctx: &ScenarioRunContext,
) -> Result<ScenarioEvidence, String> {
    if suite.schema_version != "1.0" {
        return Err(format!(
            "unsupported scenario schema_version '{}'",
            suite.schema_version
        ));
    }

    let suite_bytes = serde_json::to_vec(suite).unwrap_or_default();
    let scenario_suite_sha256 = format!("sha256:{}", hex_encode(&Sha256::digest(&suite_bytes)));
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let assessment_run_id = ctx
        .assessment_run_id
        .clone()
        .unwrap_or_else(|| format!("run-{}-{now_nanos}", std::process::id()));

    let mut client = AxpClient::new(endpoint, token, timeout_secs)?;

    // 1. Open primary actor session with negotiated/explicit AXP resources and suite grants.
    let ((_, primary_body), negotiated_res) = client
        .open_session_negotiated_pub(resources, None, &suite.grants, true)
        .map_err(|e| format!("open primary session failed: {e}"))?;
    let primary_sid = primary_body["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "primary session.open missing session_id".to_string())?
        .to_string();
    let primary_tok = primary_body["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "primary session.open missing cap_token".to_string())?
        .to_string();

    // 2. Open independent observer session with the exact negotiated resources.
    let (_, obs_body) = client
        .open_session_with_resources_pub(&negotiated_res, None, &suite.grants, true)
        .map_err(|e| format!("open observer session failed: {e}"))?;
    let obs_sid = obs_body["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "observer session.open missing session_id".to_string())?
        .to_string();
    let obs_tok = obs_body["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "observer session.open missing cap_token".to_string())?
        .to_string();

    // 3. Optional unprivileged session (empty grants) for authorization-denial tests.
    let unpriv = client
        .open_session_with_resources_pub(&negotiated_res, None, &[], true)
        .ok()
        .and_then(|(_, b)| {
            let sid = b["result"]["session_id"].as_str()?.to_string();
            let tok = b["result"]["cap_token"].as_str()?.to_string();
            Some((sid, tok))
        });

    let mut observations = Vec::with_capacity(suite.steps.len());
    let mut distinct_caps = BTreeSet::new();
    let mut distinct_ops = BTreeSet::new();
    let mut distinct_variants = BTreeSet::new();

    // Query authoritative `axp.describe` annotations once per unique capability so read-only
    // authority is derived from the server contract, NEVER from the caller's `step.variant` label.
    let mut contract_read_only: std::collections::BTreeMap<String, bool> =
        std::collections::BTreeMap::new();
    for step in &suite.steps {
        if !contract_read_only.contains_key(&step.capability) {
            let is_ro = client
                .rpc_call(
                    "axp.describe",
                    json!({
                        "session_id": primary_sid,
                        "cap_token": primary_tok,
                        "name": step.capability
                    }),
                    Some(&primary_tok),
                    Some(&primary_sid),
                    "2.0",
                )
                .ok()
                .and_then(|(_, b)| b["result"]["annotations"]["read_only"].as_bool())
                .unwrap_or(false);
            contract_read_only.insert(step.capability.clone(), is_ro);
        }
    }

    for step in &suite.steps {
        let op_name = step
            .operation
            .clone()
            .unwrap_or_else(|| step.capability.clone());
        let params_bytes = serde_json::to_vec(&step.params).unwrap_or_default();
        let params_sha256 = format!("sha256:{}", hex_encode(&Sha256::digest(&params_bytes)));
        let canon_sha256 = step
            .canonical_params_sha256
            .clone()
            .unwrap_or_else(|| canonical_params_sha256(&step.params));

        let mut all_uris: Vec<&str> = step.observe_state_uris.iter().map(String::as_str).collect();
        for u in &step.unaffected_state_uris {
            if !all_uris.contains(&u.as_str()) {
                all_uris.push(u.as_str());
            }
        }
        for p in &step.predicates {
            if !all_uris.contains(&p.uri.as_str()) {
                all_uris.push(p.uri.as_str());
            }
        }

        // Capture BEFORE snapshots strictly from the independent observer session.
        let before = read_state_snapshots_pub(&mut client, &all_uris, &obs_tok, &obs_sid);

        // Execute capability on primary or unprivileged session.
        // NEVER fall back to the privileged primary session when an unprivileged session cannot be established!
        let (exec_sid, exec_tok) = if step.use_unprivileged_session {
            if let Some((ref sid, ref tok)) = unpriv {
                (sid.as_str(), tok.as_str())
            } else {
                observations.push(StepObservation {
                    step_id: step.id.clone(),
                    capability: step.capability.clone(),
                    operation: op_name,
                    variant: step.variant.clone(),
                    params_sha256,
                    job_id: None,
                    terminal_status: "unverified".to_string(),
                    error_code: None,
                    passed: false,
                    postcondition_verified: false,
                    unaffected_preserved: true,
                    predicates_evaluated: 0,
                    unaffected_checked: 0,
                    independent_mutation_verified: false,
                    mutation_outcome: "unverified".to_string(),
                    detail: "cannot establish unprivileged session — refusing privileged fallback"
                        .to_string(),
                    replay_of_step_id: step.replay_of_step_id.clone(),
                    idempotency_key: step.idempotency_key.clone(),
                    canonical_params_sha256: Some(canon_sha256),
                    target_uri: step.target_uri.clone(),
                });
                continue;
            }
        } else {
            (primary_sid.as_str(), primary_tok.as_str())
        };

        let outcome = run_capability_to_terminal_pub(
            &mut client,
            exec_sid,
            exec_tok,
            &step.capability,
            step.params.clone(),
            step.dry_run,
        );

        // Capture AFTER snapshots strictly from the independent observer session.
        let after = read_state_snapshots_pub(&mut client, &all_uris, &obs_tok, &obs_sid);

        let (job_id, terminal_status, error_code, status_ok, mut detail) = match outcome {
            TerminalJobOutcome::Exited(res) => {
                let jid = res
                    .get("job_id")
                    .or_else(|| res.get("result").and_then(|r| r.get("job_id")))
                    .and_then(Value::as_str)
                    .map(String::from);
                let ok = step.expect_status == "exited";
                (
                    jid,
                    "exited".to_string(),
                    None,
                    ok,
                    if ok {
                        "terminal exited".to_string()
                    } else {
                        format!("expected '{}', got terminal exited", step.expect_status)
                    },
                )
            }
            TerminalJobOutcome::Failed(reason) => (
                None,
                "failed".to_string(),
                None,
                step.expect_status == "error",
                format!("terminal failed: {reason}"),
            ),
            TerminalJobOutcome::NonTerminal(st) => (
                None,
                st.clone(),
                None,
                false,
                format!("job never reached terminal state (last={st})"),
            ),
            TerminalJobOutcome::RpcError { code, message } => {
                let expected_err = step.expect_status == "error" || step.expect_status == "denied";
                let code_ok = step.expect_error_code.is_none_or(|ec| code == Some(ec));
                let ok = expected_err && code_ok;
                (
                    None,
                    "rpc_error".to_string(),
                    code,
                    ok,
                    format!("rpc_error code={code:?} msg={message}"),
                )
            }
        };

        // Check unaffected controls: EVERY declared control MUST be independently observed in both
        // BEFORE and AFTER snapshots and preserve identical semantic values (a server's global
        // monotonic store revision may advance on mutations to other URIs).
        let mut unaffected_preserved = true;
        let mut unaffected_checked = 0usize;
        for u in &step.unaffected_state_uris {
            match (before.get(u), after.get(u)) {
                (Some((_, b_val)), Some((_, a_val))) => {
                    unaffected_checked += 1;
                    if b_val != a_val {
                        unaffected_preserved = false;
                        detail
                            .push_str(&format!("; unaffected control '{u}' changed unexpectedly"));
                    }
                }
                _ => {
                    unaffected_preserved = false;
                    detail.push_str(&format!(
                        "; unaffected control '{u}' missing from independent observer snapshot"
                    ));
                }
            }
        }

        // Section F.4: read-only authority comes from the authoritative `axp.describe` contract,
        // explicit `dry_run: true`, OR a `variant: "read_only"` query whose independent observer
        // confirms ZERO state mutation across all observed URIs (supporting multi-action
        // capabilities such as `browser.tabs { action: "list" }` whose top-level `read_only`
        // annotation is `false`). Any `variant: "read_only"` step that DOES mutate state FAILS.
        let contract_is_ro = contract_read_only
            .get(&step.capability)
            .copied()
            .unwrap_or(false);
        let observed_state_mutated = step.observe_state_uris.iter().any(|u| {
            matches!(
                (before.get(u), after.get(u)),
                (Some((_, b_val)), Some((_, a_val))) if b_val != a_val
            )
        });
        let mislabeled_read_only_mutation =
            step.variant == "read_only" && !step.dry_run && observed_state_mutated;
        let is_invariance_step = step.dry_run
            || contract_is_ro
            || (step.variant == "read_only"
                && !step.observe_state_uris.is_empty()
                && !step.predicates.is_empty()
                && !observed_state_mutated);

        // Evaluate bounded predicates against independent observer snapshots with semantic
        // mutation discrimination: predicates already satisfied BEFORE a mutating step cannot
        // prove a fresh mutation (`already_satisfied`), and `revision_gt` alone cannot prove a
        // semantic domain mutation without a value predicate.
        let mut predicates_ok = !mislabeled_read_only_mutation;
        if mislabeled_read_only_mutation {
            detail.push_str(
                "; mislabeled read_only step mutated observed state (variant=read_only cannot mutate)",
            );
        }
        let mut predicates_evaluated = 0usize;
        let mut any_already_satisfied = false;
        let mut any_semantic_changed = false;
        let mut any_unchanged = false;
        for pred in &step.predicates {
            predicates_evaluated += 1;
            match evaluate_predicate(pred, &before, &after, !is_invariance_step) {
                Ok(PredicateOutcome::Changed) => {
                    if pred.op != "revision_gt" && pred.op != "unchanged_from_before" {
                        any_semantic_changed = true;
                    }
                }
                Ok(PredicateOutcome::Unchanged) => any_unchanged = true,
                Ok(PredicateOutcome::AlreadySatisfied) => {
                    any_already_satisfied = true;
                    predicates_ok = false;
                    detail.push_str(&format!(
                        "; predicate '{}{:?}' was already satisfied before mutation",
                        pred.uri, pred.pointer
                    ));
                }
                Err(msg) => {
                    predicates_ok = false;
                    detail.push_str(&format!("; predicate failed: {msg}"));
                }
            }
        }

        // Meaningful independent postconditions are mandatory for verified execution:
        // empty predicates + empty/missing controls NEVER establish domain success.
        let has_meaningful_evidence = if step.expect_status == "exited" {
            if is_invariance_step {
                predicates_evaluated > 0 || unaffected_checked > 0
            } else {
                // Non-invariance (mutating) step requires a semantic value change predicate;
                // `revision_gt` alone or `unchanged_from_before` alone cannot prove a fresh mutation.
                predicates_evaluated > 0 && any_semantic_changed
            }
        } else {
            true
        };
        if !has_meaningful_evidence {
            detail.push_str(
                "; no meaningful independent semantic postcondition (revision_gt/unchanged_from_before alone cannot prove a mutation)",
            );
        }

        let candidate_obs = StepObservation {
            step_id: step.id.clone(),
            capability: step.capability.clone(),
            operation: op_name.clone(),
            variant: step.variant.clone(),
            params_sha256: params_sha256.clone(),
            job_id: job_id.clone(),
            terminal_status,
            error_code,
            passed: false,
            postcondition_verified: false,
            unaffected_preserved,
            predicates_evaluated,
            unaffected_checked,
            independent_mutation_verified: false,
            mutation_outcome: String::new(),
            detail,
            replay_of_step_id: step.replay_of_step_id.clone(),
            idempotency_key: step.idempotency_key.clone(),
            canonical_params_sha256: Some(canon_sha256),
            target_uri: step.target_uri.clone(),
        };
        observations.push(candidate_obs);
        let current_dups = recompute_duplicate_job_ids(&observations);
        let obs = observations.last_mut().expect("just pushed observation");

        let job_not_reused = job_id.as_ref().is_none_or(|id| !current_dups.contains(id));
        if !job_not_reused {
            obs.detail
                .push_str("; reused job_id without valid idempotency_replay proof");
        }
        let postcondition_verified = status_ok
            && predicates_ok
            && unaffected_preserved
            && job_not_reused
            && has_meaningful_evidence;
        let independent_mutation_verified = postcondition_verified
            && predicates_evaluated > 0
            && !is_invariance_step
            && any_semantic_changed;
        let mutation_outcome = if !status_ok || !unaffected_preserved || !job_not_reused {
            "failed"
        } else if any_already_satisfied {
            "already_satisfied"
        } else if !has_meaningful_evidence {
            "unverified"
        } else if !predicates_ok {
            "failed"
        } else if any_semantic_changed {
            "changed"
        } else if any_unchanged || is_invariance_step || step.expect_status != "exited" {
            "unchanged"
        } else {
            "unverified"
        }
        .to_string();
        let passed = postcondition_verified;

        obs.passed = passed;
        obs.postcondition_verified = postcondition_verified;
        obs.independent_mutation_verified = independent_mutation_verified;
        obs.mutation_outcome = mutation_outcome;

        if passed {
            distinct_caps.insert(step.capability.clone());
            distinct_ops.insert(op_name);
            distinct_variants.insert(step.variant.clone());
        }
    }

    let reused_job_ids = recompute_duplicate_job_ids(&observations);
    let passed_steps = observations.iter().filter(|o| o.passed).count();

    let exploratory = ctx.candidate_commit_sha.is_none();
    Ok(ScenarioEvidence {
        schema_version: "1.0".to_string(),
        suite_id: suite.suite_id.clone(),
        endpoint: endpoint.to_string(),
        exploratory,
        candidate_commit_sha: ctx.candidate_commit_sha.clone(),
        executable_sha256: ctx.executable_sha256.clone(),
        assessment_run_id,
        rubric_digest: rubric_digest_sha256(),
        scenario_suite_sha256,
        fixture_digest: ctx
            .fixture_digest
            .clone()
            .or_else(|| suite.fixture_digest.clone()),
        negotiated_resources: negotiated_res,
        primary_session_id: primary_sid,
        observer_session_id: obs_sid,
        total_steps: observations.len(),
        passed_steps,
        distinct_capabilities: distinct_caps.into_iter().collect(),
        distinct_operations: distinct_ops.into_iter().collect(),
        distinct_variants: distinct_variants.into_iter().collect(),
        reused_job_ids_detected: reused_job_ids,
        observations,
        auth: None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PredicateOutcome {
    Changed,
    Unchanged,
    AlreadySatisfied,
}

fn evaluate_predicate(
    pred: &StatePredicate,
    before: &BTreeMap<String, (u64, Value)>,
    after: &BTreeMap<String, (u64, Value)>,
    require_fresh_mutation: bool,
) -> Result<PredicateOutcome, String> {
    let Some((after_rev, after_val)) = after.get(&pred.uri) else {
        return Err(format!(
            "uri '{}' missing from observer after-snapshot",
            pred.uri
        ));
    };
    let after_target = match pred.pointer.as_deref() {
        Some(ptr) => after_val.pointer(ptr),
        None => Some(after_val),
    };
    let before_entry = before.get(&pred.uri);
    let before_target = before_entry.and_then(|(_, v)| match pred.pointer.as_deref() {
        Some(ptr) => v.pointer(ptr),
        None => Some(v),
    });
    // Only an actual change in the targeted field proves a fresh domain mutation.
    // An unrelated revision increment on the containing resource MUST NOT turn an
    // unchanged, already-satisfied target into a fresh mutation.
    let target_changed = after_target != before_target;

    match pred.op.as_str() {
        "exists" => {
            let before_ok = before_target.is_some_and(|v| !v.is_null());
            if after_target.is_some_and(|v| !v.is_null()) {
                if require_fresh_mutation && before_ok && !target_changed {
                    Ok(PredicateOutcome::AlreadySatisfied)
                } else if target_changed {
                    Ok(PredicateOutcome::Changed)
                } else {
                    Ok(PredicateOutcome::Unchanged)
                }
            } else {
                Err(format!("{}{:?} does not exist", pred.uri, pred.pointer))
            }
        }
        "equals" => {
            let before_ok = before_target == Some(&pred.expected);
            if after_target == Some(&pred.expected) {
                if require_fresh_mutation && before_ok && !target_changed {
                    Ok(PredicateOutcome::AlreadySatisfied)
                } else if target_changed {
                    Ok(PredicateOutcome::Changed)
                } else {
                    Ok(PredicateOutcome::Unchanged)
                }
            } else {
                Err(format!(
                    "{}{:?} expected {}, got {:?}",
                    pred.uri, pred.pointer, pred.expected, after_target
                ))
            }
        }
        "not_equals" => {
            if require_fresh_mutation && before_entry.is_none() {
                return Err(format!(
                    "uri '{}' missing from observer before-snapshot for not_equals mutation check",
                    pred.uri
                ));
            }
            let Some(after_val_target) = after_target else {
                return Err(format!(
                    "{}{:?} missing from observer after-snapshot (cannot satisfy not_equals)",
                    pred.uri, pred.pointer
                ));
            };
            let before_ok = before_target.is_some_and(|v| v != &pred.expected);
            if after_val_target != &pred.expected {
                if require_fresh_mutation && before_ok && !target_changed {
                    Ok(PredicateOutcome::AlreadySatisfied)
                } else if target_changed {
                    Ok(PredicateOutcome::Changed)
                } else {
                    Ok(PredicateOutcome::Unchanged)
                }
            } else {
                Err(format!(
                    "{}{:?} unexpectedly equaled {}",
                    pred.uri, pred.pointer, pred.expected
                ))
            }
        }
        "contains" => {
            let needle = pred.expected.as_str().unwrap_or("");
            let before_ok = before_target
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains(needle));
            let hay = after_target.and_then(Value::as_str).unwrap_or("");
            if hay.contains(needle) {
                if require_fresh_mutation && before_ok && !target_changed {
                    Ok(PredicateOutcome::AlreadySatisfied)
                } else if target_changed {
                    Ok(PredicateOutcome::Changed)
                } else {
                    Ok(PredicateOutcome::Unchanged)
                }
            } else {
                Err(format!(
                    "{}{:?} '{}' does not contain '{}'",
                    pred.uri, pred.pointer, hay, needle
                ))
            }
        }
        "revision_gt" => {
            let Some((before_rev, _)) = before_entry else {
                if require_fresh_mutation {
                    return Err(format!(
                        "uri '{}' missing from observer before-snapshot for revision_gt mutation check",
                        pred.uri
                    ));
                }
                if *after_rev > 0 {
                    return Ok(PredicateOutcome::Changed);
                }
                return Err(format!(
                    "{} revision did not advance (before=0, after={after_rev})",
                    pred.uri
                ));
            };
            if after_rev > before_rev {
                Ok(PredicateOutcome::Changed)
            } else {
                Err(format!(
                    "{} revision did not advance (before={before_rev}, after={after_rev})",
                    pred.uri
                ))
            }
        }
        "changed_from_before" => {
            if require_fresh_mutation && before_entry.is_none() {
                return Err(format!(
                    "uri '{}' missing from observer before-snapshot for changed_from_before mutation check",
                    pred.uri
                ));
            }
            if after_target != before_target {
                Ok(PredicateOutcome::Changed)
            } else {
                Err(format!("{}{:?} did not change", pred.uri, pred.pointer))
            }
        }
        "unchanged_from_before" => {
            if after_target == before_target {
                Ok(PredicateOutcome::Unchanged)
            } else {
                Err(format!(
                    "{}{:?} changed unexpectedly",
                    pred.uri, pred.pointer
                ))
            }
        }
        other => Err(format!("unknown predicate op '{other}'")),
    }
}

/// Convert `ScenarioEvidence` into `ExecutionTraceEntry` JSON array consumable by `axp-assess test`.
#[cfg(test)]
pub fn to_execution_traces_json(ev: &ScenarioEvidence) -> Value {
    let entries: Vec<Value> = ev
        .observations
        .iter()
        .filter_map(|o| {
            let jid = o.job_id.as_ref()?;
            Some(json!({
                "capability": o.capability,
                "job_id": jid,
                "status": o.terminal_status,
                "postcondition_verified": o.postcondition_verified
            }))
        })
        .collect();
    json!(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_obs(
        step_id: &str,
        variant: &str,
        job_id: Option<&str>,
        replay_of: Option<&str>,
        idem_key: Option<&str>,
        params_sha: &str,
        target_uri: Option<&str>,
    ) -> StepObservation {
        StepObservation {
            step_id: step_id.to_string(),
            capability: "task.create".to_string(),
            operation: "create".to_string(),
            variant: variant.to_string(),
            params_sha256: params_sha.to_string(),
            job_id: job_id.map(String::from),
            terminal_status: "exited".to_string(),
            error_code: None,
            passed: true,
            postcondition_verified: true,
            unaffected_preserved: true,
            predicates_evaluated: 1,
            unaffected_checked: 1,
            independent_mutation_verified: true,
            mutation_outcome: "changed".to_string(),
            detail: "ok".to_string(),
            replay_of_step_id: replay_of.map(String::from),
            idempotency_key: idem_key.map(String::from),
            canonical_params_sha256: Some(params_sha.to_string()),
            target_uri: target_uri.map(String::from),
        }
    }

    fn sample_manifest() -> AssessmentManifest {
        AssessmentManifest {
            schema_version: "1.0".to_string(),
            candidate_app: "demo-app".to_string(),
            candidate_commit_sha: "abc123".to_string(),
            executable_sha256: Some("sha256:exe1".to_string()),
            assessment_run_id: "run-42".to_string(),
            protocol_version: "1.0".to_string(),
            negotiated_profiles: vec!["core".to_string()],
            standard_version: "1.0".to_string(),
            rubric_digest: "sha256:rubric1".to_string(),
            negotiated_resources: vec![],
            grants: vec!["write".to_string()],
            fixture_plan_digest: Some("sha256:plan1".to_string()),
            scenario_suite_sha256: "sha256:suite1".to_string(),
            fixture_digest: Some("sha256:fix1".to_string()),
            exploratory: false,
        }
    }

    fn sample_evidence() -> ScenarioEvidence {
        ScenarioEvidence {
            schema_version: "1.0".to_string(),
            suite_id: "suite-1".to_string(),
            endpoint: "http://127.0.0.1:0".to_string(),
            exploratory: false,
            candidate_commit_sha: Some("abc123".to_string()),
            executable_sha256: Some("sha256:exe1".to_string()),
            assessment_run_id: "run-42".to_string(),
            rubric_digest: "sha256:rubric1".to_string(),
            scenario_suite_sha256: "sha256:suite1".to_string(),
            fixture_digest: Some("sha256:fix1".to_string()),
            negotiated_resources: vec![],
            primary_session_id: "sess-1".to_string(),
            observer_session_id: "sess-2".to_string(),
            total_steps: 1,
            passed_steps: 1,
            distinct_capabilities: vec!["task.create".to_string()],
            distinct_operations: vec!["create".to_string()],
            distinct_variants: vec!["normal".to_string()],
            reused_job_ids_detected: vec![],
            observations: vec![sample_obs(
                "s1",
                "normal",
                Some("job-1"),
                None,
                Some("idem-1"),
                "sha256:p1",
                Some("state://tasks/1"),
            )],
            auth: None,
        }
    }

    #[test]
    fn f1_manifest_verification_valid_and_fully_bound() {
        let manifest = sample_manifest();
        let ev = sample_evidence();
        assert!(ev.is_fully_bound());
        let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, Some(&["s1".into()]));
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");
    }

    #[test]
    fn f1_manifest_verification_catches_bindings_and_exploratory() {
        let manifest = sample_manifest();
        let mut ev = sample_evidence();
        ev.exploratory = true;
        ev.candidate_commit_sha = Some("stale".to_string());
        ev.executable_sha256 = None;
        ev.assessment_run_id = "other-run".to_string();
        ev.rubric_digest = "sha256:wrong".to_string();
        ev.scenario_suite_sha256 = "sha256:wrong".to_string();
        ev.fixture_digest = Some("sha256:wrong".to_string());
        ev.observer_session_id = ev.primary_session_id.clone();

        assert!(!ev.is_fully_bound());
        let errs = verify_scenario_evidence_against_manifest(
            &ev,
            &manifest,
            Some(&["s1".into(), "s2".into()]),
        );
        assert!(errs.iter().any(|e| e.contains("exploratory")));
        assert!(errs.iter().any(|e| e.contains("candidate_commit_sha")));
        assert!(errs.iter().any(|e| e.contains("executable_sha256")));
        assert!(errs.iter().any(|e| e.contains("assessment_run_id")));
        assert!(errs.iter().any(|e| e.contains("rubric_digest")));
        assert!(errs.iter().any(|e| e.contains("scenario_suite_sha256")));
        assert!(errs.iter().any(|e| e.contains("fixture_digest")));
        assert!(errs.iter().any(|e| e.contains("observer session")));
        assert!(
            errs.iter()
                .any(|e| e.contains("missing expected step 's2'"))
        );
    }

    #[test]
    fn f1_manifest_verification_catches_missing_commit_and_resource_mismatch() {
        let mut manifest = sample_manifest();
        manifest.negotiated_resources = vec![SessionResource {
            kind: "workspace".to_string(),
            id: "ws-a".to_string(),
        }];
        let mut ev = sample_evidence();
        ev.candidate_commit_sha = None;
        assert!(!ev.is_fully_bound());
        let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
        assert!(errs.iter().any(|e| e.contains("candidate_commit_sha")));
        assert!(errs.iter().any(|e| e.contains("negotiated_resources")));
    }

    #[test]
    fn f2_recompute_duplicate_job_ids_allows_valid_replay_and_rejects_forged() {
        let orig = sample_obs(
            "s1",
            "normal",
            Some("job-1"),
            None,
            Some("idem-abc"),
            "sha256:p1",
            Some("state://tasks/1"),
        );
        let valid_replay = sample_obs(
            "s2",
            "idempotency_replay",
            Some("job-1"),
            Some("s1"),
            Some("idem-abc"),
            "sha256:p1",
            Some("state://tasks/1"),
        );
        assert!(recompute_duplicate_job_ids(&[orig.clone(), valid_replay]).is_empty());

        // Forged replay: missing replay_of_step_id
        let forged_no_ref = sample_obs(
            "s2",
            "idempotency_replay",
            Some("job-1"),
            None,
            Some("idem-abc"),
            "sha256:p1",
            Some("state://tasks/1"),
        );
        assert_eq!(
            recompute_duplicate_job_ids(&[orig.clone(), forged_no_ref]),
            vec!["job-1"]
        );

        // Forged replay: wrong idempotency key
        let forged_key = sample_obs(
            "s2",
            "idempotency_replay",
            Some("job-1"),
            Some("s1"),
            Some("idem-other"),
            "sha256:p1",
            Some("state://tasks/1"),
        );
        assert_eq!(
            recompute_duplicate_job_ids(&[orig.clone(), forged_key]),
            vec!["job-1"]
        );

        // Forged replay: wrong params_sha256
        let forged_params = sample_obs(
            "s2",
            "idempotency_replay",
            Some("job-1"),
            Some("s1"),
            Some("idem-abc"),
            "sha256:p2",
            Some("state://tasks/1"),
        );
        assert_eq!(
            recompute_duplicate_job_ids(&[orig.clone(), forged_params]),
            vec!["job-1"]
        );

        // Forged replay: wrong target_uri
        let forged_target = sample_obs(
            "s2",
            "idempotency_replay",
            Some("job-1"),
            Some("s1"),
            Some("idem-abc"),
            "sha256:p1",
            Some("state://tasks/2"),
        );
        assert_eq!(
            recompute_duplicate_job_ids(&[orig.clone(), forged_target]),
            vec!["job-1"]
        );

        // Non-replay variant reusing job_id
        let non_replay_dup = sample_obs(
            "s2",
            "normal",
            Some("job-1"),
            Some("s1"),
            Some("idem-abc"),
            "sha256:p1",
            Some("state://tasks/1"),
        );
        assert_eq!(
            recompute_duplicate_job_ids(&[orig, non_replay_dup]),
            vec!["job-1"]
        );
    }

    #[test]
    fn f4_missing_baseline_and_missing_target_field_rejected() {
        let before = BTreeMap::new();
        let mut after = BTreeMap::new();
        after.insert("state://x".to_string(), (2, json!({ "other": 1 })));

        let not_eq = StatePredicate {
            uri: "state://x".to_string(),
            pointer: Some("/status".to_string()),
            op: "not_equals".to_string(),
            expected: json!("open"),
        };
        assert!(evaluate_predicate(&not_eq, &before, &after, true).is_err());

        let changed = StatePredicate {
            uri: "state://x".to_string(),
            pointer: Some("/status".to_string()),
            op: "changed_from_before".to_string(),
            expected: Value::Null,
        };
        assert!(evaluate_predicate(&changed, &before, &after, true).is_err());

        let rev_gt = StatePredicate {
            uri: "state://x".to_string(),
            pointer: None,
            op: "revision_gt".to_string(),
            expected: Value::Null,
        };
        assert!(evaluate_predicate(&rev_gt, &before, &after, true).is_err());

        // Even with baseline present, missing target field in after MUST NOT satisfy not_equals
        let mut before_present = BTreeMap::new();
        before_present.insert("state://x".to_string(), (1, json!({ "status": "open" })));
        assert!(evaluate_predicate(&not_eq, &before_present, &after, true).is_err());
    }

    #[test]
    fn f4_unchanged_from_before_never_returns_changed() {
        let mut before = BTreeMap::new();
        before.insert("state://x".to_string(), (1, json!({ "status": "open" })));
        let mut after = BTreeMap::new();
        after.insert("state://x".to_string(), (2, json!({ "status": "open" })));

        let unchanged = StatePredicate {
            uri: "state://x".to_string(),
            pointer: Some("/status".to_string()),
            op: "unchanged_from_before".to_string(),
            expected: Value::Null,
        };
        assert_eq!(
            evaluate_predicate(&unchanged, &before, &after, true),
            Ok(PredicateOutcome::Unchanged)
        );
    }

    #[test]
    fn f2_canonical_params_sha256_is_key_order_independent() {
        let a = json!({ "b": 2, "a": { "y": 1, "x": 2 } });
        let b = json!({ "a": { "x": 2, "y": 1 }, "b": 2 });
        assert_eq!(canonical_params_sha256(&a), canonical_params_sha256(&b));
    }
}
