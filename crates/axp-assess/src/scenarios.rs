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
    let mut seen_job_ids = BTreeSet::new();
    let mut reused_job_ids = Vec::new();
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
                if let Some(ref id) = jid
                    && step.variant != "idempotency_replay"
                    && !seen_job_ids.insert(id.clone())
                {
                    reused_job_ids.push(id.clone());
                }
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
        // BEFORE and AFTER snapshots and remain completely identical (revision + value).
        let mut unaffected_preserved = true;
        let mut unaffected_checked = 0usize;
        for u in &step.unaffected_state_uris {
            match (before.get(u), after.get(u)) {
                (Some(b), Some(a)) => {
                    unaffected_checked += 1;
                    if b != a {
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

        // Section F.4: read-only authority comes from the authoritative `axp.describe` contract
        // or explicit `dry_run: true`, NEVER from a caller-supplied `variant: "read_only"` label.
        let contract_is_ro = contract_read_only
            .get(&step.capability)
            .copied()
            .unwrap_or(false);
        let is_invariance_step = step.dry_run || contract_is_ro;

        // Evaluate bounded predicates against independent observer snapshots with semantic
        // mutation discrimination: predicates already satisfied BEFORE a mutating step cannot
        // prove a fresh mutation (`already_satisfied`), and `revision_gt` alone cannot prove a
        // semantic domain mutation without a value predicate.
        let mut predicates_ok = true;
        let mut predicates_evaluated = 0usize;
        let mut any_already_satisfied = false;
        let mut any_semantic_changed = false;
        let mut any_unchanged = false;
        for pred in &step.predicates {
            predicates_evaluated += 1;
            match evaluate_predicate(pred, &before, &after, !is_invariance_step) {
                Ok(PredicateOutcome::Changed) => {
                    if pred.op != "revision_gt" {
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

        let job_not_reused = job_id
            .as_ref()
            .is_none_or(|id| !reused_job_ids.contains(id));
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

        if passed {
            distinct_caps.insert(step.capability.clone());
            distinct_ops.insert(op_name.clone());
            distinct_variants.insert(step.variant.clone());
        }

        observations.push(StepObservation {
            step_id: step.id.clone(),
            capability: step.capability.clone(),
            operation: op_name,
            variant: step.variant.clone(),
            params_sha256,
            job_id,
            terminal_status,
            error_code,
            passed,
            postcondition_verified,
            unaffected_preserved,
            predicates_evaluated,
            unaffected_checked,
            independent_mutation_verified,
            mutation_outcome,
            detail,
        });
    }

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
            let before_ok = before_target != Some(&pred.expected);
            if after_target != Some(&pred.expected) {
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
            let before_rev = before_entry.map_or(0, |(r, _)| *r);
            if *after_rev > before_rev {
                Ok(PredicateOutcome::Changed)
            } else {
                Err(format!(
                    "{} revision did not advance (before={before_rev}, after={after_rev})",
                    pred.uri
                ))
            }
        }
        "changed_from_before" => {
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
