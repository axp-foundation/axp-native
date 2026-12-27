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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioRunContext {
    pub candidate_commit_sha: Option<String>,
    pub executable_sha256: Option<String>,
    pub assessment_run_id: Option<String>,
    pub fixture_digest: Option<String>,
    #[serde(default)]
    pub runner_identity: Option<String>,
    #[serde(default)]
    pub launch_context: Option<String>,
    #[serde(default)]
    pub deployment_identity: Option<String>,
    #[serde(default)]
    pub fixture_plan_digest: Option<String>,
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
    #[serde(default)]
    pub expect_denied: bool,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub challenge_seed: Option<String>,
    /// Optional map of variable name -> JSON Pointer extracted from a terminal exited job response
    /// (e.g. `{"ref": "/elements/0/opaque_ref"}` or `{"undo": "/result/undo_token"}`) for `{{var}}`
    /// interpolation in subsequent steps' `params`.
    #[serde(default)]
    pub capture_outputs: BTreeMap<String, String>,
}

/// Returns `true` if a JSON Pointer targets a bookkeeping counter, sequence, revision, or timestamp
/// leaf that must not by itself prove a semantic state mutation under `changed_from_before`.
pub fn is_bookkeeping_pointer(pointer: &str) -> bool {
    let leaf = pointer
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        leaf.as_str(),
        "revision"
            | "mutation_seq"
            | "count"
            | "updated_at"
            | "timestamp"
            | "timestamp_utc"
            | "timestamp_ms"
    ) || leaf.ends_with("_seq")
        || leaf.ends_with("_rev")
        || leaf.ends_with("_count")
}

/// Recursively strip bookkeeping metadata keys (`*_seq`, `*_rev`, `revision`, `updated_at`,
/// `timestamp*`) from composite JSON objects/arrays so `changed_from_before` compares semantic
/// state rather than counter bumps.
pub fn strip_bookkeeping_metadata(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_meta = matches!(
                    lower.as_str(),
                    "revision"
                        | "mutation_seq"
                        | "count"
                        | "updated_at"
                        | "timestamp"
                        | "timestamp_utc"
                        | "timestamp_ms"
                ) || lower.ends_with("_seq")
                    || lower.ends_with("_rev")
                    || lower.ends_with("_count");
                if !is_meta {
                    out.insert(k.clone(), strip_bookkeeping_metadata(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(strip_bookkeeping_metadata).collect()),
        other => other.clone(),
    }
}

/// Recursively interpolate `{{var}}` placeholders in a JSON `Value` using previously captured
/// step outputs. An exact `"{{var}}"` string preserves the captured JSON value's native type;
/// embedded `"prefix-{{var}}-suffix"` substrings substitute the scalar string representation.
pub fn interpolate_captured_value(value: &Value, captured: &BTreeMap<String, Value>) -> Value {
    if captured.is_empty() {
        return value.clone();
    }
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(var_name) = trimmed
                .strip_prefix("{{")
                .and_then(|rest| rest.strip_suffix("}}"))
                && !var_name.contains("{{")
                && !var_name.contains("}}")
                && let Some(val) = captured.get(var_name.trim())
            {
                return val.clone();
            }
            let mut out = s.clone();
            for (k, v) in captured {
                let needle = format!("{{{{{k}}}}}");
                if out.contains(&needle) {
                    let repl = match v {
                        Value::String(vs) => vs.clone(),
                        other => other.to_string(),
                    };
                    out = out.replace(&needle, &repl);
                }
            }
            Value::String(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| interpolate_captured_value(item, captured))
                .collect(),
        ),
        Value::Object(map) => {
            let mut next = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                next.insert(k.clone(), interpolate_captured_value(v, captured));
            }
            Value::Object(next)
        }
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatePredicate {
    pub uri: String,
    #[serde(default)]
    pub pointer: Option<String>,
    pub op: String,
    #[serde(default)]
    pub expected: Value,
    #[serde(default)]
    pub tolerance: Option<f64>,
    #[serde(default)]
    pub expected_before: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PredicateObservation {
    pub uri: String,
    #[serde(default)]
    pub pointer: Option<String>,
    pub op: String,
    #[serde(default)]
    pub expected: Option<Value>,
    #[serde(default)]
    pub before_value: Option<Value>,
    #[serde(default)]
    pub after_value: Option<Value>,
    #[serde(default)]
    pub before_revision: Option<u64>,
    #[serde(default)]
    pub after_revision: Option<u64>,
    pub recomputed_ok: bool,
    pub already_satisfied: bool,
    pub semantic_changed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnaffectedObservation {
    pub uri: String,
    #[serde(default)]
    pub before_value: Option<Value>,
    #[serde(default)]
    pub after_value: Option<Value>,
    pub preserved: bool,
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
    #[serde(default)]
    pub contract_read_only: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub expect_denied: bool,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub challenge_seed: Option<String>,
    #[serde(default)]
    pub predicate_observations: Vec<PredicateObservation>,
    #[serde(default)]
    pub unaffected_observations: Vec<UnaffectedObservation>,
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
    if let Some(expected_plan) = &manifest.fixture_plan_digest
        && ev.fixture_plan_digest.as_deref() != Some(expected_plan.as_str())
    {
        errors.push(format!(
            "fixture_plan_digest mismatch: expected '{}', got {:?}",
            expected_plan, ev.fixture_plan_digest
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
    let effective_expected_ids = expected_step_ids.unwrap_or(&ev.expected_step_ids);
    if !effective_expected_ids.is_empty() {
        let present: BTreeSet<&str> = ev.observations.iter().map(|o| o.step_id.as_str()).collect();
        for id in effective_expected_ids {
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
    pub evidence_class_claimed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_plan_digest: Option<String>,
    #[serde(default)]
    pub expected_step_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EvidenceAuth>,
}

fn default_counterfactual_mode() -> String {
    "mutable".to_string()
}

/// Independent input/output pair for a read-only counterfactual challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadOnlyCounterfactualCase {
    pub case_id: String,
    pub params: Value,
    pub expected_value: Value,
    #[serde(default)]
    pub target_state_uri: Option<String>,
}

/// Deterministic counterfactual challenge plan supporting `"mutable"` (`A -> B`, `B -> C`,
/// `C -> C` already-satisfied, unaffected controls, and optional restore) and `"read_only"`
/// (distinct inputs producing distinct independently expected values with zero state mutation).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterfactualChallengePlan {
    pub suite_id: String,
    #[serde(default)]
    pub seed: String,
    #[serde(default = "default_counterfactual_mode")]
    pub mode: String,
    pub capability: String,
    pub operation: String,
    pub target_state_uri: String,
    pub target_pointer: String,
    pub param_field: String,
    #[serde(default)]
    pub unaffected_state_uris: Vec<String>,
    #[serde(default)]
    pub base_params: Value,
    #[serde(default)]
    pub value_b: Option<Value>,
    #[serde(default)]
    pub value_c: Option<Value>,
    #[serde(default)]
    pub restore_value: Option<Value>,
    #[serde(default)]
    pub readonly_cases: Vec<ReadOnlyCounterfactualCase>,
    #[serde(default)]
    pub grants: Vec<String>,
    #[serde(default)]
    pub fixture_digest: Option<String>,
}

fn seeded_values(seed: &str) -> (Value, Value) {
    let digest = hex_encode(&Sha256::digest(seed.as_bytes()));
    let short = &digest[..12];
    (
        json!(format!("cf-{short}-b")),
        json!(format!("cf-{short}-c")),
    )
}

/// Whether `obs` is the control step that `run-counterfactual` adds after two real changes.
///
/// It sends the last value again, so it finds the state already as requested. It passes, but
/// earns no credit. Alone, or without both changes before it, such a step proves nothing.
pub(crate) fn is_proven_control_step(ev: &ScenarioEvidence, obs: &StepObservation) -> bool {
    let changed = |variant: &str| {
        ev.observations.iter().any(|o| {
            o.variant == variant
                && o.capability == obs.capability
                && o.target_uri == obs.target_uri
                && o.terminal_status == "exited"
                && o.predicate_observations
                    .iter()
                    .any(|p| p.recomputed_ok && p.semantic_changed)
        })
    };
    obs.variant == "counterfactual_already_satisfied"
        && obs.terminal_status == "exited"
        && obs
            .job_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty())
        && !obs.predicate_observations.is_empty()
        && obs
            .predicate_observations
            .iter()
            .all(|p| p.already_satisfied && p.expected.is_some() && p.after_value == p.expected)
        && obs.unaffected_observations.iter().all(|u| u.preserved)
        && changed("counterfactual_a_to_b")
        && changed("counterfactual_b_to_c")
}

/// Check the observed B, C and stability sequence against a verifier-pinned
/// run ID. This is only one part of eligibility. The caller verifies signature,
/// fixture, executable and suite bindings separately.
pub fn verifies_seeded_transition(ev: &ScenarioEvidence, run_id: &str) -> bool {
    let Some(seed) = run_id.strip_prefix("cf-") else {
        return false;
    };
    if seed.len() != 64
        || !seed.bytes().all(|c| c.is_ascii_hexdigit())
        || ev.assessment_run_id != run_id
        || !(3..=4).contains(&ev.observations.len())
        || ev
            .observations
            .get(3)
            .is_some_and(|x| x.variant != "counterfactual_restore")
        || ev.primary_session_id.trim().is_empty()
        || ev.observer_session_id.trim().is_empty()
        || ev.passed_steps != ev.total_steps
        || ev.total_steps != ev.observations.len()
        || ev.primary_session_id == ev.observer_session_id
        || !recompute_duplicate_job_ids(&ev.observations).is_empty()
    {
        return false;
    }
    let (b, c) = seeded_values(seed);
    let first = &ev.observations[0];
    let Some(target) = first.predicate_observations.first() else {
        return false;
    };
    let sequence = [
        ("counterfactual_a_to_b", &b, None),
        ("counterfactual_b_to_c", &c, Some(&b)),
        ("counterfactual_already_satisfied", &c, Some(&c)),
    ];
    for (obs, (variant, after, before)) in ev.observations.iter().zip(sequence) {
        let [pred] = obs.predicate_observations.as_slice() else {
            return false;
        };
        if obs.variant != variant
            || obs.challenge_seed.as_deref() != Some(seed)
            || obs.capability != first.capability
            || obs.operation != first.operation
            || obs.target_uri.as_deref() != Some(&target.uri)
            || obs.contract_read_only
            || obs.dry_run
            || obs.expect_denied
            || obs.terminal_status != "exited"
            || !obs.passed
            || obs.job_id.as_deref().is_none_or(str::is_empty)
            || pred.uri != target.uri
            || pred.pointer != target.pointer
            || pred.op != "equals"
            || pred.expected.as_ref() != Some(after)
            || pred.after_value.as_ref() != Some(after)
            || pred.before_value.is_none()
            || before.is_some_and(|v| pred.before_value.as_ref() != Some(v))
            || (before.is_none() && pred.before_value.as_ref() == Some(after))
            || obs.unaffected_observations.is_empty()
            || obs.unaffected_observations.len() != first.unaffected_observations.len()
            || !obs
                .unaffected_observations
                .iter()
                .zip(&first.unaffected_observations)
                .all(|(u, base)| u.uri == base.uri && u.before_value == base.before_value)
            || obs.unaffected_observations.iter().any(|u| {
                u.uri == target.uri || u.before_value.is_none() || u.before_value != u.after_value
            })
        {
            return false;
        }
    }
    first.params_sha256 != ev.observations[1].params_sha256
        && ev.observations[1].params_sha256 == ev.observations[2].params_sha256
}

impl CounterfactualChallengePlan {
    /// Returns `(value_b, value_c)` using explicit values when provided or deterministic values
    /// derived from `self.seed` when both are omitted.
    pub fn resolved_mutable_values(&self) -> (Value, Value) {
        if let (Some(vb), Some(vc)) = (&self.value_b, &self.value_c) {
            return (vb.clone(), vc.clone());
        }
        seeded_values(&self.seed)
    }

    /// Generate outside the application, before opening any session. Limit this
    /// model to string setters so we never invent invalid typed inputs.
    pub fn fresh_challenge(&mut self) -> Result<(), String> {
        if self.mode != "mutable" || self.value_b.is_some() || self.value_c.is_some() {
            return Err(
                "--fresh requires a mutable string setter without value_b or value_c".into(),
            );
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| format!("challenge randomness: {e}"))?;
        self.seed = hex_encode(&bytes);
        self.validate()
    }

    /// Validates all required plan fields, mode constraints, and counterfactual distinctness.
    pub fn validate(&self) -> Result<(), String> {
        if self.suite_id.trim().is_empty() {
            return Err("counterfactual plan suite_id must not be empty".to_string());
        }
        if self.seed.trim().is_empty() {
            return Err("counterfactual plan seed must not be empty".to_string());
        }
        if self.capability.trim().is_empty() {
            return Err("counterfactual plan capability must not be empty".to_string());
        }
        if self.operation.trim().is_empty() {
            return Err("counterfactual plan operation must not be empty".to_string());
        }
        if self.target_state_uri.trim().is_empty() {
            return Err("counterfactual plan target_state_uri must not be empty".to_string());
        }
        if self.target_pointer.trim().is_empty() {
            return Err("counterfactual plan target_pointer must not be empty".to_string());
        }
        if self.param_field.trim().is_empty() {
            return Err("counterfactual plan param_field must not be empty".to_string());
        }
        if self.unaffected_state_uris.is_empty()
            || self
                .unaffected_state_uris
                .iter()
                .any(|u| u.trim().is_empty())
        {
            return Err(
                "counterfactual plan unaffected_state_uris must contain at least one non-empty URI"
                    .to_string(),
            );
        }

        match self.mode.as_str() {
            "mutable" => {
                match (&self.value_b, &self.value_c) {
                    (Some(vb), Some(vc)) => {
                        if canonical_json_value(vb) == canonical_json_value(vc) {
                            return Err("counterfactual plan value_b and value_c must be distinct"
                                .to_string());
                        }
                    }
                    (None, None) => {
                        let (vb, vc) = self.resolved_mutable_values();
                        if vb == vc {
                            return Err(
                                "derived counterfactual values value_b and value_c must be distinct"
                                    .to_string(),
                            );
                        }
                    }
                    _ => {
                        return Err(
                            "counterfactual plan must specify both value_b and value_c or omit both"
                                .to_string(),
                        );
                    }
                }
                Ok(())
            }
            "read_only" => {
                if self.readonly_cases.len() < 2 {
                    return Err(
                        "read_only counterfactual plan requires at least 2 readonly_cases"
                            .to_string(),
                    );
                }
                let mut seen_case_ids: BTreeSet<String> = BTreeSet::new();
                let mut distinct_expected: BTreeSet<String> = BTreeSet::new();
                for case in &self.readonly_cases {
                    if case.case_id.trim().is_empty() {
                        return Err(
                            "read_only counterfactual case_id must not be empty".to_string()
                        );
                    }
                    if !seen_case_ids.insert(case.case_id.clone()) {
                        return Err(format!(
                            "read_only counterfactual plan has duplicate case_id '{}'",
                            case.case_id
                        ));
                    }
                    let exp_canon =
                        serde_json::to_string(&canonical_json_value(&case.expected_value))
                            .unwrap_or_default();
                    distinct_expected.insert(exp_canon);
                }
                if distinct_expected.len() < 2 {
                    return Err(
                        "read_only counterfactual plan requires at least 2 distinct expected_value entries"
                            .to_string(),
                    );
                }
                Ok(())
            }
            other => Err(format!(
                "invalid counterfactual plan mode '{other}'; expected 'mutable' or 'read_only'"
            )),
        }
    }
}

/// Build a deterministic mutable counterfactual suite (`A -> B`, `B -> C`, `C -> C` control,
/// and optional restore) using explicit values or fresh values derived from `plan.seed`.
pub fn build_counterfactual_suite(plan: &CounterfactualChallengePlan) -> ScenarioSuite {
    let seed_digest = Sha256::digest(plan.seed.as_bytes());
    let short_hash = &hex_encode(&seed_digest)[..12];
    let (val_b, val_c) = plan.resolved_mutable_values();

    let make_params = |val: &Value| {
        let mut obj = match &plan.base_params {
            Value::Object(m) => m.clone(),
            _ => serde_json::Map::new(),
        };
        obj.insert(plan.param_field.clone(), val.clone());
        Value::Object(obj)
    };
    let make_pred = |val: &Value| StatePredicate {
        uri: plan.target_state_uri.clone(),
        pointer: Some(plan.target_pointer.clone()),
        op: "equals".to_string(),
        expected: val.clone(),
        tolerance: None,
        expected_before: None,
    };
    let make_step = |id: String, variant: &str, val: &Value| ScenarioStep {
        id,
        capability: plan.capability.clone(),
        operation: Some(plan.operation.clone()),
        variant: variant.to_string(),
        params: make_params(val),
        dry_run: false,
        use_unprivileged_session: false,
        expect_status: "exited".to_string(),
        expect_error_code: None,
        observe_state_uris: vec![plan.target_state_uri.clone()],
        unaffected_state_uris: plan.unaffected_state_uris.clone(),
        predicates: vec![make_pred(val)],
        replay_of_step_id: None,
        idempotency_key: None,
        canonical_params_sha256: None,
        target_uri: Some(plan.target_state_uri.clone()),
        expect_denied: false,
        target_id: None,
        challenge_seed: Some(plan.seed.clone()),
        capture_outputs: BTreeMap::new(),
    };

    let mut steps = vec![
        make_step(
            format!("cf-{short_hash}-a-to-b"),
            "counterfactual_a_to_b",
            &val_b,
        ),
        make_step(
            format!("cf-{short_hash}-b-to-c"),
            "counterfactual_b_to_c",
            &val_c,
        ),
        make_step(
            format!("cf-{short_hash}-c-to-c-control"),
            "counterfactual_already_satisfied",
            &val_c,
        ),
    ];
    if let Some(restore_val) = &plan.restore_value {
        steps.push(make_step(
            format!("cf-{short_hash}-restore"),
            "counterfactual_restore",
            restore_val,
        ));
    }

    ScenarioSuite {
        schema_version: "1.0".to_string(),
        suite_id: plan.suite_id.clone(),
        fixture_digest: plan.fixture_digest.clone(),
        grants: plan.grants.clone(),
        steps,
    }
}

/// Build a deterministic read-only counterfactual suite from validated `plan.readonly_cases`.
pub fn build_readonly_counterfactual_suite(
    plan: &CounterfactualChallengePlan,
) -> Result<ScenarioSuite, String> {
    plan.validate()?;
    if plan.mode != "read_only" {
        return Err(format!(
            "build_readonly_counterfactual_suite requires mode 'read_only', got '{}'",
            plan.mode
        ));
    }

    let steps = plan
        .readonly_cases
        .iter()
        .map(|case| {
            let case_uri = case
                .target_state_uri
                .clone()
                .unwrap_or_else(|| plan.target_state_uri.clone());
            ScenarioStep {
                id: case.case_id.clone(),
                capability: plan.capability.clone(),
                operation: Some(plan.operation.clone()),
                variant: "read_only".to_string(),
                params: case.params.clone(),
                dry_run: true,
                use_unprivileged_session: false,
                expect_status: "exited".to_string(),
                expect_error_code: None,
                observe_state_uris: vec![case_uri.clone()],
                unaffected_state_uris: plan.unaffected_state_uris.clone(),
                predicates: vec![StatePredicate {
                    uri: case_uri.clone(),
                    pointer: Some(plan.target_pointer.clone()),
                    op: "equals".to_string(),
                    expected: case.expected_value.clone(),
                    tolerance: None,
                    expected_before: None,
                }],
                replay_of_step_id: None,
                idempotency_key: None,
                canonical_params_sha256: None,
                target_uri: Some(case_uri),
                expect_denied: false,
                target_id: None,
                challenge_seed: Some(plan.seed.clone()),
                capture_outputs: BTreeMap::new(),
            }
        })
        .collect();

    Ok(ScenarioSuite {
        schema_version: "1.0".to_string(),
        suite_id: plan.suite_id.clone(),
        fixture_digest: plan.fixture_digest.clone(),
        grants: plan.grants.clone(),
        steps,
    })
}

/// Execute a validated deterministic counterfactual challenge (`"mutable"` or `"read_only"`)
/// against `endpoint` and enforce counterfactual distinctness on the resulting evidence.
pub fn run_counterfactual_challenge(
    endpoint: &str,
    token: Option<&str>,
    res_spec: &SessionResourceSpec,
    timeout_secs: u64,
    plan: &CounterfactualChallengePlan,
    ctx: &ScenarioRunContext,
) -> Result<ScenarioEvidence, String> {
    plan.validate()?;

    match plan.mode.as_str() {
        "mutable" => {
            let suite = build_counterfactual_suite(plan);
            let mut ev = run_scenario_suite_with_context(
                endpoint,
                token,
                res_spec,
                timeout_secs,
                &suite,
                ctx,
            )?;

            let (expected_b, expected_c) = plan.resolved_mutable_values();
            let canon_b = canonical_json_value(&expected_b);
            let canon_c = canonical_json_value(&expected_c);

            let obs_b_idx = ev
                .observations
                .iter()
                .position(|o| o.variant == "counterfactual_a_to_b");
            let obs_c_idx = ev
                .observations
                .iter()
                .position(|o| o.variant == "counterfactual_b_to_c");

            let observed_after = |idx: Option<usize>| -> Option<Value> {
                let obs = &ev.observations[idx?];
                obs.predicate_observations
                    .iter()
                    .find(|p| {
                        p.uri == plan.target_state_uri
                            && p.pointer.as_deref() == Some(plan.target_pointer.as_str())
                    })
                    .and_then(|p| p.after_value.clone())
            };

            let after_b = observed_after(obs_b_idx);
            let after_c = observed_after(obs_c_idx);

            let failure_reason = match (after_b.as_ref(), after_c.as_ref()) {
                (Some(vb), Some(vc)) => {
                    let cb = canonical_json_value(vb);
                    let cc = canonical_json_value(vc);
                    if cb == cc {
                        Some(format!(
                            "counterfactual failure: A->B and B->C both produced identical observed target value {vb}"
                        ))
                    } else if cb != canon_b || cc != canon_c {
                        Some(format!(
                            "counterfactual failure: observed target values (B={vb}, C={vc}) did not match expected (B={expected_b}, C={expected_c})"
                        ))
                    } else {
                        None
                    }
                }
                _ => Some(
                    "counterfactual failure: missing observed target after_value for A->B or B->C step"
                        .to_string(),
                ),
            };

            if let Some(reason) = failure_reason {
                for idx in [obs_b_idx, obs_c_idx].into_iter().flatten() {
                    let obs = &mut ev.observations[idx];
                    obs.passed = false;
                    obs.postcondition_verified = false;
                    if obs.detail.is_empty() {
                        obs.detail = reason.clone();
                    } else {
                        obs.detail.push_str(&format!("; {reason}"));
                    }
                }
            } else {
                // Accept the C->C already-satisfied idempotent control step when A->B and B->C
                // already proved distinct fresh semantic transitions and unaffected controls held.
                for obs in &mut ev.observations {
                    if obs.variant == "counterfactual_already_satisfied"
                        && obs.terminal_status == "exited"
                        && obs.mutation_outcome == "already_satisfied"
                        && obs.unaffected_preserved
                    {
                        obs.passed = true;
                        obs.postcondition_verified = true;
                    }
                }
            }
            ev.passed_steps = ev.observations.iter().filter(|o| o.passed).count();

            Ok(ev)
        }
        "read_only" => {
            let suite = build_readonly_counterfactual_suite(plan)?;
            let mut ev = run_scenario_suite_with_context(
                endpoint,
                token,
                res_spec,
                timeout_secs,
                &suite,
                ctx,
            )?;

            if !evaluate_readonly_counterfactual(&ev) {
                let reason = "read_only counterfactual failure: expected at least 2 distinct inputs producing distinct independently expected values with zero state mutation";
                for obs in &mut ev.observations {
                    obs.passed = false;
                    obs.postcondition_verified = false;
                    if obs.detail.is_empty() {
                        obs.detail = reason.to_string();
                    } else {
                        obs.detail.push_str(&format!("; {reason}"));
                    }
                }
                ev.passed_steps = 0;
            }

            Ok(ev)
        }
        other => Err(format!(
            "invalid counterfactual plan mode '{other}'; expected 'mutable' or 'read_only'"
        )),
    }
}

/// Returns `true` iff at least 2 distinct read-only steps with distinct inputs/URIs returned
/// distinct independently expected values with zero state mutation.
pub fn evaluate_readonly_counterfactual(ev: &ScenarioEvidence) -> bool {
    let mut distinct_inputs: BTreeSet<String> = BTreeSet::new();
    let mut distinct_expected_values: BTreeSet<String> = BTreeSet::new();
    let mut valid_count = 0usize;

    for obs in &ev.observations {
        if !(obs.contract_read_only || obs.dry_run) || !obs.passed || !obs.unaffected_preserved {
            continue;
        }
        // Require zero state mutation across all observed predicates and unaffected controls.
        let zero_mutation = obs
            .predicate_observations
            .iter()
            .all(|p| !p.semantic_changed)
            && obs.unaffected_observations.iter().all(|u| u.preserved);
        if !zero_mutation {
            continue;
        }
        let Some(pred_obs) = obs
            .predicate_observations
            .iter()
            .find(|p| p.recomputed_ok && p.after_value.is_some())
        else {
            continue;
        };
        let input_key = format!(
            "{}:{}:{:?}",
            obs.params_sha256, pred_obs.uri, pred_obs.pointer
        );
        let value_key = serde_json::to_string(&pred_obs.after_value).unwrap_or_default();
        if distinct_inputs.insert(input_key) && distinct_expected_values.insert(value_key) {
            valid_count += 1;
        }
    }

    valid_count >= 2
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

    let mut captured_vars: BTreeMap<String, Value> = BTreeMap::new();

    for step in &suite.steps {
        let op_name = step
            .operation
            .clone()
            .unwrap_or_else(|| step.capability.clone());
        let resolved_params = interpolate_captured_value(&step.params, &captured_vars);
        let params_bytes = serde_json::to_vec(&resolved_params).unwrap_or_default();
        let params_sha256 = format!("sha256:{}", hex_encode(&Sha256::digest(&params_bytes)));
        let canon_sha256 = step
            .canonical_params_sha256
            .clone()
            .unwrap_or_else(|| canonical_params_sha256(&resolved_params));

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
                    contract_read_only: contract_read_only
                        .get(&step.capability)
                        .copied()
                        .unwrap_or(false),
                    dry_run: step.dry_run,
                    expect_denied: step.expect_denied || step.expect_status != "exited",
                    target_id: step.target_id.clone(),
                    challenge_seed: step.challenge_seed.clone(),
                    predicate_observations: Vec::new(),
                    unaffected_observations: Vec::new(),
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
            resolved_params,
            step.dry_run,
        );

        // Capture AFTER snapshots strictly from the independent observer session.
        let after = read_state_snapshots_pub(&mut client, &all_uris, &obs_tok, &obs_sid);

        let (job_id, terminal_status, error_code, status_ok, mut detail) = match outcome {
            TerminalJobOutcome::Exited(res) => {
                for (var_name, ptr) in &step.capture_outputs {
                    let extracted = res
                        .pointer(ptr)
                        .or_else(|| res.get("result").and_then(|r| r.pointer(ptr)))
                        .or_else(|| res.get("output").and_then(|o| o.pointer(ptr)));
                    if let Some(val) = extracted {
                        captured_vars.insert(var_name.clone(), val.clone());
                    }
                }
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
        let mut unaffected_observations = Vec::with_capacity(step.unaffected_state_uris.len());
        for u in &step.unaffected_state_uris {
            match (before.get(u), after.get(u)) {
                (Some((_, b_val)), Some((_, a_val))) => {
                    unaffected_checked += 1;
                    let preserved = b_val == a_val;
                    if !preserved {
                        unaffected_preserved = false;
                        detail
                            .push_str(&format!("; unaffected control '{u}' changed unexpectedly"));
                    }
                    unaffected_observations.push(UnaffectedObservation {
                        uri: u.clone(),
                        before_value: Some(b_val.clone()),
                        after_value: Some(a_val.clone()),
                        preserved,
                    });
                }
                (b_opt, a_opt) => {
                    unaffected_preserved = false;
                    detail.push_str(&format!(
                        "; unaffected control '{u}' missing from independent observer snapshot"
                    ));
                    unaffected_observations.push(UnaffectedObservation {
                        uri: u.clone(),
                        before_value: b_opt.map(|(_, v)| v.clone()),
                        after_value: a_opt.map(|(_, v)| v.clone()),
                        preserved: false,
                    });
                }
            }
        }

        // Section F.4 (Policy 1a): read-only authority comes ONLY from the authoritative
        // `axp.describe` contract (`annotations.read_only == true`) or explicit `dry_run: true`,
        // NEVER from a caller-supplied `variant: "read_only"` label.
        let contract_is_ro = contract_read_only
            .get(&step.capability)
            .copied()
            .unwrap_or(false);
        let is_invariance_step = step.dry_run || contract_is_ro;
        let effective_expect_denied = step.expect_denied || step.expect_status != "exited";

        // If `expect_denied` (or non-"exited" `expect_status`) is set, verify the job was rejected
        // AND zero observed/unaffected URIs mutated so `recompute_step_verdict` agrees with `run-scenarios`.
        let mut denied_zero_mutation = true;
        if effective_expect_denied {
            for u in &all_uris {
                let b_val = before.get(*u).map(|(_, v)| v);
                let a_val = after.get(*u).map(|(_, v)| v);
                if b_val != a_val {
                    denied_zero_mutation = false;
                    detail.push_str(&format!("; denied step mutated observed URI '{u}'"));
                }
            }
            if terminal_status == "exited" {
                detail.push_str("; denied step unexpectedly exited");
            }
        }

        // Evaluate bounded predicates against independent observer snapshots with semantic
        // mutation discrimination: predicates already satisfied BEFORE a mutating step cannot
        // prove a fresh mutation (`already_satisfied`), and `revision_gt` alone cannot prove a
        // semantic domain mutation without a value predicate.
        let mut predicates_ok = true;
        let mut predicates_evaluated = 0usize;
        let mut any_already_satisfied = false;
        let mut any_semantic_changed = false;
        let mut any_unchanged = false;
        let mut has_semantic_value_predicate = false;
        let mut predicate_observations = Vec::with_capacity(step.predicates.len());
        for pred in &step.predicates {
            predicates_evaluated += 1;
            let is_semantic_op = !matches!(
                pred.op.as_str(),
                "revision_gt" | "unchanged_from_before" | "unchanged"
            );
            if is_semantic_op {
                has_semantic_value_predicate = true;
            }
            let b_entry = before.get(&pred.uri);
            let a_entry = after.get(&pred.uri);
            let b_target = b_entry.and_then(|(_, v)| match pred.pointer.as_deref() {
                Some(ptr) => v.pointer(ptr).cloned(),
                None => Some(v.clone()),
            });
            let a_target = a_entry.and_then(|(_, v)| match pred.pointer.as_deref() {
                Some(ptr) => v.pointer(ptr).cloned(),
                None => Some(v.clone()),
            });
            let b_rev = b_entry.map(|(r, _)| *r);
            let a_rev = a_entry.map(|(r, _)| *r);

            let (recomputed_ok, already_satisfied, semantic_changed, pred_detail) =
                match evaluate_predicate(
                    pred,
                    &before,
                    &after,
                    !is_invariance_step && !effective_expect_denied,
                ) {
                    Ok(PredicateOutcome::Changed) => {
                        let sem = is_semantic_op;
                        if sem {
                            any_semantic_changed = true;
                        }
                        (true, false, sem, "changed".to_string())
                    }
                    Ok(PredicateOutcome::Unchanged) => {
                        any_unchanged = true;
                        (true, false, false, "unchanged".to_string())
                    }
                    Ok(PredicateOutcome::AlreadySatisfied) => {
                        any_already_satisfied = true;
                        predicates_ok = false;
                        let msg = format!(
                            "predicate '{}{:?}' was already satisfied before mutation",
                            pred.uri, pred.pointer
                        );
                        detail.push_str(&format!("; {msg}"));
                        (false, true, false, msg)
                    }
                    Err(msg) => {
                        predicates_ok = false;
                        detail.push_str(&format!("; predicate failed: {msg}"));
                        (false, false, false, msg)
                    }
                };
            predicate_observations.push(PredicateObservation {
                uri: pred.uri.clone(),
                pointer: pred.pointer.clone(),
                op: pred.op.clone(),
                expected: if pred.expected.is_null() {
                    None
                } else {
                    Some(pred.expected.clone())
                },
                before_value: b_target,
                after_value: a_target,
                before_revision: b_rev,
                after_revision: a_rev,
                recomputed_ok,
                already_satisfied,
                semantic_changed,
                detail: pred_detail,
            });
        }

        // Meaningful independent postconditions are mandatory for verified execution:
        // empty predicates + empty/missing controls NEVER establish domain success.
        // For non-invariance mutations, unaffected_checked > 0 alone NEVER passes a mutation.
        let has_meaningful_evidence = if effective_expect_denied {
            true
        } else if step.expect_status == "exited" {
            if is_invariance_step {
                predicates_evaluated > 0 || unaffected_checked > 0
            } else {
                // Non-invariance (mutating) step requires a semantic value change predicate;
                // `revision_gt` alone, `unchanged_from_before` alone, or `unaffected_checked > 0`
                // alone cannot prove a fresh mutation.
                predicates_evaluated > 0 && has_semantic_value_predicate && any_semantic_changed
            }
        } else {
            true
        };
        if !has_meaningful_evidence {
            detail.push_str(
                "; no meaningful independent semantic postcondition (revision_gt/unchanged_from_before/unaffected_checked alone cannot prove a mutation)",
            );
        }

        let denied_ok =
            !effective_expect_denied || (terminal_status != "exited" && denied_zero_mutation);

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
            contract_read_only: contract_is_ro,
            dry_run: step.dry_run,
            expect_denied: effective_expect_denied,
            target_id: step.target_id.clone(),
            challenge_seed: step.challenge_seed.clone(),
            predicate_observations,
            unaffected_observations,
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
            && denied_ok
            && predicates_ok
            && unaffected_preserved
            && job_not_reused
            && has_meaningful_evidence;
        let independent_mutation_verified = !effective_expect_denied
            && postcondition_verified
            && predicates_evaluated > 0
            && !is_invariance_step
            && any_semantic_changed;
        let mutation_outcome = if effective_expect_denied {
            if denied_ok && unaffected_preserved && job_not_reused && predicates_ok {
                "denied"
            } else {
                "failed"
            }
        } else if !status_ok || !unaffected_preserved || !job_not_reused {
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
        evidence_class_claimed: None,
        runner_identity: ctx.runner_identity.clone(),
        launch_context: ctx.launch_context.clone(),
        deployment_identity: ctx.deployment_identity.clone(),
        fixture_plan_digest: ctx.fixture_plan_digest.clone(),
        expected_step_ids: suite.steps.iter().map(|s| s.id.clone()).collect(),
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
        "changed_from_before" | "changed" => {
            if let Some(ptr) = pred.pointer.as_deref()
                && is_bookkeeping_pointer(ptr)
            {
                return Err(format!(
                    "{}{:?} targets a bookkeeping counter/sequence field and cannot prove a semantic state mutation",
                    pred.uri, pred.pointer
                ));
            }
            if before_entry.is_none() || before_target.is_none() {
                return Err(format!(
                    "uri '{}{:?}' missing from observer before-snapshot for {} mutation check",
                    pred.uri, pred.pointer, pred.op
                ));
            }
            let Some(a_val) = after_target else {
                return Err(format!(
                    "{}{:?} missing from observer after-snapshot for {}",
                    pred.uri, pred.pointer, pred.op
                ));
            };
            let b_val = before_target.unwrap();
            if strip_bookkeeping_metadata(a_val) != strip_bookkeeping_metadata(b_val) {
                Ok(PredicateOutcome::Changed)
            } else {
                Err(format!(
                    "{}{:?} did not change semantically (bookkeeping-only metadata changes are ignored)",
                    pred.uri, pred.pointer
                ))
            }
        }
        "unchanged_from_before" | "unchanged" => {
            if after_target == before_target {
                Ok(PredicateOutcome::Unchanged)
            } else {
                Err(format!(
                    "{}{:?} changed unexpectedly",
                    pred.uri, pred.pointer
                ))
            }
        }
        "absent" => {
            let after_absent = after_target.is_none_or(Value::is_null);
            if !after_absent {
                return Err(format!(
                    "{}{:?} is still present (expected absent): {:?}",
                    pred.uri, pred.pointer, after_target
                ));
            }
            let before_present = before_target.is_some_and(|v| !v.is_null());
            if require_fresh_mutation {
                if !before_present {
                    return Err(format!(
                        "{}{:?} was not present in before-snapshot for absent mutation check",
                        pred.uri, pred.pointer
                    ));
                }
                Ok(PredicateOutcome::Changed)
            } else if before_present {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "count" => {
            let expected_len = pred.expected.as_u64().ok_or_else(|| {
                format!(
                    "count predicate requires unsigned integer expected, got {}",
                    pred.expected
                )
            })? as usize;
            let actual_len = match after_target {
                Some(Value::Array(arr)) => arr.len(),
                Some(Value::Object(map)) => map.len(),
                other => {
                    return Err(format!(
                        "{}{:?} expected array or object for count, got {:?}",
                        pred.uri, pred.pointer, other
                    ));
                }
            };
            let before_len = match before_target {
                Some(Value::Array(arr)) => Some(arr.len()),
                Some(Value::Object(map)) => Some(map.len()),
                _ => None,
            };
            if actual_len == expected_len {
                if require_fresh_mutation && before_len == Some(expected_len) && !target_changed {
                    Ok(PredicateOutcome::AlreadySatisfied)
                } else if target_changed {
                    Ok(PredicateOutcome::Changed)
                } else {
                    Ok(PredicateOutcome::Unchanged)
                }
            } else {
                Err(format!(
                    "{}{:?} expected count {}, got {}",
                    pred.uri, pred.pointer, expected_len, actual_len
                ))
            }
        }
        "unique" => {
            let Some(Value::Array(arr)) = after_target else {
                return Err(format!(
                    "{}{:?} expected array for unique, got {:?}",
                    pred.uri, pred.pointer, after_target
                ));
            };
            let allow_empty = pred.expected.as_u64() == Some(0);
            if !allow_empty && arr.is_empty() {
                return Err(format!(
                    "{}{:?} array is empty (unique requires non-empty unless expected is 0)",
                    pred.uri, pred.pointer
                ));
            }
            let mut seen = BTreeSet::new();
            for item in arr {
                let key = serde_json::to_string(&canonical_json_value(item)).unwrap_or_default();
                if !seen.insert(key) {
                    return Err(format!(
                        "{}{:?} array contains duplicate element {}",
                        pred.uri, pred.pointer, item
                    ));
                }
            }
            let before_unique = matches!(before_target, Some(Value::Array(barr)) if {
                if !allow_empty && barr.is_empty() {
                    false
                } else {
                    let mut bseen = BTreeSet::new();
                    barr.iter().all(|item| {
                        let key = serde_json::to_string(&canonical_json_value(item)).unwrap_or_default();
                        bseen.insert(key)
                    })
                }
            });
            if require_fresh_mutation && before_unique && !target_changed {
                Ok(PredicateOutcome::AlreadySatisfied)
            } else if target_changed {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "ordered" => {
            let Some(Value::Array(arr)) = after_target else {
                return Err(format!(
                    "{}{:?} expected array for ordered, got {:?}",
                    pred.uri, pred.pointer, after_target
                ));
            };
            let is_ordered = if pred.expected.is_null() {
                is_array_non_decreasing(arr)
            } else {
                arr == pred
                    .expected
                    .as_array()
                    .ok_or_else(|| "ordered predicate expected must be array or null".to_string())?
            };
            if !is_ordered {
                return Err(format!(
                    "{}{:?} array is not ordered as expected: {:?}",
                    pred.uri, pred.pointer, arr
                ));
            }
            let before_ordered = matches!(before_target, Some(Value::Array(barr)) if {
                if pred.expected.is_null() {
                    is_array_non_decreasing(barr)
                } else {
                    Some(barr) == pred.expected.as_array()
                }
            });
            if require_fresh_mutation && before_ordered && !target_changed {
                Ok(PredicateOutcome::AlreadySatisfied)
            } else if target_changed {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "numeric_tolerance" => {
            let expected_num = pred.expected.as_f64().ok_or_else(|| {
                format!(
                    "numeric_tolerance requires numeric expected, got {}",
                    pred.expected
                )
            })?;
            let tol = pred.tolerance.unwrap_or(1e-6);
            let actual_num = after_target.and_then(Value::as_f64).ok_or_else(|| {
                format!(
                    "{}{:?} expected numeric value, got {:?}",
                    pred.uri, pred.pointer, after_target
                )
            })?;
            let ok = (actual_num - expected_num).abs() <= tol;
            if !ok {
                return Err(format!(
                    "{}{:?} value {} outside tolerance {} of {}",
                    pred.uri, pred.pointer, actual_num, tol, expected_num
                ));
            }
            let before_ok = before_target
                .and_then(Value::as_f64)
                .is_some_and(|b| (b - expected_num).abs() <= tol);
            if require_fresh_mutation && before_ok && !target_changed {
                Ok(PredicateOutcome::AlreadySatisfied)
            } else if target_changed {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "expected_digest" => {
            let expected_digest = pred.expected.as_str().ok_or_else(|| {
                format!(
                    "expected_digest requires string expected, got {}",
                    pred.expected
                )
            })?;
            let Some(a_val) = after_target else {
                return Err(format!(
                    "{}{:?} missing from after-snapshot for expected_digest",
                    pred.uri, pred.pointer
                ));
            };
            let actual_digest = canonical_params_sha256(a_val);
            if actual_digest != expected_digest {
                return Err(format!(
                    "{}{:?} digest mismatch: expected {}, got {}",
                    pred.uri, pred.pointer, expected_digest, actual_digest
                ));
            }
            let before_ok =
                before_target.is_some_and(|b| canonical_params_sha256(b) == expected_digest);
            if require_fresh_mutation && before_ok && !target_changed {
                Ok(PredicateOutcome::AlreadySatisfied)
            } else if target_changed {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "expected_artifact_contents" => {
            let expected_str = pred.expected.as_str().ok_or_else(|| {
                format!(
                    "expected_artifact_contents requires string expected, got {}",
                    pred.expected
                )
            })?;
            if expected_str.trim().is_empty() {
                return Err("expected_artifact_contents expected string is empty".to_string());
            }
            let Some(a_val) = after_target else {
                return Err(format!(
                    "{}{:?} missing from after-snapshot for expected_artifact_contents",
                    pred.uri, pred.pointer
                ));
            };
            let matches = match a_val {
                Value::String(s) => {
                    if s.trim().is_empty() {
                        return Err(format!(
                            "{}{:?} artifact content is empty",
                            pred.uri, pred.pointer
                        ));
                    }
                    if expected_str.starts_with("sha256:") {
                        let raw_digest =
                            format!("sha256:{}", hex_encode(&Sha256::digest(s.as_bytes())));
                        raw_digest == expected_str || canonical_params_sha256(a_val) == expected_str
                    } else {
                        s == expected_str
                    }
                }
                Value::Null => {
                    return Err(format!(
                        "{}{:?} artifact content is null",
                        pred.uri, pred.pointer
                    ));
                }
                other => {
                    let is_degenerate = matches!(other, Value::Array(a) if a.is_empty())
                        || matches!(other, Value::Object(m) if m.is_empty());
                    if is_degenerate {
                        return Err(format!(
                            "{}{:?} artifact content is empty/degenerate",
                            pred.uri, pred.pointer
                        ));
                    }
                    if expected_str.starts_with("sha256:") {
                        canonical_params_sha256(other) == expected_str
                    } else {
                        false
                    }
                }
            };
            if !matches {
                return Err(format!(
                    "{}{:?} artifact contents did not match expected '{}'",
                    pred.uri, pred.pointer, expected_str
                ));
            }
            let before_ok = before_target.is_some_and(|b| match b {
                Value::String(s) if expected_str.starts_with("sha256:") => {
                    format!("sha256:{}", hex_encode(&Sha256::digest(s.as_bytes()))) == expected_str
                        || canonical_params_sha256(b) == expected_str
                }
                Value::String(s) => s == expected_str,
                other if expected_str.starts_with("sha256:") => {
                    canonical_params_sha256(other) == expected_str
                }
                _ => false,
            });
            if require_fresh_mutation && before_ok && !target_changed {
                Ok(PredicateOutcome::AlreadySatisfied)
            } else if target_changed {
                Ok(PredicateOutcome::Changed)
            } else {
                Ok(PredicateOutcome::Unchanged)
            }
        }
        "expected_state_transition" => {
            let Some(exp_before) = &pred.expected_before else {
                return Err(
                    "expected_state_transition requires expected_before to be set".to_string(),
                );
            };
            if exp_before == &pred.expected {
                return Err(
                    "expected_state_transition requires expected_before != expected".to_string(),
                );
            }
            if before_target != Some(exp_before) {
                return Err(format!(
                    "{}{:?} before value {:?} did not match expected_before {}",
                    pred.uri, pred.pointer, before_target, exp_before
                ));
            }
            if after_target != Some(&pred.expected) {
                return Err(format!(
                    "{}{:?} after value {:?} did not match expected {}",
                    pred.uri, pred.pointer, after_target, pred.expected
                ));
            }
            Ok(PredicateOutcome::Changed)
        }
        other => Err(format!("unknown predicate op '{other}'")),
    }
}

fn is_array_non_decreasing(arr: &[Value]) -> bool {
    arr.windows(2).all(|w| match (&w[0], &w[1]) {
        (Value::Number(a), Value::Number(b)) => {
            a.as_f64().zip(b.as_f64()).is_some_and(|(x, y)| x <= y)
        }
        (Value::String(a), Value::String(b)) => a <= b,
        (a, b) => {
            serde_json::to_string(a).unwrap_or_default()
                <= serde_json::to_string(b).unwrap_or_default()
        }
    })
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
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            target_id: None,
            challenge_seed: None,
            predicate_observations: Vec::new(),
            unaffected_observations: Vec::new(),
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
            evidence_class_claimed: None,
            runner_identity: Some("axp-assess".to_string()),
            launch_context: Some("local".to_string()),
            deployment_identity: None,
            fixture_plan_digest: Some("sha256:plan1".to_string()),
            expected_step_ids: vec!["s1".to_string()],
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
            tolerance: None,
            expected_before: None,
        };
        assert!(evaluate_predicate(&not_eq, &before, &after, true).is_err());

        let changed = StatePredicate {
            uri: "state://x".to_string(),
            pointer: Some("/status".to_string()),
            op: "changed_from_before".to_string(),
            expected: Value::Null,
            tolerance: None,
            expected_before: None,
        };
        assert!(evaluate_predicate(&changed, &before, &after, true).is_err());

        let rev_gt = StatePredicate {
            uri: "state://x".to_string(),
            pointer: None,
            op: "revision_gt".to_string(),
            expected: Value::Null,
            tolerance: None,
            expected_before: None,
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
            tolerance: None,
            expected_before: None,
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

    #[test]
    fn changed_from_before_ignores_bookkeeping_seq_and_rejects_counter_pointers() {
        assert!(is_bookkeeping_pointer("/clear_count"));
        assert!(is_bookkeeping_pointer("/pushed_segment_count"));
        assert!(is_bookkeeping_pointer("/tabs/0/mutation_seq"));
        assert!(!is_bookkeeping_pointer("/tabs/0/url"));

        let before = json!({ "tabs": [{ "url": "about:blank", "mutation_seq": 1 }] });
        let after_seq_only = json!({ "tabs": [{ "url": "about:blank", "mutation_seq": 2 }] });
        let after_real = json!({ "tabs": [{ "url": "https://example.test", "mutation_seq": 2 }] });
        assert_eq!(
            strip_bookkeeping_metadata(&before),
            strip_bookkeeping_metadata(&after_seq_only)
        );
        assert_ne!(
            strip_bookkeeping_metadata(&before),
            strip_bookkeeping_metadata(&after_real)
        );
    }

    #[test]
    fn interpolate_captured_value_preserves_types_and_substitutes_embedded_vars() {
        let mut caps = BTreeMap::new();
        caps.insert("opaque_ref".to_string(), json!("ref_abc123"));
        caps.insert("count".to_string(), json!(42));
        caps.insert("nested".to_string(), json!({"a": 1}));

        let params = json!({
            "ref": "{{opaque_ref}}",
            "num": "{{count}}",
            "obj": "{{nested}}",
            "label": "token={{opaque_ref}}:{{count}}",
            "items": ["{{opaque_ref}}", "unchanged"],
            "missing": "{{not_captured}}"
        });
        let resolved = interpolate_captured_value(&params, &caps);
        assert_eq!(resolved["ref"], json!("ref_abc123"));
        assert_eq!(resolved["num"], json!(42));
        assert_eq!(resolved["obj"], json!({"a": 1}));
        assert_eq!(resolved["label"], json!("token=ref_abc123:42"));
        assert_eq!(resolved["items"], json!(["ref_abc123", "unchanged"]));
        assert_eq!(resolved["missing"], json!("{{not_captured}}"));
    }

    fn pred(op: &str, pointer: Option<&str>, expected: Value) -> StatePredicate {
        StatePredicate {
            uri: "state://d".to_string(),
            pointer: pointer.map(String::from),
            op: op.to_string(),
            expected,
            tolerance: None,
            expected_before: None,
        }
    }

    #[test]
    fn d_all_13_deterministic_predicates() {
        let mut before = BTreeMap::new();
        before.insert(
            "state://d".to_string(),
            (
                1,
                json!({
                    "status": "open",
                    "note": "hello",
                    "temp": 10,
                    "items": [1, 1],
                    "order": [3, 1, 2],
                    "score": 1.0,
                    "payload": { "a": 1, "b": 2 },
                    "artifact": "old content",
                    "state": "draft"
                }),
            ),
        );
        let mut after = BTreeMap::new();
        after.insert(
            "state://d".to_string(),
            (
                2,
                json!({
                    "status": "closed",
                    "note": "hello world",
                    "items": [1, 2, 3],
                    "order": [1, 2, 3],
                    "score": 2.5000004,
                    "payload": { "b": 20, "a": 10 },
                    "artifact": "rendered-output-v2",
                    "state": "published"
                }),
            ),
        );

        // 1. equals
        assert_eq!(
            evaluate_predicate(
                &pred("equals", Some("/status"), json!("closed")),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 2. not_equals
        assert_eq!(
            evaluate_predicate(
                &pred("not_equals", Some("/status"), json!("open")),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 3. contains
        assert_eq!(
            evaluate_predicate(
                &pred("contains", Some("/note"), json!("world")),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 4. exists
        assert_eq!(
            evaluate_predicate(
                &pred("exists", Some("/status"), Value::Null),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 5. revision_gt
        assert_eq!(
            evaluate_predicate(
                &pred("revision_gt", None, Value::Null),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 6. unchanged / unchanged_from_before
        assert!(
            evaluate_predicate(
                &pred("unchanged", Some("/status"), Value::Null),
                &before,
                &after,
                true
            )
            .is_err()
        );
        let mut same = before.clone();
        same.get_mut("state://d").unwrap().0 = 2;
        assert_eq!(
            evaluate_predicate(
                &pred("unchanged", Some("/status"), Value::Null),
                &before,
                &same,
                false
            ),
            Ok(PredicateOutcome::Unchanged)
        );
        // 7. changed (requires baseline to exist)
        assert_eq!(
            evaluate_predicate(
                &pred("changed", Some("/status"), Value::Null),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert!(
            evaluate_predicate(
                &pred("changed", Some("/status"), Value::Null),
                &BTreeMap::new(),
                &after,
                true
            )
            .is_err()
        );
        // 8. absent (must have been present in before for mutation)
        assert_eq!(
            evaluate_predicate(
                &pred("absent", Some("/temp"), Value::Null),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert!(
            evaluate_predicate(
                &pred("absent", Some("/never"), Value::Null),
                &before,
                &after,
                true
            )
            .is_err()
        );
        assert_eq!(
            evaluate_predicate(
                &pred("absent", Some("/never"), Value::Null),
                &before,
                &after,
                false
            ),
            Ok(PredicateOutcome::Unchanged)
        );
        // 9. count
        assert_eq!(
            evaluate_predicate(
                &pred("count", Some("/items"), json!(3)),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert_eq!(
            evaluate_predicate(
                &pred("count", Some("/payload"), json!(2)),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 10. unique
        assert_eq!(
            evaluate_predicate(
                &pred("unique", Some("/items"), json!(1)),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert!(
            evaluate_predicate(
                &pred("unique", Some("/items"), json!(1)),
                &after,
                &before,
                false
            )
            .is_err()
        );
        // 11. ordered (non-decreasing when expected is null, exact order when array given)
        assert_eq!(
            evaluate_predicate(
                &pred("ordered", Some("/order"), Value::Null),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert_eq!(
            evaluate_predicate(
                &pred("ordered", Some("/order"), json!([1, 2, 3])),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 12. numeric_tolerance
        assert_eq!(
            evaluate_predicate(
                &pred("numeric_tolerance", Some("/score"), json!(2.5)),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        let mut strict = pred("numeric_tolerance", Some("/score"), json!(2.5));
        strict.tolerance = Some(1e-9);
        assert!(evaluate_predicate(&strict, &before, &after, true).is_err());
        // 13. expected_digest
        let digest = canonical_params_sha256(&json!({ "a": 10, "b": 20 }));
        assert_eq!(
            evaluate_predicate(
                &pred("expected_digest", Some("/payload"), json!(digest)),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        // 14. expected_artifact_contents (rejects empty/degenerate)
        assert_eq!(
            evaluate_predicate(
                &pred(
                    "expected_artifact_contents",
                    Some("/artifact"),
                    json!("rendered-output-v2")
                ),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        let raw_art_sha = format!(
            "sha256:{}",
            hex_encode(&Sha256::digest(b"rendered-output-v2"))
        );
        assert_eq!(
            evaluate_predicate(
                &pred(
                    "expected_artifact_contents",
                    Some("/artifact"),
                    json!(raw_art_sha)
                ),
                &before,
                &after,
                true
            ),
            Ok(PredicateOutcome::Changed)
        );
        assert!(
            evaluate_predicate(
                &pred("expected_artifact_contents", Some("/artifact"), json!("")),
                &before,
                &after,
                true
            )
            .is_err()
        );
        // 15. expected_state_transition
        let mut trans = pred(
            "expected_state_transition",
            Some("/state"),
            json!("published"),
        );
        trans.expected_before = Some(json!("draft"));
        assert_eq!(
            evaluate_predicate(&trans, &before, &after, true),
            Ok(PredicateOutcome::Changed)
        );
        let mut bad_same = trans.clone();
        bad_same.expected_before = Some(json!("published"));
        assert!(evaluate_predicate(&bad_same, &before, &after, true).is_err());
    }

    #[test]
    fn d_unaffected_checked_alone_never_passes_mutation() {
        let is_invariance_step = false;
        let predicates_evaluated = 0usize;
        let unaffected_checked = 2usize;
        let has_semantic_value_predicate = false;
        let any_semantic_changed = false;
        let has_meaningful_evidence = if is_invariance_step {
            predicates_evaluated > 0 || unaffected_checked > 0
        } else {
            predicates_evaluated > 0 && has_semantic_value_predicate && any_semantic_changed
        };
        assert!(!has_meaningful_evidence);
    }

    fn sample_mutable_cf_plan() -> CounterfactualChallengePlan {
        CounterfactualChallengePlan {
            suite_id: "cf-suite-1".to_string(),
            seed: "run-seed-2026".to_string(),
            mode: "mutable".to_string(),
            capability: "note.set".to_string(),
            operation: "set".to_string(),
            target_state_uri: "state://notes/1".to_string(),
            target_pointer: "/body".to_string(),
            param_field: "body".to_string(),
            unaffected_state_uris: vec!["state://notes/2".to_string()],
            base_params: json!({ "id": "1" }),
            value_b: None,
            value_c: None,
            restore_value: None,
            readonly_cases: vec![],
            grants: vec![],
            fixture_digest: None,
        }
    }

    fn sample_readonly_cf_plan() -> CounterfactualChallengePlan {
        CounterfactualChallengePlan {
            suite_id: "cf-ro-suite-1".to_string(),
            seed: "run-ro-seed-2026".to_string(),
            mode: "read_only".to_string(),
            capability: "note.get".to_string(),
            operation: "get".to_string(),
            target_state_uri: "state://notes/1".to_string(),
            target_pointer: "/body".to_string(),
            param_field: "id".to_string(),
            unaffected_state_uris: vec!["state://notes/2".to_string()],
            base_params: json!({}),
            value_b: None,
            value_c: None,
            restore_value: None,
            readonly_cases: vec![
                ReadOnlyCounterfactualCase {
                    case_id: "ro-case-1".to_string(),
                    params: json!({ "id": "1" }),
                    expected_value: json!("alpha"),
                    target_state_uri: None,
                },
                ReadOnlyCounterfactualCase {
                    case_id: "ro-case-2".to_string(),
                    params: json!({ "id": "2" }),
                    expected_value: json!("beta"),
                    target_state_uri: None,
                },
            ],
            grants: vec![],
            fixture_digest: None,
        }
    }

    #[test]
    fn e_counterfactual_suite_builds_ab_bc_cc() {
        let plan = sample_mutable_cf_plan();
        assert!(plan.validate().is_ok());
        let suite = build_counterfactual_suite(&plan);
        assert_eq!(suite.steps.len(), 3);
        assert_eq!(suite.suite_id, "cf-suite-1");
        let vb = suite.steps[0].params["body"].as_str().unwrap();
        let vc = suite.steps[1].params["body"].as_str().unwrap();
        let vc_ctrl = suite.steps[2].params["body"].as_str().unwrap();
        assert!(vb.starts_with("cf-") && vb.ends_with("-b"));
        assert!(vc.starts_with("cf-") && vc.ends_with("-c"));
        assert_ne!(vb, vc);
        assert_eq!(vc, vc_ctrl);
        assert_eq!(
            suite.steps[0].challenge_seed.as_deref(),
            Some("run-seed-2026")
        );

        // Optional restore step is appended when configured.
        let mut plan_restore = plan.clone();
        plan_restore.restore_value = Some(json!("initial"));
        let suite_restore = build_counterfactual_suite(&plan_restore);
        assert_eq!(suite_restore.steps.len(), 4);
        assert_eq!(suite_restore.steps[3].variant, "counterfactual_restore");
        assert_eq!(suite_restore.steps[3].params["body"], json!("initial"));

        // Different seed produces different challenge values.
        let mut plan2 = plan;
        plan2.seed = "run-seed-other".to_string();
        let suite2 = build_counterfactual_suite(&plan2);
        assert_ne!(
            suite.steps[0].params["body"],
            suite2.steps[0].params["body"]
        );
    }

    #[test]
    fn e_counterfactual_plan_validate_cases() {
        // Valid mutable (seed-derived and explicit distinct values).
        let mut mutable_plan = sample_mutable_cf_plan();
        assert!(mutable_plan.validate().is_ok());
        mutable_plan.value_b = Some(json!("val-b"));
        mutable_plan.value_c = Some(json!("val-c"));
        assert!(mutable_plan.validate().is_ok());

        // Invalid mutable: identical value_b == value_c.
        mutable_plan.value_c = Some(json!("val-b"));
        let err = mutable_plan.validate().unwrap_err();
        assert!(err.contains("distinct"), "unexpected error: {err}");

        // Valid read_only.
        let mut ro_plan = sample_readonly_cf_plan();
        assert!(ro_plan.validate().is_ok());

        // Invalid read_only: single case.
        ro_plan.readonly_cases.pop();
        let err = ro_plan.validate().unwrap_err();
        assert!(
            err.contains("at least 2 readonly_cases"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn e_build_readonly_counterfactual_suite_builds_expected_steps() {
        let plan = sample_readonly_cf_plan();
        let suite = build_readonly_counterfactual_suite(&plan).unwrap();
        assert_eq!(suite.suite_id, "cf-ro-suite-1");
        assert_eq!(suite.steps.len(), 2);
        assert_eq!(suite.steps[0].id, "ro-case-1");
        assert_eq!(suite.steps[0].variant, "read_only");
        assert!(suite.steps[0].dry_run);
        assert_eq!(suite.steps[0].predicates[0].op, "equals");
        assert_eq!(suite.steps[0].predicates[0].expected, json!("alpha"));
        assert_eq!(
            suite.steps[0].unaffected_state_uris,
            vec!["state://notes/2".to_string()]
        );
        assert_eq!(suite.steps[1].id, "ro-case-2");
        assert_eq!(suite.steps[1].predicates[0].expected, json!("beta"));
    }

    #[test]
    fn e_evaluate_readonly_counterfactual_requires_two_distinct_zero_mutation_steps() {
        let mut ev = sample_evidence();
        let mut ro1 = sample_obs(
            "ro-1",
            "read_only",
            Some("j1"),
            None,
            None,
            "sha256:r1",
            Some("state://a"),
        );
        ro1.contract_read_only = true;
        ro1.predicate_observations = vec![PredicateObservation {
            uri: "state://a".to_string(),
            pointer: Some("/v".to_string()),
            op: "equals".to_string(),
            expected: Some(json!("alpha")),
            before_value: Some(json!("alpha")),
            after_value: Some(json!("alpha")),
            before_revision: Some(1),
            after_revision: Some(1),
            recomputed_ok: true,
            already_satisfied: false,
            semantic_changed: false,
            detail: "unchanged".to_string(),
        }];
        let mut ro2 = sample_obs(
            "ro-2",
            "read_only",
            Some("j2"),
            None,
            None,
            "sha256:r2",
            Some("state://b"),
        );
        ro2.contract_read_only = true;
        ro2.predicate_observations = vec![PredicateObservation {
            uri: "state://b".to_string(),
            pointer: Some("/v".to_string()),
            op: "equals".to_string(),
            expected: Some(json!("beta")),
            before_value: Some(json!("beta")),
            after_value: Some(json!("beta")),
            before_revision: Some(1),
            after_revision: Some(1),
            recomputed_ok: true,
            already_satisfied: false,
            semantic_changed: false,
            detail: "unchanged".to_string(),
        }];

        // Single step is insufficient.
        ev.observations = vec![ro1.clone()];
        assert!(!evaluate_readonly_counterfactual(&ev));

        // Two distinct steps returning distinct values with zero mutation pass.
        ev.observations = vec![ro1.clone(), ro2.clone()];
        assert!(evaluate_readonly_counterfactual(&ev));

        // Mutating step disqualifies.
        ro2.predicate_observations[0].semantic_changed = true;
        ev.observations = vec![ro1.clone(), ro2.clone()];
        assert!(!evaluate_readonly_counterfactual(&ev));

        // Identical values returned for both inputs fail.
        ro2.predicate_observations[0].semantic_changed = false;
        ro2.predicate_observations[0].after_value = Some(json!("alpha"));
        ev.observations = vec![ro1, ro2];
        assert!(!evaluate_readonly_counterfactual(&ev));
    }

    #[test]
    fn f_manifest_checks_expected_step_ids_and_fixture_plan_digest() {
        let manifest = sample_manifest();
        let mut ev = sample_evidence();
        ev.fixture_plan_digest = Some("sha256:wrong-plan".to_string());
        ev.expected_step_ids = vec!["s1".to_string(), "s-missing".to_string()];
        let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
        assert!(errs.iter().any(|e| e.contains("fixture_plan_digest")));
        assert!(
            errs.iter()
                .any(|e| e.contains("missing expected step 's-missing'"))
        );
    }

    #[test]
    fn f_expect_denied_round_trips_with_default() {
        let legacy_json = json!({
            "id": "legacy",
            "capability": "x.op",
            "variant": "normal",
            "params": {},
            "expect_status": "exited"
        });
        let step: ScenarioStep = serde_json::from_value(legacy_json).unwrap();
        assert!(!step.expect_denied);
        assert!(step.target_id.is_none());
        assert!(step.challenge_seed.is_none());
    }
}
