//! Amendment 10 — 18-Field Evidence Tamper Regression Suite.
//!
//! Starts from genuinely generated evidence produced by `probes::run_live_probes` and
//! `scenarios::run_scenario_suite_with_context` against a real local mock AXP 1.0 server,
//! signs copies with Ed25519 (`trust::sign_evidence_payload` / `trust::sign_report`) and a
//! verifier-held `TrustPolicy`, then independently mutates each of the 18 mandatory evidence
//! fields and checks the real verification entry points.
//!
//! Failure classes verified by this suite:
//! - **Structural validation**: missing, malformed, or empty required fields.
//! - **Semantic inconsistency**: cross-field contradictions or mismatches against an
//!   assessor-held manifest, rubric digest, or `axp.index` (detectable even when unsigned).
//! - **Provenance failure**: Ed25519 signature, `signature_digest`, or `TrustPolicy` failures.
//!
//! # Honest Trust Boundary (Amendment 10)
//!
//! Unsigned evidence tampering is only detectable via semantic or manifest inconsistency when
//! a mutated field contradicts another field or a verifier-held pin (`AssessmentManifest`,
//! embedded `rubric.json`, or live `axp.index`). Cryptographic provenance (`TrustPolicy` +
//! Ed25519 signature verification) is required to detect a consistent full-package rewrite
//! where an attacker mutates correlated fields together so no internal contradiction remains.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use crate::calibrate::{derive_and_validate_scenario_counts, run_calibration};
use crate::evidence::{
    EvidenceClass, ProvenanceContext, RawStepCheckInput, derive_evidence_class,
    recompute_step_verdict,
};
use crate::probes::SessionResourceSpec;
use crate::probes::run_live_probes;
use crate::probes::tests::{MockDefects, base_test_opts, spawn_mock_axp_server};
use crate::scenarios::{
    AssessmentManifest, ScenarioEvidence, ScenarioRunContext, ScenarioSuite,
    recompute_duplicate_job_ids, run_scenario_suite_with_context,
    verify_scenario_evidence_against_manifest,
};
use crate::trust::{
    TrustPolicy, TrustedSigner, hex_encode, rubric_digest_sha256, sign_evidence_payload,
    sign_report, verify_evidence_auth, verify_report_trust,
};
use crate::verify_audit_report_semantics_with_policy;

const TEST_SIGN_KEY_BYTE: u8 = 0x42;
const TEST_KEY_ID: &str = "tamper-test-key-1";
const TEST_ISSUER: &str = "https://token.actions.githubusercontent.com";
const TEST_PROJECT: &str = "axp-foundation/demo";
const TEST_WORKFLOW: &str = ".github/workflows/axp-assess.yml";
const TEST_NOW_UNIX: u64 = 1_760_000_000;
const TEST_VALID_UNTIL: &str = "2099-01-01T00:00:00Z";
const TEST_COMMIT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_EXE_SHA: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TEST_FIXTURE_SHA: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const TEST_RUN_ID: &str = "run-tamper-suite-001";

fn test_key_and_policy() -> (String, TrustPolicy) {
    let seed = [TEST_SIGN_KEY_BYTE; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());
    let sk_hex = hex_encode(&seed);
    let policy = TrustPolicy {
        policy_version: "1.0".to_string(),
        require_non_expired: false,
        allow_self_assessed: true,
        revoked_key_ids: Vec::new(),
        revoked_digests: Vec::new(),
        trusted_signers: vec![TrustedSigner {
            key_id: TEST_KEY_ID.to_string(),
            public_key: pk_hex,
            allowed_issuers: vec![TEST_ISSUER.to_string()],
            allowed_projects: vec![TEST_PROJECT.to_string()],
            allowed_workflows: vec![TEST_WORKFLOW.to_string()],
            not_before: None,
            not_after: None,
            revoked: false,
        }],
    };
    (sk_hex, policy)
}

fn temp_file_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("axp-tamper-{label}-{}.json", std::process::id()))
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn write_temp_json(label: &str, value: &Value) -> TempFileGuard {
    let path = temp_file_path(label);
    fs::write(
        &path,
        serde_json::to_string(value).expect("serialize temp json"),
    )
    .expect("write temp json");
    TempFileGuard(path)
}

fn sign_scenario_evidence(ev: &mut ScenarioEvidence, sk_hex: &str) {
    ev.auth = None;
    let payload = serde_json::to_vec(ev).expect("serialize unsigned scenario evidence");
    ev.auth =
        Some(sign_evidence_payload(&payload, sk_hex, TEST_KEY_ID).expect("sign scenario evidence"));
}

fn verify_scenario_auth(ev: &ScenarioEvidence, policy: &TrustPolicy) -> Result<(), String> {
    let auth = ev
        .auth
        .as_ref()
        .ok_or_else(|| "missing ScenarioEvidence.auth".to_string())?;
    let mut unsigned = ev.clone();
    unsigned.auth = None;
    let payload = serde_json::to_vec(&unsigned).expect("serialize unsigned scenario evidence");
    verify_evidence_auth(&payload, auth, policy, TEST_NOW_UNIX)
}

fn generate_live_scenario_evidence() -> (ScenarioEvidence, AssessmentManifest) {
    let srv = spawn_mock_axp_server(MockDefects::default());
    let suite: ScenarioSuite = serde_json::from_value(json!({
        "schema_version": "1.0",
        "suite_id": "tamper-suite",
        "grants": ["tool:demo.*", "artifact.read(*)"],
        "steps": [
            {
                "id": "step-read-only",
                "capability": "demo.ui.inspect",
                "operation": "demo.ui.inspect",
                "variant": "read_only",
                "params": {},
                "expect_status": "exited",
                "target_uri": "state://host/presence",
                "target_id": "host-presence-1",
                "observe_state_uris": ["state://host/presence"],
                "unaffected_state_uris": ["state://host/presence"],
                "predicates": [
                    { "uri": "state://host/presence", "pointer": "/actor", "op": "exists" }
                ]
            },
            {
                "id": "step-dry-run",
                "capability": "demo.doc.edit",
                "operation": "demo.doc.edit",
                "variant": "dry_run",
                "params": { "dry_run": true },
                "dry_run": true,
                "expect_status": "exited",
                "target_uri": "state://host/presence",
                "target_id": "host-presence-2",
                "observe_state_uris": ["state://host/presence"],
                "unaffected_state_uris": ["state://host/presence"],
                "predicates": [
                    { "uri": "state://host/presence", "pointer": "/actor", "op": "exists" }
                ]
            }
        ]
    }))
    .expect("deserialize scenario suite");

    let ctx = ScenarioRunContext {
        candidate_commit_sha: Some(TEST_COMMIT_SHA.to_string()),
        executable_sha256: Some(TEST_EXE_SHA.to_string()),
        assessment_run_id: Some(TEST_RUN_ID.to_string()),
        fixture_digest: Some(TEST_FIXTURE_SHA.to_string()),
        ..Default::default()
    };

    let ev = run_scenario_suite_with_context(
        &srv.endpoint,
        Some("boot-token"),
        &SessionResourceSpec::Negotiated {
            workspace: "default".to_string(),
        },
        5,
        &suite,
        &ctx,
    )
    .expect("run live scenario suite against mock server");

    assert_eq!(ev.total_steps, 2);
    assert_eq!(ev.passed_steps, 2, "{ev:?}");
    assert!(ev.reused_job_ids_detected.is_empty());

    let manifest = AssessmentManifest {
        schema_version: "1.0".to_string(),
        candidate_app: "demo".to_string(),
        candidate_commit_sha: TEST_COMMIT_SHA.to_string(),
        executable_sha256: Some(TEST_EXE_SHA.to_string()),
        assessment_run_id: TEST_RUN_ID.to_string(),
        protocol_version: "1.0.0".to_string(),
        negotiated_profiles: Vec::new(),
        standard_version: "1.0.0".to_string(),
        rubric_digest: ev.rubric_digest.clone(),
        negotiated_resources: ev.negotiated_resources.clone(),
        grants: suite.grants.clone(),
        fixture_plan_digest: ev.fixture_plan_digest.clone(),
        scenario_suite_sha256: ev.scenario_suite_sha256.clone(),
        fixture_digest: Some(TEST_FIXTURE_SHA.to_string()),
        exploratory: false,
    };

    assert!(
        verify_scenario_evidence_against_manifest(&ev, &manifest, None).is_empty(),
        "baseline scenario evidence must verify cleanly against manifest"
    );
    (ev, manifest)
}

fn generate_live_report(label: &str) -> Value {
    let srv = spawn_mock_axp_server(MockDefects::default());
    let sa = write_temp_json(&format!("{label}-sa"), &json!({ "self_audit": "ok" }));
    let opts = base_test_opts(srv.endpoint.clone(), Some(sa.0.clone()));
    let rep = run_live_probes(&opts).expect("run live probes against mock server");
    assert_eq!(rep["verification"]["status"], "self_assessed");
    rep
}

fn attach_valid_scenario_results(rep: &mut Value) {
    let mut results = Vec::new();
    for i in 1..=3u8 {
        let digest = format!("sha256:{:02x}{}", i, "a".repeat(62));
        results.push(json!({
            "scenario_id": format!("sc-{i}"),
            "definition_digest": digest,
            "fixture_id": "fixture-default",
            "assessment_run_id": TEST_RUN_ID,
            "attempt_id": format!("attempt-{i}"),
            "outcome": "pass",
            "is_retry": false,
            "eligible": true,
            "evidence_ref": format!("artifact://evidence/sc-{i}.json")
        }));
    }
    rep["blind_agent_friction"] = json!({
        "scenarios_run": 3,
        "scenarios_passed": 3,
        "total_jobs": 6,
        "failed_jobs": 0,
        "retry_count": 0,
        "schema_errors": 0,
        "scenario_results": results
    });
}

fn sign_live_report(rep: &mut Value, sk_hex: &str) {
    rep["rubric_digest"] = json!(rubric_digest_sha256());
    sign_report(
        rep,
        sk_hex,
        TEST_KEY_ID,
        TEST_ISSUER,
        TEST_WORKFLOW,
        TEST_RUN_ID,
        Some(TEST_VALID_UNTIL),
    )
    .expect("sign live report");
}

#[test]
fn tamper_01_step_results() {
    let (sk_hex, policy) = test_key_and_policy();
    let (mut ev, _manifest) = generate_live_scenario_evidence();
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());

    // Simulate a failed step whose claimed `passed` flag is flipped to `true`.
    ev.observations[0].terminal_status = "failed".to_string();
    ev.observations[0].passed = true;

    // Provenance failure on signed evidence.
    assert!(
        verify_scenario_auth(&ev, &policy).is_err(),
        "flipping obs.passed on signed evidence must fail provenance verification"
    );

    // Semantic inconsistency via independent verdict recomputation.
    let obs = &ev.observations[0];
    let recomputed = recompute_step_verdict(&RawStepCheckInput {
        terminal_status: &obs.terminal_status,
        job_id: obs.job_id.as_deref().unwrap_or(""),
        contract_read_only: obs.contract_read_only,
        dry_run: obs.dry_run,
        expect_denied: obs.expect_denied,
        predicate_results: &[],
        unaffected_results: &[],
        claimed_passed: obs.passed,
        claimed_postcondition_verified: false,
        claimed_independent_mutation_verified: false,
        distinct_observer: true,
    });
    assert!(!recomputed.recomputed_passed);
    assert!(
        recomputed
            .integrity_errors
            .iter()
            .any(|e| e.contains("claim_contradiction")),
        "expected claim_contradiction, got {:?}",
        recomputed.integrity_errors
    );
}

#[test]
fn tamper_02_predicate_outcomes() {
    let (sk_hex, policy) = test_key_and_policy();
    let (mut ev, _manifest) = generate_live_scenario_evidence();
    assert!(!ev.observations[0].predicate_observations.is_empty());
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());

    // Flip predicate_observations[0].recomputed_ok on signed evidence -> provenance failure.
    ev.observations[0].predicate_observations[0].recomputed_ok = false;
    assert!(
        verify_scenario_auth(&ev, &policy).is_err(),
        "tampering predicate_observations[0].recomputed_ok must fail provenance verification"
    );

    // Semantic contradiction: postcondition_verified=true while predicate recomputed_ok=false.
    ev.observations[0].postcondition_verified = true;
    let obs = &ev.observations[0];
    let pred_tuples: Vec<(String, bool, bool, bool)> = obs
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
    let recomputed = recompute_step_verdict(&RawStepCheckInput {
        terminal_status: &obs.terminal_status,
        job_id: obs.job_id.as_deref().unwrap_or(""),
        contract_read_only: obs.contract_read_only,
        dry_run: obs.dry_run,
        expect_denied: obs.expect_denied,
        predicate_results: &pred_tuples,
        unaffected_results: &[],
        claimed_passed: obs.passed,
        claimed_postcondition_verified: obs.postcondition_verified,
        claimed_independent_mutation_verified: false,
        distinct_observer: true,
    });
    assert!(!recomputed.recomputed_passed);
    assert!(
        recomputed
            .integrity_errors
            .iter()
            .any(|e| e.contains("claim_contradiction")),
        "expected claim_contradiction when postcondition_verified=true and predicate failed: {:?}",
        recomputed.integrity_errors
    );
}

#[test]
fn tamper_03_scenario_inventory() {
    let (mut ev, manifest) = generate_live_scenario_evidence();
    assert!(ev.expected_step_ids.len() >= 2);
    let dropped_id = ev.observations.remove(0).step_id;

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("missing expected step") && e.contains(&dropped_id)),
        "expected missing mandatory step error for '{dropped_id}', got {errs:?}"
    );
}

#[test]
fn tamper_04_job_identifiers() {
    let (mut ev, manifest) = generate_live_scenario_evidence();
    assert!(ev.observations.len() >= 2);
    let shared_job_id = "job-tampered-dup-999".to_string();
    ev.observations[0].job_id = Some(shared_job_id.clone());
    ev.observations[1].job_id = Some(shared_job_id.clone());

    let dups = recompute_duplicate_job_ids(&ev.observations);
    assert!(
        dups.contains(&shared_job_id),
        "expected duplicate job_id '{shared_job_id}' in {dups:?}"
    );

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("reused job_ids") && e.contains(&shared_job_id)),
        "expected reused job_ids rejection, got {errs:?}"
    );
}

#[test]
fn tamper_05_target_identities() {
    let (sk_hex, policy) = test_key_and_policy();
    let (mut ev, manifest) = generate_live_scenario_evidence();
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());

    // Mutating target_uri/target_id on signed evidence -> provenance failure.
    ev.observations[0].target_uri = Some("state://tampered/other".to_string());
    ev.observations[0].target_id = Some("tampered-target-id".to_string());
    assert!(
        verify_scenario_auth(&ev, &policy).is_err(),
        "mutating target_uri/target_id must fail provenance verification"
    );

    // Mutating target_uri on an idempotency replay -> semantic replay mismatch.
    let (mut replay_ev, replay_manifest) = generate_live_scenario_evidence();
    let shared_job_id = "job-replay-target-001".to_string();
    let orig_step_id = replay_ev.observations[0].step_id.clone();
    let orig_cap = replay_ev.observations[0].capability.clone();
    let orig_op = replay_ev.observations[0].operation.clone();
    let orig_params_sha = replay_ev.observations[0].params_sha256.clone();

    replay_ev.observations[0].job_id = Some(shared_job_id.clone());
    replay_ev.observations[0].idempotency_key = Some("idem-key-1".to_string());
    replay_ev.observations[0].target_uri = Some("state://host/presence".to_string());

    replay_ev.observations[1].variant = "idempotency_replay".to_string();
    replay_ev.observations[1].replay_of_step_id = Some(orig_step_id);
    replay_ev.observations[1].job_id = Some(shared_job_id.clone());
    replay_ev.observations[1].capability = orig_cap;
    replay_ev.observations[1].operation = orig_op;
    replay_ev.observations[1].params_sha256 = orig_params_sha;
    replay_ev.observations[1].idempotency_key = Some("idem-key-1".to_string());
    replay_ev.observations[1].target_uri = Some("state://host/different-target".to_string());

    let errs = verify_scenario_evidence_against_manifest(&replay_ev, &replay_manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("reused job_ids") && e.contains(&shared_job_id)),
        "expected semantic replay mismatch for altered target_uri, got {errs:?}"
    );
    let _ = manifest;
}

#[test]
fn tamper_06_before_after_observations() {
    let (sk_hex, policy) = test_key_and_policy();
    let (mut ev, _manifest) = generate_live_scenario_evidence();
    assert!(!ev.observations[0].predicate_observations.is_empty());
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());

    ev.observations[0].predicate_observations[0].before_value = Some(json!("forged-before"));
    ev.observations[0].predicate_observations[0].after_value = Some(json!("forged-after"));

    assert!(
        verify_scenario_auth(&ev, &policy).is_err(),
        "altering before_value/after_value on signed evidence must fail provenance verification"
    );
}

#[test]
fn tamper_07_capability_names() {
    let srv = spawn_mock_axp_server(MockDefects::default());
    let (mut ev, _manifest) = generate_live_scenario_evidence();
    ev.observations[0].capability = "demo.nonexistent.fabricated_cap".to_string();
    ev.observations[0].operation = "demo.nonexistent.fabricated_cap".to_string();
    ev.distinct_capabilities = vec![
        "demo.nonexistent.fabricated_cap".to_string(),
        "demo.doc.edit".to_string(),
    ];

    let sc_guard = write_temp_json(
        "cap-tamper-sc",
        &serde_json::to_value(&ev).expect("serialize scenario evidence"),
    );
    let sa_guard = write_temp_json("cap-tamper-sa", &json!({ "self_audit": "ok" }));
    let mut opts = base_test_opts(srv.endpoint.clone(), Some(sa_guard.0.clone()));
    opts.scenario_evidence_path = Some(sc_guard.0.clone());

    let rep = run_live_probes(&opts).expect("run live probes with tampered capability name");
    let evidence_text = rep["platinum_invariants"]["no_noop_stubs"]["evidence"]
        .as_str()
        .unwrap_or("");
    assert!(
        evidence_text.contains("unknown_exercised=1"),
        "expected unknown_exercised=1 in HI-6 evidence, got '{evidence_text}'"
    );
    assert_eq!(
        rep["platinum_invariants"]["no_noop_stubs"]["status"], "fail",
        "unknown capability not in axp.index must fail HI-6"
    );
}

#[test]
fn tamper_08_artifact_references() {
    let (sk_hex, policy) = test_key_and_policy();
    let mut rep = generate_live_report("artifact-refs");
    attach_valid_scenario_results(&mut rep);
    sign_live_report(&mut rep, &sk_hex);
    assert!(verify_report_trust(&rep, Some(&policy), TEST_NOW_UNIX).is_ok());

    // 1. Corrupt media_artifact_audit.digest_verified while keeping HI-5 = pass -> provenance failure.
    rep["platinum_invariants"]["no_inline_base64_media"]["status"] = json!("pass");
    rep["media_artifact_audit"]["digest_verified"] = json!(false);
    assert!(
        verify_report_trust(&rep, Some(&policy), TEST_NOW_UNIX).is_err(),
        "corrupting media_artifact_audit.digest_verified on signed report must fail provenance"
    );
    let verify_errs = verify_audit_report_semantics_with_policy(&rep, Some(&policy), TEST_NOW_UNIX);
    assert!(
        !verify_errs.is_empty(),
        "signed report with tampered media_artifact_audit.digest_verified must fail verify"
    );

    // 2. Corrupt evidence_ref to empty string in scenario_results -> structural/semantic error.
    rep["blind_agent_friction"]["scenario_results"][0]["evidence_ref"] = json!("");
    let sc_errs =
        derive_and_validate_scenario_counts(&rep).expect_err("empty evidence_ref must fail");
    assert!(
        sc_errs
            .iter()
            .any(|e| e.contains("evidence_ref") && e.contains("non-empty")),
        "expected empty evidence_ref error, got {sc_errs:?}"
    );
}

#[test]
fn tamper_09_assessment_run_id() {
    let (mut ev, manifest) = generate_live_scenario_evidence();
    ev.assessment_run_id = "run-tampered-999".to_string();

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("assessment_run_id mismatch")),
        "expected assessment_run_id mismatch, got {errs:?}"
    );
}

#[test]
fn tamper_10_candidate_commit() {
    let (sk_hex, policy) = test_key_and_policy();
    let (mut ev, manifest) = generate_live_scenario_evidence();
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());

    ev.candidate_commit_sha = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("candidate_commit_sha mismatch")),
        "expected candidate_commit_sha mismatch, got {errs:?}"
    );
    assert!(
        verify_scenario_auth(&ev, &policy).is_err(),
        "mutating candidate_commit_sha on signed evidence must fail provenance verification"
    );
}

#[test]
fn tamper_11_executable_identity() {
    let (mut ev, manifest) = generate_live_scenario_evidence();
    ev.executable_sha256 =
        Some("sha256:9999999999999999999999999999999999999999999999999999999999999999".to_string());

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter()
            .any(|e| e.contains("executable_sha256 mismatch")),
        "expected executable_sha256 mismatch, got {errs:?}"
    );
}

#[test]
fn tamper_12_rubric_digest() {
    // 1. Probes: tampered rubric_digest in scenario evidence must fail manifest/rubric binding.
    let srv = spawn_mock_axp_server(MockDefects::default());
    let (mut ev, manifest) = generate_live_scenario_evidence();
    let bogus_rubric =
        "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
    ev.rubric_digest = bogus_rubric.clone();

    let manifest_errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        manifest_errs
            .iter()
            .any(|e| e.contains("rubric_digest mismatch")),
        "expected rubric_digest mismatch against manifest, got {manifest_errs:?}"
    );

    let sc_guard = write_temp_json(
        "rubric-tamper-sc",
        &serde_json::to_value(&ev).expect("serialize scenario evidence"),
    );
    let sa_guard = write_temp_json("rubric-tamper-sa", &json!({ "self_audit": "ok" }));
    let mut opts = base_test_opts(srv.endpoint.clone(), Some(sa_guard.0.clone()));
    opts.scenario_evidence_path = Some(sc_guard.0.clone());
    let probe_rep = run_live_probes(&opts).expect("run live probes with tampered rubric_digest");
    let has_rubric_ticket = probe_rep["tickets"].as_array().is_some_and(|arr| {
        arr.iter().any(|t| {
            t["severity"].as_str() == Some("blocking")
                && t["actual"]
                    .as_str()
                    .is_some_and(|s| s.contains("rubric_digest"))
        })
    });
    assert!(
        has_rubric_ticket,
        "expected authoritative blocking rubric_digest mismatch ticket in probes, got tickets: {}",
        probe_rep["tickets"]
    );

    // Validly signed evidence that does not match this assessment is not independent proof.
    let (sk_hex, policy) = test_key_and_policy();
    sign_scenario_evidence(&mut ev, &sk_hex);
    assert!(verify_scenario_auth(&ev, &policy).is_ok());
    let signed_guard = write_temp_json("rubric-tamper-signed", &serde_json::to_value(&ev).unwrap());
    let policy_guard = write_temp_json(
        "rubric-tamper-policy",
        &serde_json::to_value(&policy).unwrap(),
    );
    opts.scenario_evidence_path = Some(signed_guard.0.clone());
    opts.trust_policy_path = Some(policy_guard.0.clone());
    opts.expected_run_id = Some(ev.assessment_run_id.clone());
    opts.expected_scenario_suite_sha256 = Some(ev.scenario_suite_sha256.clone());
    opts.expected_executable_sha256 = ev.executable_sha256.clone();
    let signed_rep = run_live_probes(&opts).expect("probes with signed evidence");
    assert_eq!(
        signed_rep["verification"]["assessment_context"],
        "local_development"
    );

    // 2. Calibrate: tampered rubric_digest on audit report must be rejected.
    let mut cal_rep = generate_live_report("rubric-cal");
    cal_rep["app"]["commit_sha"] = json!("0123456789abcdef0123456789abcdef01234567");
    attach_valid_scenario_results(&mut cal_rep);
    cal_rep["rubric_digest"] = json!(bogus_rubric);
    let cal = run_calibration(&[cal_rep], None);
    assert!(
        cal.rejected_inputs
            .iter()
            .any(|r| r.reasons.iter().any(|s| s.contains("rubric_digest"))),
        "expected rubric_digest rejection in run_calibration, got {:?}",
        cal.rejected_inputs
    );
}

#[test]
fn tamper_13_fixture_digest() {
    let (mut ev, manifest) = generate_live_scenario_evidence();
    ev.fixture_digest =
        Some("sha256:8888888888888888888888888888888888888888888888888888888888888888".to_string());

    let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
    assert!(
        errs.iter().any(|e| e.contains("fixture_digest mismatch")),
        "expected fixture_digest mismatch, got {errs:?}"
    );
}

#[test]
fn tamper_14_evidence_class() {
    // 1. Promote evidence_class_claimed from integration_mock -> independent_challenge.
    let ctx = ProvenanceContext {
        runner_identity: Some("axp-assess-mock".to_string()),
        launch_context: Some("integration_mock".to_string()),
        deployment_identity: Some("mock".to_string()),
        executable_sha256: Some(TEST_EXE_SHA.to_string()),
        fixture_owned_by_assessor: false,
        has_independent_challenge: false,
        has_cryptographic_trust: false,
    };
    let derived = derive_evidence_class(&ctx, Some(EvidenceClass::IndependentChallenge));
    assert_eq!(derived.derived, EvidenceClass::IntegrationMock);
    assert!(!derived.eligible_for_independent_challenge_credit);
    assert!(
        derived
            .integrity_errors
            .iter()
            .any(|e| e.contains("evidence_class_promotion_rejected")),
        "expected evidence_class_promotion_rejected, got {:?}",
        derived.integrity_errors
    );

    // 2. Semantic rejection when verification.evidence_class = "integration_mock" and status = "verified".
    let mut rep = generate_live_report("ev-class-verify");
    rep["verification"]["evidence_class"] = json!("integration_mock");
    rep["verification"]["status"] = json!("verified");
    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/verification/evidence_class")
                && e.contains("cannot carry verification.status=verified")),
        "expected semantic evidence_class rejection, got {errs:?}"
    );
}

#[test]
fn tamper_15_assurance_level() {
    let mut rep = generate_live_report("assurance-level");
    assert_eq!(rep["verification"]["status"], "self_assessed");

    // Promote status to "verified" without valid signed provenance.
    rep["verification"]["status"] = json!("verified");
    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("verification")
            || e.contains("policy")
            || e.contains("provenance")),
        "expected provenance failure when promoting self_assessed -> verified without trust policy, got {errs:?}"
    );
}

#[test]
fn tamper_16_computed_tier() {
    let mut rep = generate_live_report("computed-tier");
    rep["computed_verdict"]["tier"] = json!("platinum");
    rep["computed_verdict"]["platinum_eligible"] = json!(true);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("/computed_verdict/tier")),
        "expected semantic tier mismatch error, got {errs:?}"
    );
}

#[test]
fn tamper_17_applicability_declarations() {
    let mut rep = generate_live_report("applicability-na");
    let d1_checks = rep["dimensions"]["D1"]["checks"]
        .as_array_mut()
        .expect("D1 checks array");
    let check = d1_checks
        .iter_mut()
        .find(|c| c["id"].as_str() == Some("d1.l0_discovery_document"))
        .expect("d1.l0_discovery_document check");
    check["status"] = json!("not_applicable");
    check["points_awarded"] = json!(0);
    check["points_possible"] = json!(0);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("forged not_applicable")),
        "expected forged not_applicable rejection, got {errs:?}"
    );
}

#[test]
fn tamper_18_friction_counters() {
    let mut rep = generate_live_report("friction-counters");
    attach_valid_scenario_results(&mut rep);
    // Alter scenarios_passed to disagree with the 3 passing scenario_results.
    rep["blind_agent_friction"]["scenarios_passed"] = json!(2);

    let errs =
        derive_and_validate_scenario_counts(&rep).expect_err("counter contradiction must fail");
    assert!(
        errs.iter()
            .any(|e| e.contains("contradictory aggregate counters")
                && e.contains("scenarios_passed")),
        "expected contradictory scenarios_passed error, got {errs:?}"
    );

    let cal = run_calibration(&[rep], None);
    assert!(
        cal.entries.is_empty(),
        "report with contradictory friction counters must not enter freeze-eligible calibration entries"
    );
}
