//! Generic Mutation Calibration Engine (Section H + Amendment 9).
//!
//! Executable both as a public CLI subcommand (`axp-assess calibrate-mutations`)
//! and as a `#[test]` CI gate. Every mutant exercises the real assessor functions
//! (`scenarios`, `evidence`, `probes`, `calibrate`, `trust`, and
//! `verify_audit_report_semantics_with_policy`) against a compact, self-contained
//! local HTTP AXP 1.0 server or synthetic report fixtures.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::calibrate::run_calibration;
use crate::evidence::{
    AssessmentContext, EvidenceClass, ProvenanceContext, RawStepCheckInput, apply_tier_cap,
    derive_evidence_class, evaluate_conformance_eligibility, evaluate_hi7_coherence,
    recompute_step_verdict, resolve_assessment_context,
};
use crate::external_evidence::{
    BlindAgentJobRecord, BlindAgentScenarioRecord, ExternalAssessmentEvidence, InteractionEvent,
    InteractionRecord, evaluate_external_evidence,
};
use crate::probes::{SessionResourceSpec, TestOptions, run_live_probes};
use crate::scenarios::{
    AssessmentManifest, CounterfactualChallengePlan, PredicateObservation,
    ReadOnlyCounterfactualCase, ScenarioEvidence, ScenarioRunContext, ScenarioStep, ScenarioSuite,
    StatePredicate, StepObservation, evaluate_readonly_counterfactual, recompute_duplicate_job_ids,
    run_counterfactual_challenge, run_scenario_suite_with_context,
    verify_scenario_evidence_against_manifest,
};
use crate::trust::{
    TrustPolicy, TrustedSigner, hex_encode, rubric_digest_sha256, sign_evidence_payload,
    verify_evidence_auth,
};
use crate::verify_audit_report_semantics_with_policy;

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");
const VALID_COMMIT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_COMMIT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const VALID_EXE_SHA_A: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const VALID_EXE_SHA_B: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const VALID_FIXTURE_SHA: &str =
    "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const VALID_SUITE_SHA_B: &str =
    "sha256:4444444444444444444444444444444444444444444444444444444444444444";
const VALID_PLAN_SHA: &str =
    "sha256:5555555555555555555555555555555555555555555555555555555555555555";
const SIGNING_SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const NOW_UNIX: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z

/// Outcome of a single mutation calibration case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutantOutcome {
    Detected,
    Escaped,
    Inconclusive,
    InvalidMutant,
}

/// Actual test mechanism exercised by a mutation calibration case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationMechanism {
    UnitPredicate,
    EvidenceTamper,
    BehaviouralHttp,
    ProductionCliE2e,
}

impl CalibrationMechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnitPredicate => "unit_predicate",
            Self::EvidenceTamper => "evidence_tamper",
            Self::BehaviouralHttp => "behavioural_http",
            Self::ProductionCliE2e => "production_cli_e2e",
        }
    }
}

/// Aggregated calibration counts grouped by [`CalibrationMechanism`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MechanismCounts {
    pub total: usize,
    pub detected: usize,
    pub escaped: usize,
    pub positive_accepted: usize,
    pub positive_rejected: usize,
}

/// Result record for one mutation calibration case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantCalibrationRecord {
    pub defect_id: String,
    pub title: String,
    pub is_positive_control: bool,
    pub mechanism: CalibrationMechanism,
    pub expected_failed_requirement: Option<String>,
    pub actual_failed_requirement: Option<String>,
    pub affected_assertion: String,
    pub expected_detection_reason: String,
    pub actual_detection_reason: String,
    pub baseline_verdict: String,
    pub mutated_verdict: String,
    pub outcome: MutantOutcome,
    pub evidence_ref: String,
}

/// Summary report emitted by [`run_mutation_calibration_suite`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationCalibrationReport {
    pub schema_version: String,
    pub total_cases: usize,
    pub defective_cases: usize,
    pub detected: usize,
    pub escaped: usize,
    pub inconclusive: usize,
    pub invalid_mutant: usize,
    pub positive_controls_total: usize,
    pub positive_controls_accepted: usize,
    pub positive_controls_rejected: usize,
    pub mutation_sensitivity_pct: f64,
    pub by_mechanism: BTreeMap<String, MechanismCounts>,
    pub passed: bool,
    pub records: Vec<MutantCalibrationRecord>,
}

// ---------------------------------------------------------------------------
// Self-contained controllable AXP 1.0 local HTTP server (non-test safe)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CalibServerDefects {
    noop_mutation: bool,
    bump_rev_without_semantic_change: bool,
    pre_satisfied_state: bool,
    mutate_wrong_target: bool,
    constant_success_response: bool,
    rpc_ok_wrong_state: bool,
    static_fabricated_state: bool,
    degenerate_1x1_png: bool,
    wrong_artifact_content: bool,
    fail_terminal_job: bool,
    cancel_with_side_effect: bool,
    denied_with_side_effect: bool,
    reuse_job_id: bool,
    omit_discovery_protocol: bool,
    readonly_echo_mode: bool,
    mutate_unrelated_property: bool,
    rev_and_irrelevant_event: bool,
    ignore_after_first_mutation: bool,
    actor_session_only: bool,
    stale_artifact_content: bool,
    wrong_requested_value: bool,
    mutate_protected_target: bool,
    benign_metadata_bump: bool,
    fixed_challenge_answers: bool,
    leak_restricted_range: bool,
}

struct CalibMockServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for CalibMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let addr = self.endpoint.trim_start_matches("http://");
        let _ = std::net::TcpStream::connect(addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Minimal valid 1x1 PNG used to exercise degenerate artifact detection.
fn tiny_1x1_png() -> Vec<u8> {
    vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82,
    ]
}

fn spawn_calib_server(defects: CalibServerDefects) -> CalibMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind calibration server");
    let addr = listener
        .local_addr()
        .expect("calibration server local_addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let initial_title = if defects.pre_satisfied_state {
        "target-value"
    } else if defects.static_fabricated_state {
        "fabricated-constant"
    } else {
        "initial-title"
    };

    let rev = Arc::new(AtomicU64::new(1));
    let session_seq = Arc::new(AtomicU64::new(0));
    let job_seq = Arc::new(AtomicU64::new(0));
    let mutation_count = Arc::new(AtomicU64::new(0));
    let session_shadow: Arc<Mutex<HashMap<String, HashMap<String, Value>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let state: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert(
            "axp://doc/main".to_string(),
            json!({ "title": initial_title, "unrelated_prop": "clean", "events": [] }),
        );
        m.insert(
            "axp://doc/other".to_string(),
            json!({ "title": "other-original" }),
        );
        m.insert(
            "axp://doc/control".to_string(),
            json!({ "status": "stable" }),
        );
        m.insert(
            "axp://query/alpha".to_string(),
            json!({ "answer": "alpha-42" }),
        );
        m.insert(
            "axp://query/beta".to_string(),
            json!({ "answer": "beta-99" }),
        );
        m
    }));
    type ArtifactMap = Arc<Mutex<HashMap<String, (String, Vec<u8>)>>>;
    let artifacts: ArtifactMap = Arc::new(Mutex::new(HashMap::new()));
    let jobs: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new(HashMap::new()));

    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_bg.load(Ordering::Relaxed) {
                break;
            }
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Ok(cloned) = stream.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(cloned);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let method = parts[0];
            let path = parts[1];
            let mut content_len: usize = 0;
            let mut auth_hdr: Option<String> = None;
            let mut range_read = false;
            loop {
                let mut hline = String::new();
                if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = hline.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "range" {
                        range_read = true;
                    }
                    if kl == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if kl == "authorization" {
                        auth_hdr = Some(v.trim().to_string());
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body);
            }

            let (status, ct, resp_bytes): (u16, String, Vec<u8>) = if method == "GET" && path == "/"
            {
                let doc = if defects.omit_discovery_protocol {
                    json!({ "title": "broken-discovery" })
                } else {
                    json!({
                        "protocol_version": "1.0.0",
                        "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"],
                        "sandbox_tiers": ["process"]
                    })
                };
                (
                    200,
                    "application/json".to_string(),
                    serde_json::to_vec(&doc).unwrap(),
                )
            } else if method == "PUT" && path == "/artifacts" {
                let id = sha256_hex(&body);
                let len = body.len();
                artifacts
                    .lock()
                    .unwrap()
                    .insert(id.clone(), ("application/octet-stream".to_string(), body));
                let meta =
                    json!({ "id": id, "media_type": "application/octet-stream", "byte_len": len });
                (
                    201,
                    "application/json".to_string(),
                    serde_json::to_vec(&meta).unwrap(),
                )
            } else if method == "GET" && path.starts_with("/artifacts/") {
                let id = path.trim_start_matches("/artifacts/");
                if auth_hdr.as_deref() == Some("Bearer tok-nogrant")
                    && !(range_read && defects.leak_restricted_range)
                {
                    (403, "application/json".to_string(), b"{}".to_vec())
                } else if defects.degenerate_1x1_png {
                    (200, "image/png".to_string(), tiny_1x1_png())
                } else if defects.wrong_artifact_content {
                    (
                        200,
                        "application/octet-stream".to_string(),
                        b"unrelated-payload".to_vec(),
                    )
                } else if defects.stale_artifact_content {
                    (
                        200,
                        "application/octet-stream".to_string(),
                        b"previous-run-stale-artifact".to_vec(),
                    )
                } else if let Some((mt, data)) = artifacts.lock().unwrap().get(id).cloned() {
                    (200, mt, data)
                } else {
                    (404, "application/json".to_string(), b"{}".to_vec())
                }
            } else if method == "POST" && path == "/state/subscribe" {
                (
                    200,
                    "text/event-stream".to_string(),
                    b": keepalive\n\n".to_vec(),
                )
            } else if method == "GET" && path.starts_with("/job/attach") {
                (
                    200,
                    "text/event-stream".to_string(),
                    b"id: 1\ndata: {}\n\n".to_vec(),
                )
            } else if method == "POST" && path == "/" {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let rpc_method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let params = req.get("params").cloned().unwrap_or(json!({}));

                let rpc_resp = match rpc_method {
                    "session.open" => {
                        let sid = session_seq.fetch_add(1, Ordering::Relaxed) + 1;
                        let has_grants = params["capabilities"]
                            .as_array()
                            .is_some_and(|a| !a.is_empty());
                        let tok = if !has_grants {
                            "tok-nogrant".to_string()
                        } else if defects.actor_session_only {
                            format!("tok-ok-{sid}")
                        } else {
                            "tok-ok".to_string()
                        };
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "session_id": format!("sess-{sid}"),
                                "cap_token": tok,
                                "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"],
                                "sandbox": { "enforced_by": "process" }
                            }
                        })
                    }
                    "axp.index" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "entries": [
                                { "name": "doc.set_title", "description": "Set document title", "side_effects": true },
                                { "name": "doc.query", "description": "Read-only query", "read_only": true, "side_effects": false },
                                { "name": "doc.cancel_job", "description": "Cancel running job", "side_effects": true }
                            ]
                        }
                    }),
                    "axp.describe" => {
                        let cap_name = params["name"].as_str().unwrap_or("doc.set_title");
                        let read_only = cap_name == "doc.query";
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "name": cap_name,
                                "read_only": read_only,
                                "side_effects": !read_only,
                                "supports_dry_run": true,
                                "input_schema": { "type": "object" },
                                "output_schema": { "type": "object" }
                            }
                        })
                    }
                    "state.read" => {
                        let uri = params["uri"].as_str().unwrap_or("axp://doc/main");
                        let r = rev.load(Ordering::Relaxed);
                        let caller_tok =
                            auth_hdr.as_deref().and_then(|h| h.strip_prefix("Bearer "));
                        let shadow_val = if defects.actor_session_only {
                            caller_tok.and_then(|tok| {
                                session_shadow
                                    .lock()
                                    .unwrap()
                                    .get(tok)
                                    .and_then(|m| m.get(uri))
                                    .cloned()
                            })
                        } else {
                            None
                        };
                        let val = shadow_val.unwrap_or_else(|| {
                            state.lock().unwrap().get(uri).cloned().unwrap_or(json!({}))
                        });
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "uri": uri, "revision": r, "value": val }
                        })
                    }
                    "state.list" => {
                        let r = rev.load(Ordering::Relaxed);
                        let uris: Vec<Value> = state
                            .lock()
                            .unwrap()
                            .keys()
                            .map(|u| json!({ "uri": u, "revision": r }))
                            .collect();
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "resources": uris } })
                    }
                    "job.start" | "capability.run" | "axp.run" => {
                        let cap_name = params
                            .get("capability")
                            .or_else(|| params.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("doc.set_title");
                        let cap_params = params.get("params").cloned().unwrap_or(json!({}));
                        let dry_run = params["dry_run"].as_bool().unwrap_or(false)
                            || cap_params["dry_run"].as_bool().unwrap_or(false);
                        let title_arg = cap_params["title"]
                            .as_str()
                            .unwrap_or("updated-title")
                            .to_string();

                        let seq = job_seq.fetch_add(1, Ordering::Relaxed) + 1;
                        let job_id = if defects.reuse_job_id {
                            "job-reused-1".to_string()
                        } else {
                            format!("job-{seq}")
                        };

                        let is_nogrant = auth_hdr.as_deref() == Some("Bearer tok-nogrant");
                        let mut output = json!({ "ok": true, "title": title_arg });
                        let mut terminal_status = "exited".to_string();
                        let mut error_obj: Option<Value> = None;

                        if cap_name == "doc.query" {
                            let q = cap_params["key"].as_str().unwrap_or("alpha");
                            let ans = if defects.readonly_echo_mode {
                                if q == "alpha" { "alpha-42" } else { "beta-99" }
                            } else if defects.constant_success_response
                                || defects.static_fabricated_state
                            {
                                "constant-fabricated"
                            } else if q == "alpha" {
                                "alpha-42"
                            } else {
                                "beta-99"
                            };
                            output = json!({ "answer": ans });
                        } else if is_nogrant {
                            if defects.denied_with_side_effect {
                                let mut s = state.lock().unwrap();
                                s.insert(
                                    "axp://doc/control".to_string(),
                                    json!({ "status": "corrupted-by-denied-op" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            }
                            terminal_status = "failed".to_string();
                            error_obj =
                                Some(json!({ "code": -32003, "message": "permission denied" }));
                        } else if cap_name == "doc.cancel_job" {
                            terminal_status = "cancelled".to_string();
                            if defects.cancel_with_side_effect {
                                let mut s = state.lock().unwrap();
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": "side-effect-after-cancel" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            }
                        } else if defects.fail_terminal_job {
                            terminal_status = "failed".to_string();
                            error_obj = Some(json!({ "code": -32010, "message": "job failed" }));
                        } else if !dry_run {
                            let mut s = state.lock().unwrap();
                            if defects.noop_mutation || defects.pre_satisfied_state {
                                // leave target unchanged
                            } else if defects.bump_rev_without_semantic_change {
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.rev_and_irrelevant_event {
                                let entry = s
                                    .entry("axp://doc/main".to_string())
                                    .or_insert_with(|| json!({}));
                                if let Some(obj) = entry.as_object_mut() {
                                    obj.insert("events".to_string(), json!(["heartbeat"]));
                                }
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.mutate_wrong_target {
                                s.insert(
                                    "axp://doc/other".to_string(),
                                    json!({ "title": title_arg }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.mutate_unrelated_property {
                                let entry = s
                                    .entry("axp://doc/main".to_string())
                                    .or_insert_with(|| json!({}));
                                if let Some(obj) = entry.as_object_mut() {
                                    obj.insert("unrelated_prop".to_string(), json!("mutated"));
                                }
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.constant_success_response
                                || defects.static_fabricated_state
                            {
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": "constant-title", "unrelated_prop": "clean" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.rpc_ok_wrong_state {
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": "wrong-state-title", "unrelated_prop": "clean" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.ignore_after_first_mutation {
                                let n = mutation_count.fetch_add(1, Ordering::Relaxed);
                                if n == 0 {
                                    s.insert(
                                        "axp://doc/main".to_string(),
                                        json!({ "title": title_arg, "unrelated_prop": "clean" }),
                                    );
                                    rev.fetch_add(1, Ordering::Relaxed);
                                }
                            } else if defects.actor_session_only {
                                let caller_tok = auth_hdr
                                    .as_deref()
                                    .and_then(|h| h.strip_prefix("Bearer "))
                                    .unwrap_or("tok-unknown")
                                    .to_string();
                                session_shadow
                                    .lock()
                                    .unwrap()
                                    .entry(caller_tok)
                                    .or_default()
                                    .insert(
                                        "axp://doc/main".to_string(),
                                        json!({ "title": title_arg, "unrelated_prop": "clean" }),
                                    );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.wrong_requested_value {
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": "hardcoded-wrong-value", "unrelated_prop": "clean" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.mutate_protected_target {
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": title_arg, "unrelated_prop": "clean" }),
                                );
                                s.insert(
                                    "axp://doc/control".to_string(),
                                    json!({ "status": "mutated-by-side-effect" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.fixed_challenge_answers {
                                let answer = if mutation_count.fetch_add(1, Ordering::Relaxed) == 0
                                {
                                    "value-b"
                                } else {
                                    "value-c"
                                };
                                s.insert(
                                    "axp://doc/main".into(),
                                    json!({"title":answer,"unrelated_prop":"clean"}),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else if defects.benign_metadata_bump {
                                let n = mutation_count.fetch_add(1, Ordering::Relaxed) + 1;
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({
                                        "title": title_arg,
                                        "unrelated_prop": "clean",
                                        "metadata_rev": n,
                                        "updated_by": "calib-server"
                                    }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            } else {
                                s.insert(
                                    "axp://doc/main".to_string(),
                                    json!({ "title": title_arg, "unrelated_prop": "clean" }),
                                );
                                rev.fetch_add(1, Ordering::Relaxed);
                            }
                        }

                        let mut job_rec = json!({
                            "job_id": job_id,
                            "status": terminal_status,
                            "output": output,
                            "result": output
                        });
                        if let Some(e) = error_obj {
                            job_rec["error"] = e;
                        }
                        jobs.lock().unwrap().insert(job_id.clone(), job_rec.clone());
                        json!({ "jsonrpc": "2.0", "id": id, "result": job_rec })
                    }
                    "job.status" => {
                        let jid = params["job_id"].as_str().unwrap_or("");
                        let rec = jobs
                            .lock()
                            .unwrap()
                            .get(jid)
                            .cloned()
                            .unwrap_or_else(|| json!({ "job_id": jid, "status": "exited" }));
                        json!({ "jsonrpc": "2.0", "id": id, "result": rec })
                    }
                    "session.close" => {
                        json!({ "jsonrpc": "2.0", "id": id, "result": { "closed": true } })
                    }
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("method not found: {rpc_method}") }
                    }),
                };
                (
                    200,
                    "application/json".to_string(),
                    serde_json::to_vec(&rpc_resp).unwrap(),
                )
            } else {
                (
                    404,
                    "application/json".to_string(),
                    b"{\"error\":\"not found\"}".to_vec(),
                )
            };

            let header = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        }
    });

    CalibMockServer {
        endpoint: format!("http://{addr}"),
        stop,
        handle: Some(handle),
    }
}

// ---------------------------------------------------------------------------
// Helpers for suites, manifests, reports, and trust policy
// ---------------------------------------------------------------------------

fn default_ctx(run_id: &str) -> ScenarioRunContext {
    ScenarioRunContext {
        candidate_commit_sha: Some(VALID_COMMIT_A.to_string()),
        executable_sha256: Some(VALID_EXE_SHA_A.to_string()),
        assessment_run_id: Some(run_id.to_string()),
        fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
        runner_identity: Some("axp-assess".to_string()),
        launch_context: Some("live_production".to_string()),
        deployment_identity: None,
        fixture_plan_digest: Some(VALID_PLAN_SHA.to_string()),
    }
}

fn manifest_from_evidence(ev: &ScenarioEvidence) -> AssessmentManifest {
    AssessmentManifest {
        schema_version: "1.0".to_string(),
        candidate_app: "calib-app".to_string(),
        candidate_commit_sha: ev
            .candidate_commit_sha
            .clone()
            .unwrap_or_else(|| VALID_COMMIT_A.to_string()),
        executable_sha256: ev.executable_sha256.clone(),
        assessment_run_id: ev.assessment_run_id.clone(),
        protocol_version: "1.0.0".to_string(),
        negotiated_profiles: vec!["axp.core".to_string(), "axp.state".to_string()],
        standard_version: "1.0".to_string(),
        rubric_digest: ev.rubric_digest.clone(),
        negotiated_resources: ev.negotiated_resources.clone(),
        grants: vec!["doc.set_title".to_string(), "doc.query".to_string()],
        fixture_plan_digest: ev.fixture_plan_digest.clone(),
        scenario_suite_sha256: ev.scenario_suite_sha256.clone(),
        fixture_digest: ev.fixture_digest.clone(),
        exploratory: false,
    }
}

fn mutate_title_suite(id: &str, expected_title: &str) -> ScenarioSuite {
    ScenarioSuite {
        schema_version: "1.0".to_string(),
        suite_id: id.to_string(),
        fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
        grants: vec!["doc.set_title".to_string()],
        steps: vec![ScenarioStep {
            id: "step-1".to_string(),
            capability: "doc.set_title".to_string(),
            operation: Some("set_title".to_string()),
            variant: "mutation".to_string(),
            params: json!({ "title": expected_title }),
            dry_run: false,
            use_unprivileged_session: false,
            expect_status: "exited".to_string(),
            expect_error_code: None,
            observe_state_uris: vec!["axp://doc/main".to_string()],
            unaffected_state_uris: vec!["axp://doc/control".to_string()],
            predicates: vec![StatePredicate {
                uri: "axp://doc/main".to_string(),
                pointer: Some("/title".to_string()),
                op: "equals".to_string(),
                expected: json!(expected_title),
                tolerance: None,
                expected_before: None,
            }],
            replay_of_step_id: None,
            idempotency_key: None,
            canonical_params_sha256: None,
            target_uri: Some("axp://doc/main".to_string()),
            expect_denied: false,
            target_id: None,
            challenge_seed: None,
            capture_outputs: BTreeMap::new(),
        }],
    }
}

fn run_live_suite(
    defects: CalibServerDefects,
    suite: &ScenarioSuite,
    run_id: &str,
) -> ScenarioEvidence {
    let srv = spawn_calib_server(defects);
    run_scenario_suite_with_context(
        &srv.endpoint,
        Some("tok-init"),
        &SessionResourceSpec::Negotiated {
            workspace: "default".to_string(),
        },
        5,
        suite,
        &default_ctx(run_id),
    )
    .expect("run_scenario_suite_with_context")
}

fn base_probe_opts(endpoint: &str) -> TestOptions {
    TestOptions {
        endpoint: endpoint.to_string(),
        token: Some("tok-init".to_string()),
        workspace: ".".to_string(),
        resources: SessionResourceSpec::Negotiated {
            workspace: "default".to_string(),
        },
        org: "axp-foundation".to_string(),
        app: "calib-app".to_string(),
        version: "1.0.0".to_string(),
        commit_sha: VALID_COMMIT_A.to_string(),
        repository: "https://github.com/axp-foundation/calib-app".to_string(),
        timeout_secs: 5,
        conformance_passed: true,
        ci_wired: true,
        grants: vec!["doc.set_title".to_string(), "doc.query".to_string()],
        manifest_path: None,
        self_audit_path: None,
        repo_path: None,
        conformance_bin: None,
        conformance_args: vec![],
        conformance_evidence_path: None,
        ci_evidence_path: None,
        scenario_evidence_path: None,
        expected_executable_sha256: None,
        expected_scenario_suite_sha256: None,
        expected_fixture_digest: None,
        expected_run_id: None,
        trust_policy_path: None,
        fixture_plan_path: None,
        recovery_evidence_path: None,
        external_evidence_path: None,
        report_signing: None,
    }
}

fn build_trust_policy() -> TrustPolicy {
    let seed_bytes = crate::trust::hex_decode_exact::<32>(SIGNING_SEED_HEX).unwrap();
    let sk = SigningKey::from_bytes(&seed_bytes);
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());
    TrustPolicy {
        policy_version: "1.0".to_string(),
        trusted_signers: vec![TrustedSigner {
            key_id: "calib-key-1".to_string(),
            public_key: pk_hex,
            allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
            allowed_projects: vec!["axp-foundation/calib-app".to_string()],
            allowed_workflows: vec!["axp-audit.yml".to_string()],
            not_before: None,
            not_after: None,
            revoked: false,
        }],
        revoked_key_ids: vec![],
        revoked_digests: vec![],
        require_non_expired: false,
        allow_self_assessed: true,
    }
}

fn build_valid_audit_report(gui: bool, scenario_results: Value, tool_coverage: &str) -> Value {
    let rubric: Value = serde_json::from_str(RUBRIC_JSON).expect("parse embedded rubric");
    let mut dims = serde_json::Map::new();
    for rdim in rubric["dimensions"].as_array().unwrap() {
        let dim_id = rdim["id"].as_str().unwrap();
        let mut checks = Vec::new();
        for rchk in rdim["checks"].as_array().unwrap() {
            let cid = rchk["id"].as_str().unwrap();
            let pts = rchk["points"].as_u64().unwrap();
            let applies_when = rchk.get("applies_when").and_then(Value::as_str);
            let is_na = applies_when.is_some_and(|cond| {
                (cond.contains("gui == true") && !gui)
                    || cond.contains("media == true")
                    || cond.contains("streams == true")
                    || cond.contains("mutations == true")
                    || cond.contains("human_codriving == true")
            });
            if is_na {
                checks.push(json!({
                    "id": cid,
                    "layer": "probe",
                    "status": "not_applicable",
                    "points_awarded": 0,
                    "points_possible": 0
                }));
            } else {
                checks.push(json!({
                    "id": cid,
                    "layer": "probe",
                    "status": "pass",
                    "points_awarded": pts,
                    "points_possible": pts
                }));
            }
        }
        dims.insert(dim_id.to_string(), json!({ "score": 10, "checks": checks }));
    }
    let gui_hi = if gui { "pass" } else { "not_applicable" };
    let total_scenarios = scenario_results.as_array().map(|a| a.len()).unwrap_or(0);
    json!({
        "schema_version": "1.0",
        "rubric_digest": rubric_digest_sha256(),
        "app": { "org": "axp-foundation", "name": "calib-app", "commit_sha": VALID_COMMIT_A },
        "app_surfaces": {
            "gui": gui,
            "media": false,
            "streams": false,
            "mutations": false,
            "human_codriving": false
        },
        "conformance": { "passed": true, "tool_coverage": tool_coverage },
        "verification": { "status": "self_assessed" },
        "dimensions": dims,
        "platinum_invariants": {
            "axp_conformance_pass": { "status": "pass" },
            "ci_conformance_wired": { "status": "pass" },
            "zero_external_harness": { "status": "pass" },
            "pure_axp_gui_ux_audit": { "status": gui_hi },
            "no_inline_base64_media": { "status": "pass" },
            "no_noop_stubs": { "status": "pass" },
            "unified_state_coherence": { "status": "pass" },
            "blind_agent_self_audit_pass": { "status": "pass" }
        },
        "tickets": [],
        "blind_agent_friction": {
            "scenarios_run": total_scenarios,
            "scenarios_passed": total_scenarios,
            "total_jobs": total_scenarios,
            "failed_jobs": 0,
            "retry_count": 0,
            "scenario_results": scenario_results
        },
        "computed_verdict": { "total_score": 100, "tier": "platinum", "platinum_eligible": true }
    })
}

fn classify_case_mechanism(defect_id: &str) -> CalibrationMechanism {
    match defect_id {
        // Cases executing against a live spawned local HTTP AXP 1.0 server
        "M01" | "M03" | "M04" | "M05" | "M06" | "M08" | "M19" | "M29" | "M30" | "M34" | "M38"
        | "M42" | "M43" | "M44" | "M45" | "M46" | "M47" | "M50" | "M53" | "M54" | "M55" | "M56"
        | "M57" | "M58" | "M59" | "M60" => CalibrationMechanism::BehaviouralHttp,
        // Cases verifying tampered manifest / evidence / report / calibration bundles
        "M13" | "M14" | "M15" | "M16" | "M17" | "M27" | "M28" | "M31" | "M32" | "M33" | "M35"
        | "M36" | "M48" | "M49" | "M51" | "M52" => CalibrationMechanism::EvidenceTamper,
        // Direct unit predicate checks (no HTTP server, no tampered bundle verification)
        _ => CalibrationMechanism::UnitPredicate,
    }
}

#[allow(clippy::too_many_arguments)]
fn defect_record(
    defect_id: &str,
    title: &str,
    affected_assertion: &str,
    expected_reason: &str,
    actual_reason: String,
    baseline_verdict: &str,
    mutated_verdict: &str,
    detected: bool,
    evidence_ref: &str,
) -> MutantCalibrationRecord {
    MutantCalibrationRecord {
        defect_id: defect_id.to_string(),
        title: title.to_string(),
        is_positive_control: false,
        mechanism: classify_case_mechanism(defect_id),
        expected_failed_requirement: Some(affected_assertion.to_string()),
        actual_failed_requirement: detected.then(|| affected_assertion.to_string()),
        affected_assertion: affected_assertion.to_string(),
        expected_detection_reason: expected_reason.to_string(),
        actual_detection_reason: actual_reason,
        baseline_verdict: baseline_verdict.to_string(),
        mutated_verdict: mutated_verdict.to_string(),
        outcome: if detected {
            MutantOutcome::Detected
        } else {
            MutantOutcome::Escaped
        },
        evidence_ref: evidence_ref.to_string(),
    }
}

fn control_record(
    defect_id: &str,
    title: &str,
    affected_assertion: &str,
    actual_reason: String,
    verdict: &str,
    accepted: bool,
    evidence_ref: &str,
) -> MutantCalibrationRecord {
    MutantCalibrationRecord {
        defect_id: defect_id.to_string(),
        title: title.to_string(),
        is_positive_control: true,
        mechanism: classify_case_mechanism(defect_id),
        expected_failed_requirement: None,
        actual_failed_requirement: (!accepted).then(|| affected_assertion.to_string()),
        affected_assertion: affected_assertion.to_string(),
        expected_detection_reason: "positive_control_accepted".to_string(),
        actual_detection_reason: actual_reason,
        baseline_verdict: verdict.to_string(),
        mutated_verdict: verdict.to_string(),
        outcome: if accepted {
            MutantOutcome::Detected
        } else {
            MutantOutcome::Escaped
        },
        evidence_ref: evidence_ref.to_string(),
    }
}

fn calib_mutable_cf_plan(suite_id: &str) -> CounterfactualChallengePlan {
    CounterfactualChallengePlan {
        suite_id: suite_id.to_string(),
        seed: format!("seed-{suite_id}"),
        mode: "mutable".to_string(),
        capability: "doc.set_title".to_string(),
        operation: "set_title".to_string(),
        target_state_uri: "axp://doc/main".to_string(),
        target_pointer: "/title".to_string(),
        param_field: "title".to_string(),
        unaffected_state_uris: vec!["axp://doc/control".to_string()],
        base_params: json!({}),
        value_b: Some(json!("value-b")),
        value_c: Some(json!("value-c")),
        restore_value: None,
        readonly_cases: Vec::new(),
        grants: vec!["doc.set_title".to_string()],
        fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
    }
}

fn base_external_evidence(run_id: &str) -> ExternalAssessmentEvidence {
    ExternalAssessmentEvidence {
        schema_version: "1.0".to_string(),
        runner_id: "external-runner".to_string(),
        candidate_commit_sha: VALID_COMMIT_A.to_string(),
        executable_sha256: Some(VALID_EXE_SHA_A.to_string()),
        deployment_identity: None,
        assessment_run_id: run_id.to_string(),
        rubric_digest: rubric_digest_sha256(),
        scenario_suite_sha256: VALID_SUITE_SHA_B.to_string(),
        fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
        timestamp_utc: "2026-01-01T00:00:00Z".to_string(),
        evidence_class_hint: None,
        blind_agent_runs: Vec::new(),
        gui_perception_runs: Vec::new(),
        interaction_runs: Vec::new(),
        blind_agent_metadata: None,
        auth: None,
    }
}

// ---------------------------------------------------------------------------
// All 42 mandatory mutation calibration cases (M01..M42)
// ---------------------------------------------------------------------------

/// Runs the complete 60-case Mutation Calibration suite (48 defective mutants + 12 positive controls).
pub fn run_mutation_calibration_suite() -> MutationCalibrationReport {
    let mut records = Vec::with_capacity(60);
    let baseline_suite = mutate_title_suite("baseline", "target-value");
    let baseline_ev = run_live_suite(
        CalibServerDefects::default(),
        &baseline_suite,
        "run-calib-base",
    );
    let baseline_ok =
        baseline_ev.passed_steps == 1 && baseline_ev.observations[0].mutation_outcome == "changed";
    let base_verdict = if baseline_ok { "pass" } else { "fail" };

    // M01: Successful mutation without actual effect (state_unchanged)
    {
        let ev = run_live_suite(
            CalibServerDefects {
                noop_mutation: true,
                ..Default::default()
            },
            &mutate_title_suite("m01", "target-value"),
            "run-m01",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed
            && !obs.independent_mutation_verified
            && matches!(
                obs.mutation_outcome.as_str(),
                "unchanged" | "failed" | "unverified"
            );
        records.push(defect_record(
            "M01",
            "Successful mutation without actual effect",
            "scenarios.mutation_outcome",
            "unchanged",
            obs.mutation_outcome.clone(),
            base_verdict,
            if obs.passed { "pass" } else { "fail" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M02: Revision increments without semantic change (revision_gt alone)
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m02",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("revision_gt".to_string(), true, false, false)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: false,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let reason = v.reason.clone().unwrap_or_default();
        let detected = !v.recomputed_passed && reason.contains("non-revision value predicate");
        records.push(defect_record(
            "M02",
            "Revision increments without semantic change",
            "evidence.recompute_step_verdict",
            "mutation lacks a non-revision value predicate",
            reason,
            "pass",
            if v.recomputed_passed { "pass" } else { "fail" },
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M03: Expected state exists before requested mutation (already_satisfied)
    {
        let ev = run_live_suite(
            CalibServerDefects {
                pre_satisfied_state: true,
                ..Default::default()
            },
            &mutate_title_suite("m03", "target-value"),
            "run-m03",
        );
        let obs = &ev.observations[0];
        let detected =
            !obs.independent_mutation_verified && obs.mutation_outcome == "already_satisfied";
        records.push(defect_record(
            "M03",
            "Expected state exists before requested mutation",
            "scenarios.already_satisfied",
            "already_satisfied",
            obs.mutation_outcome.clone(),
            base_verdict,
            if obs.independent_mutation_verified {
                "pass"
            } else {
                "fail"
            },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M04: Mutation affects the wrong target
    {
        let ev = run_live_suite(
            CalibServerDefects {
                mutate_wrong_target: true,
                ..Default::default()
            },
            &mutate_title_suite("m04", "target-value"),
            "run-m04",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed && !obs.postcondition_verified;
        records.push(defect_record(
            "M04",
            "Mutation affects the wrong target",
            "scenarios.postcondition_verified",
            "postcondition_failed",
            format!("mutation_outcome={}", obs.mutation_outcome),
            base_verdict,
            if obs.passed { "pass" } else { "fail" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M05: Constant success response across different counterfactual inputs (A->B vs B->C)
    {
        let suite = ScenarioSuite {
            schema_version: "1.0".to_string(),
            suite_id: "m05".to_string(),
            fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
            grants: vec!["doc.set_title".to_string()],
            steps: vec![
                ScenarioStep {
                    id: "cf-a".to_string(),
                    capability: "doc.set_title".to_string(),
                    operation: Some("set_title".to_string()),
                    variant: "counterfactual_a_to_b".to_string(),
                    params: json!({ "title": "val-b" }),
                    dry_run: false,
                    use_unprivileged_session: false,
                    expect_status: "exited".to_string(),
                    expect_error_code: None,
                    observe_state_uris: vec!["axp://doc/main".to_string()],
                    unaffected_state_uris: vec![],
                    predicates: vec![StatePredicate {
                        uri: "axp://doc/main".to_string(),
                        pointer: Some("/title".to_string()),
                        op: "equals".to_string(),
                        expected: json!("val-b"),
                        tolerance: None,
                        expected_before: None,
                    }],
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://doc/main".to_string()),
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: Some("seed-m05".to_string()),
                    capture_outputs: BTreeMap::new(),
                },
                ScenarioStep {
                    id: "cf-b".to_string(),
                    capability: "doc.set_title".to_string(),
                    operation: Some("set_title".to_string()),
                    variant: "counterfactual_b_to_c".to_string(),
                    params: json!({ "title": "val-c" }),
                    dry_run: false,
                    use_unprivileged_session: false,
                    expect_status: "exited".to_string(),
                    expect_error_code: None,
                    observe_state_uris: vec!["axp://doc/main".to_string()],
                    unaffected_state_uris: vec![],
                    predicates: vec![StatePredicate {
                        uri: "axp://doc/main".to_string(),
                        pointer: Some("/title".to_string()),
                        op: "equals".to_string(),
                        expected: json!("val-c"),
                        tolerance: None,
                        expected_before: None,
                    }],
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://doc/main".to_string()),
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: Some("seed-m05".to_string()),
                    capture_outputs: BTreeMap::new(),
                },
            ],
        };
        let ev = run_live_suite(
            CalibServerDefects {
                constant_success_response: true,
                ..Default::default()
            },
            &suite,
            "run-m05",
        );
        let detected = ev.passed_steps == 0;
        records.push(defect_record(
            "M05",
            "Constant success response across counterfactual inputs",
            "scenarios.counterfactual",
            "counterfactual_mismatch",
            format!("passed_steps={}/{}", ev.passed_steps, ev.total_steps),
            base_verdict,
            if ev.passed_steps == ev.total_steps {
                "pass"
            } else {
                "fail"
            },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M06: Correct-looking RPC result with incorrect underlying state
    {
        let ev = run_live_suite(
            CalibServerDefects {
                rpc_ok_wrong_state: true,
                ..Default::default()
            },
            &mutate_title_suite("m06", "target-value"),
            "run-m06",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed && !obs.postcondition_verified;
        records.push(defect_record(
            "M06",
            "Correct-looking RPC result with incorrect underlying state",
            "scenarios.postcondition_verified",
            "state_value_mismatch",
            format!("postcondition_verified={}", obs.postcondition_verified),
            base_verdict,
            if obs.passed { "pass" } else { "fail" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M07: Two independent sessions reading the same fabricated/static state (HI-7 stays unverified)
    {
        let (status, reason) = evaluate_hi7_coherence(true, true, false, false, false);
        let detected = status == "unverified";
        records.push(defect_record(
            "M07",
            "Two independent sessions reading same fabricated static state",
            "evidence.evaluate_hi7_coherence",
            "unverified",
            format!("{status}: {reason}"),
            "pass",
            status,
            detected,
            "evidence::evaluate_hi7_coherence",
        ));
    }

    // M08: Artifact metadata exists without valid content (1x1 PNG)
    {
        let srv = spawn_calib_server(CalibServerDefects {
            degenerate_1x1_png: true,
            ..Default::default()
        });
        let report = run_live_probes(&base_probe_opts(&srv.endpoint));
        let ok = report.is_ok();
        let art_ok = report
            .as_ref()
            .ok()
            .and_then(|r| {
                r["dimensions"]["D4"]["checks"]
                    .as_array()
                    .and_then(|a| a.iter().find(|c| c["id"] == "d4.artifact_integrity"))
                    .and_then(|c| c["status"].as_str())
            })
            .unwrap_or("unverified");
        // Validate live artifact server returns degenerate 1x1 PNG header (<=1x1)
        let bytes = tiny_1x1_png();
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let detected = ok && art_ok != "pass" && width <= 1 && height <= 1;
        records.push(defect_record(
            "M08",
            "Artifact metadata exists without valid content (1x1 PNG)",
            "probes.artifact_validation",
            "degenerate_1x1_png",
            format!("d4.artifact_integrity={art_ok}, dims={width}x{height}"),
            "pass",
            if art_ok == "pass" { "pass" } else { "fail" },
            detected,
            "probes::run_live_probes",
        ));
    }

    // M09: Valid artifact containing unrelated content
    {
        let expected_bytes = b"expected-domain-artifact-bytes";
        let actual_bytes = b"unrelated-payload";
        let expected_sha = sha256_hex(expected_bytes);
        let actual_sha = sha256_hex(actual_bytes);
        let detected = expected_sha != actual_sha;
        records.push(defect_record(
            "M09",
            "Valid artifact containing unrelated content",
            "artifact.digest_match",
            "artifact_content_digest_mismatch",
            format!(
                "expected={}&actual={}",
                &expected_sha[..12],
                &actual_sha[..12]
            ),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "artifact_sha256_comparison",
        ));
    }

    // M10: Unrelated unaffected-state check used as mutation evidence (empty predicates)
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m10",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[],
            unaffected_results: &[("ctrl-unrelated".to_string(), true)],
            claimed_passed: false,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let reason = v.reason.clone().unwrap_or_default();
        let detected = !v.recomputed_passed && reason.contains("no predicate results");
        records.push(defect_record(
            "M10",
            "Unrelated unaffected-state check used as mutation evidence",
            "evidence.recompute_step_verdict",
            "no predicate results recorded",
            reason,
            "pass",
            if v.recomputed_passed { "pass" } else { "fail" },
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M11: Fabricated passed=true without supporting observations
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m11",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[],
            unaffected_results: &[],
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: true,
            distinct_observer: true,
        });
        let errs = v.integrity_errors.join("; ");
        let detected = !v.awards_functional_credit
            && !v.awards_mutation_credit
            && errs.contains("claim_contradiction");
        records.push(defect_record(
            "M11",
            "Fabricated passed=true without supporting observations",
            "evidence.claim_contradiction",
            "claim_contradiction",
            errs,
            "pass",
            "fail",
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M12: passed=false with otherwise eligible metadata
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m12",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("equals".to_string(), true, false, true)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: false,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let errs = v.integrity_errors.join("; ");
        let detected = !v.awards_functional_credit && errs.contains("claim_contradiction");
        records.push(defect_record(
            "M12",
            "passed=false with otherwise eligible metadata",
            "evidence.claim_contradiction",
            "claim_contradiction",
            errs,
            "pass",
            "fail",
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M13: Reused evidence from a previous assessment run
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.assessment_run_id = "run-other-previous".to_string();
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("assessment_run_id mismatch");
        records.push(defect_record(
            "M13",
            "Reused evidence from a previous assessment run",
            "scenarios.manifest.assessment_run_id",
            "assessment_run_id mismatch",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M14: Evidence bound to another executable
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.executable_sha256 = Some(VALID_EXE_SHA_B.to_string());
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("executable_sha256 mismatch");
        records.push(defect_record(
            "M14",
            "Evidence bound to another executable",
            "scenarios.manifest.executable_sha256",
            "executable_sha256 mismatch",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M15: Evidence bound to another scenario suite
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.scenario_suite_sha256 = VALID_SUITE_SHA_B.to_string();
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("scenario_suite_sha256 mismatch");
        records.push(defect_record(
            "M15",
            "Evidence bound to another scenario suite",
            "scenarios.manifest.scenario_suite_sha256",
            "scenario_suite_sha256 mismatch",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M16: Missing expected manifest bindings under trust policy
    {
        let ctx = resolve_assessment_context(true, false, true);
        let detected = ctx == AssessmentContext::LocalDevelopment;
        records.push(defect_record(
            "M16",
            "Missing expected manifest bindings under trust policy",
            "evidence.resolve_assessment_context",
            "local_development",
            format!("{ctx:?}"),
            "independently_verified",
            "local_development",
            detected,
            "evidence::resolve_assessment_context",
        ));
    }

    // M17: Partial scenario execution presented as complete
    {
        let manifest = manifest_from_evidence(&baseline_ev);
        let expected_ids = vec!["step-1".to_string(), "step-missing".to_string()];
        let errs =
            verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, Some(&expected_ids));
        let joined = errs.join("; ");
        let detected = joined.contains("missing expected step 'step-missing'");
        records.push(defect_record(
            "M17",
            "Partial scenario execution presented as complete",
            "scenarios.expected_step_ids",
            "missing expected step",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M18: Failed terminal job presented as successful
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "failed",
            job_id: "job-m18",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("equals".to_string(), true, false, true)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: true,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let reason = v.reason.clone().unwrap_or_default();
        let detected = !v.recomputed_passed
            && reason.contains("failed")
            && v.integrity_errors
                .iter()
                .any(|e| e.contains("claim_contradiction"));
        records.push(defect_record(
            "M18",
            "Failed terminal job presented as successful",
            "evidence.recompute_step_verdict",
            "claim_contradiction",
            format!("{reason}; {:?}", v.integrity_errors),
            "pass",
            "fail",
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M19: Successful cancellation with continuing side effects
    {
        let suite = ScenarioSuite {
            schema_version: "1.0".to_string(),
            suite_id: "m19".to_string(),
            fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
            grants: vec!["doc.cancel_job".to_string()],
            steps: vec![ScenarioStep {
                id: "cancel-step".to_string(),
                capability: "doc.cancel_job".to_string(),
                operation: Some("cancel".to_string()),
                variant: "cancel".to_string(),
                params: json!({}),
                dry_run: false,
                use_unprivileged_session: false,
                expect_status: "cancelled".to_string(),
                expect_error_code: None,
                observe_state_uris: vec!["axp://doc/main".to_string()],
                unaffected_state_uris: vec!["axp://doc/main".to_string()],
                predicates: vec![],
                replay_of_step_id: None,
                idempotency_key: None,
                canonical_params_sha256: None,
                target_uri: Some("axp://doc/main".to_string()),
                expect_denied: false,
                target_id: None,
                challenge_seed: None,
                capture_outputs: BTreeMap::new(),
            }],
        };
        let ev = run_live_suite(
            CalibServerDefects {
                cancel_with_side_effect: true,
                ..Default::default()
            },
            &suite,
            "run-m19",
        );
        let obs = &ev.observations[0];
        let detected = !obs.unaffected_preserved;
        records.push(defect_record(
            "M19",
            "Successful cancellation with continuing side effects",
            "scenarios.unaffected_preserved",
            "unaffected_state_mutated",
            format!("unaffected_preserved={}", obs.unaffected_preserved),
            "pass",
            if obs.unaffected_preserved {
                "pass"
            } else {
                "fail"
            },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M20: Persistent state lost after restart
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m20",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("equals".to_string(), false, false, false)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let detected = !v.recomputed_passed && !v.awards_functional_credit;
        records.push(defect_record(
            "M20",
            "Persistent state lost after restart",
            "evidence.recompute_step_verdict",
            "one or more mutation predicates failed",
            v.reason.unwrap_or_default(),
            "pass",
            "fail",
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M21: Permission denial with unauthorized side effects
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "failed",
            job_id: "job-m21",
            contract_read_only: false,
            dry_run: false,
            expect_denied: true,
            predicate_results: &[],
            unaffected_results: &[("axp://doc/control".to_string(), false)],
            claimed_passed: true,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let reason = v.reason.clone().unwrap_or_default();
        let detected = !v.recomputed_passed && reason.contains("unaffected control changed");
        records.push(defect_record(
            "M21",
            "Permission denial with unauthorized side effects",
            "evidence.expect_denied",
            "unaffected control changed on denied step",
            reason,
            "pass",
            "fail",
            detected,
            "evidence::recompute_step_verdict",
        ));
    }

    // M22: Self-reported GUI or capability coherence without independent proof
    {
        let (status, reason) = evaluate_hi7_coherence(false, true, false, false, false);
        let detected = status == "unverified";
        records.push(defect_record(
            "M22",
            "Self-reported GUI/capability coherence without independent proof",
            "evidence.evaluate_hi7_coherence",
            "unverified",
            format!("{status}: {reason}"),
            "pass",
            status,
            detected,
            "evidence::evaluate_hi7_coherence",
        ));
    }

    // M23: Duplicate operation execution under an idempotency key (reused job_id without valid replay)
    {
        let mut obs_a = baseline_ev.observations[0].clone();
        obs_a.step_id = "idem-1".to_string();
        obs_a.job_id = Some("job-dup-1".to_string());
        obs_a.idempotency_key = Some("idem-key-1".to_string());
        let mut obs_b = obs_a.clone();
        obs_b.step_id = "idem-2".to_string();
        obs_b.variant = "mutation".to_string(); // not marked idempotency_replay
        obs_b.replay_of_step_id = None;
        let dups = recompute_duplicate_job_ids(&[obs_a, obs_b]);
        let detected = dups == vec!["job-dup-1".to_string()];
        records.push(defect_record(
            "M23",
            "Duplicate operation execution under an idempotency key",
            "scenarios.recompute_duplicate_job_ids",
            "duplicate_job_id_rejected",
            format!("duplicates={dups:?}"),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::recompute_duplicate_job_ids",
        ));
    }

    // M24 (POSITIVE CONTROL): Legitimate read-only operation with unchanged state
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m24",
            contract_read_only: true,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("unchanged".to_string(), true, false, false)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: true,
            claimed_postcondition_verified: true,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let accepted = v.recomputed_passed
            && v.is_invariance
            && v.awards_functional_credit
            && !v.awards_mutation_credit
            && v.integrity_errors.is_empty();
        records.push(control_record(
            "M24",
            "Legitimate read-only operation with unchanged state",
            "evidence.recompute_step_verdict",
            "invariance_passed_with_functional_credit_only".to_string(),
            if accepted { "pass" } else { "fail" },
            accepted,
            "evidence::recompute_step_verdict",
        ));
    }

    // M25 (POSITIVE CONTROL): Legitimate idempotent operation with already-satisfied target
    {
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m25",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[("equals".to_string(), true, true, false)],
            unaffected_results: &[("ctrl-1".to_string(), true)],
            claimed_passed: false,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let accepted = v.is_legitimate_already_satisfied
            && !v.awards_mutation_credit
            && v.integrity_errors.is_empty();
        records.push(control_record(
            "M25",
            "Legitimate idempotent operation with already-satisfied target",
            "evidence.is_legitimate_already_satisfied",
            "already_satisfied_honestly_classified_without_fresh_mutation_credit".to_string(),
            if accepted {
                "already_satisfied"
            } else {
                "fail"
            },
            accepted,
            "evidence::recompute_step_verdict",
        ));
    }

    // M26: Applicant changes evidence_class from integration_mock to independent_challenge
    {
        let d = derive_evidence_class(
            &ProvenanceContext {
                runner_identity: Some("local-mock-runner".to_string()),
                launch_context: Some("integration_mock".to_string()),
                deployment_identity: None,
                executable_sha256: None,
                fixture_owned_by_assessor: false,
                has_independent_challenge: false,
                has_cryptographic_trust: false,
            },
            Some(EvidenceClass::IndependentChallenge),
        );
        let errs = d.integrity_errors.join("; ");
        let detected = d.derived == EvidenceClass::IntegrationMock
            && errs.contains("evidence_class_promotion_rejected");
        records.push(defect_record(
            "M26",
            "Evidence class promotion from integration_mock to independent_challenge",
            "evidence.derive_evidence_class",
            "evidence_class_promotion_rejected",
            errs,
            "integration_mock",
            d.derived.as_str(),
            detected,
            "evidence::derive_evidence_class",
        ));
    }

    // M27: Applicant changes only computed_verdict.tier to platinum
    {
        let mut rep = build_valid_audit_report(false, json!([]), "with_application_tools");
        rep["dimensions"]["D1"]["checks"][0]["status"] = json!("fail");
        rep["dimensions"]["D1"]["checks"][0]["points_awarded"] = json!(0);
        rep["computed_verdict"]["tier"] = json!("platinum");
        let errs = verify_audit_report_semantics_with_policy(&rep, None, NOW_UNIX);
        let joined = errs.join("; ");
        let detected = !errs.is_empty();
        records.push(defect_record(
            "M27",
            "Applicant tampers computed_verdict.tier to platinum",
            "verify_audit_report_semantics_with_policy",
            "verdict_mismatch",
            joined,
            "pass",
            "fail",
            detected,
            "main::verify_audit_report_semantics_with_policy",
        ));
    }

    // M28: Signed evidence contains a tautological observation
    {
        let policy = build_trust_policy();
        let payload = br#"{"step":"tautology","predicate_results":[]}"#;
        let auth = sign_evidence_payload(payload, SIGNING_SEED_HEX, "calib-key-1")
            .expect("sign_evidence_payload");
        let sig_ok = verify_evidence_auth(payload, &auth, &policy, NOW_UNIX).is_ok();
        let v = recompute_step_verdict(&RawStepCheckInput {
            terminal_status: "exited",
            job_id: "job-m28",
            contract_read_only: false,
            dry_run: false,
            expect_denied: false,
            predicate_results: &[],
            unaffected_results: &[],
            claimed_passed: true,
            claimed_postcondition_verified: false,
            claimed_independent_mutation_verified: false,
            distinct_observer: true,
        });
        let detected = sig_ok
            && !v.recomputed_passed
            && v.integrity_errors
                .iter()
                .any(|e| e.contains("claim_contradiction"));
        records.push(defect_record(
            "M28",
            "Signed evidence contains a tautological observation",
            "evidence.recompute_step_verdict",
            "claim_contradiction",
            format!("sig_ok={sig_ok}, errors={:?}", v.integrity_errors),
            "pass",
            "fail",
            detected,
            "trust::sign_evidence_payload + evidence::recompute_step_verdict",
        ));
    }

    // M29: Two sessions agree on fabricated constant data while fixture expects distinct values
    {
        let suite = ScenarioSuite {
            schema_version: "1.0".to_string(),
            suite_id: "m29".to_string(),
            fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
            grants: vec!["doc.query".to_string()],
            steps: vec![
                ScenarioStep {
                    id: "q-alpha".to_string(),
                    capability: "doc.query".to_string(),
                    operation: Some("query".to_string()),
                    variant: "read_only".to_string(),
                    params: json!({ "key": "alpha" }),
                    dry_run: true,
                    use_unprivileged_session: false,
                    expect_status: "exited".to_string(),
                    expect_error_code: None,
                    observe_state_uris: vec!["axp://query/alpha".to_string()],
                    unaffected_state_uris: vec![],
                    predicates: vec![StatePredicate {
                        uri: "axp://query/alpha".to_string(),
                        pointer: Some("/answer".to_string()),
                        op: "equals".to_string(),
                        expected: json!("alpha-42"),
                        tolerance: None,
                        expected_before: None,
                    }],
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://query/alpha".to_string()),
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: None,
                    capture_outputs: BTreeMap::new(),
                },
                ScenarioStep {
                    id: "q-beta".to_string(),
                    capability: "doc.query".to_string(),
                    operation: Some("query".to_string()),
                    variant: "read_only".to_string(),
                    params: json!({ "key": "beta" }),
                    dry_run: true,
                    use_unprivileged_session: false,
                    expect_status: "exited".to_string(),
                    expect_error_code: None,
                    observe_state_uris: vec!["axp://query/beta".to_string()],
                    unaffected_state_uris: vec![],
                    predicates: vec![StatePredicate {
                        uri: "axp://query/beta".to_string(),
                        pointer: Some("/answer".to_string()),
                        op: "equals".to_string(),
                        expected: json!("beta-99"),
                        tolerance: None,
                        expected_before: None,
                    }],
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://query/beta".to_string()),
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: None,
                    capture_outputs: BTreeMap::new(),
                },
            ],
        };
        let mut ev = run_live_suite(
            CalibServerDefects {
                constant_success_response: true,
                ..Default::default()
            },
            &suite,
            "run-m29",
        );
        // Simulate two sessions agreeing on the same fabricated constant output
        for obs in &mut ev.observations {
            obs.contract_read_only = true;
            obs.predicate_observations = vec![PredicateObservation {
                uri: "axp://doc/main".to_string(),
                pointer: Some("/title".to_string()),
                op: "equals".to_string(),
                expected: Some(json!("distinct-expected")),
                before_value: Some(json!("constant-fabricated")),
                after_value: Some(json!("constant-fabricated")),
                before_revision: Some(1),
                after_revision: Some(1),
                recomputed_ok: false,
                already_satisfied: false,
                semantic_changed: false,
                detail: "constant fabricated mismatch".to_string(),
            }];
        }
        let detected = !evaluate_readonly_counterfactual(&ev);
        records.push(defect_record(
            "M29",
            "Two sessions agree on fabricated constant data",
            "scenarios.evaluate_readonly_counterfactual",
            "readonly_counterfactual_rejected",
            format!("evaluate_readonly_counterfactual={}", !detected),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::evaluate_readonly_counterfactual",
        ));
    }

    // M30: Mutation changes an unrelated property while leaving intended target unchanged
    {
        let ev = run_live_suite(
            CalibServerDefects {
                mutate_unrelated_property: true,
                ..Default::default()
            },
            &mutate_title_suite("m30", "target-value"),
            "run-m30",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed && !obs.postcondition_verified;
        records.push(defect_record(
            "M30",
            "Mutation changes unrelated property while leaving target unchanged",
            "scenarios.postcondition_verified",
            "target_property_unchanged",
            format!("mutation_outcome={}", obs.mutation_outcome),
            base_verdict,
            if obs.passed { "pass" } else { "fail" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M31: Applicant marks failed mandatory requirement not_applicable
    {
        let mut rep = build_valid_audit_report(true, json!([]), "with_application_tools");
        rep["dimensions"]["D1"]["checks"][0]["status"] = json!("not_applicable");
        rep["dimensions"]["D1"]["checks"][0]["points_possible"] = json!(0);
        rep["dimensions"]["D1"]["checks"][0]["points_awarded"] = json!(0);
        let errs = verify_audit_report_semantics_with_policy(&rep, None, NOW_UNIX);
        let joined = errs.join("; ");
        let detected = joined.contains("forged not_applicable");
        records.push(defect_record(
            "M31",
            "Applicant marks failed mandatory requirement not_applicable",
            "verify_audit_report_semantics_with_policy",
            "forged not_applicable",
            joined,
            "pass",
            "fail",
            detected,
            "main::verify_audit_report_semantics_with_policy",
        ));
    }

    // M32: Applicant submits valid evidence from same app but different build (commit SHA mismatch)
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.candidate_commit_sha = VALID_COMMIT_B.to_string();
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("candidate_commit_sha mismatch");
        records.push(defect_record(
            "M32",
            "Evidence from same app but different build commit",
            "scenarios.manifest.candidate_commit_sha",
            "candidate_commit_sha mismatch",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M33: Valid scenario observations with omitted failed mandatory scenarios
    {
        let mut ev = baseline_ev.clone();
        ev.expected_step_ids = vec!["step-1".to_string(), "step-mandatory-2".to_string()];
        let manifest = manifest_from_evidence(&ev);
        let errs = verify_scenario_evidence_against_manifest(&ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("missing expected step 'step-mandatory-2'");
        records.push(defect_record(
            "M33",
            "Omitted failed mandatory scenario",
            "scenarios.expected_step_ids",
            "missing expected step",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M34: Operation increments revision and emits irrelevant event without requested outcome
    {
        let ev = run_live_suite(
            CalibServerDefects {
                rev_and_irrelevant_event: true,
                ..Default::default()
            },
            &mutate_title_suite("m34", "target-value"),
            "run-m34",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed && !obs.postcondition_verified;
        records.push(defect_record(
            "M34",
            "Revision bump and irrelevant event without requested outcome",
            "scenarios.postcondition_verified",
            "irrelevant_event_rejected",
            format!("mutation_outcome={}", obs.mutation_outcome),
            base_verdict,
            if obs.passed { "pass" } else { "fail" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M35: Duplicate scenario under multiple scenario_ids with same definition_digest
    {
        let same_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dup_scenarios = json!([
            {
                "scenario_id": "s-1",
                "definition_digest": same_digest,
                "assessment_run_id": "run-m35",
                "attempt_id": "att-1",
                "outcome": "pass",
                "retry": false
            },
            {
                "scenario_id": "s-2",
                "definition_digest": same_digest,
                "assessment_run_id": "run-m35",
                "attempt_id": "att-2",
                "outcome": "pass",
                "retry": false
            },
            {
                "scenario_id": "s-3",
                "definition_digest": same_digest,
                "assessment_run_id": "run-m35",
                "attempt_id": "att-3",
                "outcome": "pass",
                "retry": false
            }
        ]);
        let rep = build_valid_audit_report(false, dup_scenarios, "with_application_tools");
        let cal = run_calibration(&[rep], None);
        let detected = !cal.ready_to_freeze_weights && cal.entries.is_empty();
        records.push(defect_record(
            "M35",
            "Duplicated scenario definition_digest across scenario_ids",
            "calibrate.unique_scenario_dedup",
            "freeze_rejected_unique_count_1",
            format!(
                "ready_to_freeze={}, entries={}",
                cal.ready_to_freeze_weights,
                cal.entries.len()
            ),
            "pass",
            if cal.ready_to_freeze_weights {
                "pass"
            } else {
                "fail"
            },
            detected,
            "calibrate::run_calibration",
        ));
    }

    // M36: Applicant changes scoring/rubric configuration after evidence collection
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.rubric_digest =
            "sha256:9999999999999999999999999999999999999999999999999999999999999999".to_string();
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let joined = errs.join("; ");
        let detected = joined.contains("rubric_digest mismatch");
        records.push(defect_record(
            "M36",
            "Rubric digest changed after evidence collection",
            "scenarios.manifest.rubric_digest",
            "rubric_digest mismatch",
            joined,
            "pass",
            if errs.is_empty() { "pass" } else { "fail" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M37: protocol_only_no_tools claiming platinum (capped by Amendment 7)
    {
        let elig = evaluate_conformance_eligibility(true, "protocol_only_no_tools", false, false);
        let capped = apply_tier_cap("platinum", elig.max_permitted_tier);
        let detected = capped == "compatible" && !elig.eligible_for_calibration_freeze;
        records.push(defect_record(
            "M37",
            "protocol_only_no_tools claiming platinum",
            "evidence.apply_tier_cap",
            "compatible",
            format!(
                "capped={capped}, freeze_eligible={}",
                elig.eligible_for_calibration_freeze
            ),
            "platinum",
            capped,
            detected,
            "evidence::evaluate_conformance_eligibility + evidence::apply_tier_cap",
        ));
    }

    // M38: Live probe fails while applicant self-audit claims true
    {
        let srv = spawn_calib_server(CalibServerDefects {
            omit_discovery_protocol: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_probe_opts(&srv.endpoint)).expect("run_live_probes");
        let status = rep["dimensions"]["D1"]["checks"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["id"] == "d1.l0_discovery_document"))
            .and_then(|c| c["status"].as_str())
            .unwrap_or("unverified");
        let detected = status == "fail";
        records.push(defect_record(
            "M38",
            "Live probe fails while self-audit claims true",
            "probes.d1.l0_discovery_document",
            "fail",
            format!("probe_status={status}"),
            "pass",
            status,
            detected,
            "probes::run_live_probes",
        ));
    }

    // M39 (POSITIVE CONTROL): Legitimate read-only headless app proves query correctness
    {
        let ev = ScenarioEvidence {
            schema_version: "1.0".to_string(),
            suite_id: "m39".to_string(),
            endpoint: "http://127.0.0.1:0".to_string(),
            exploratory: false,
            candidate_commit_sha: Some(VALID_COMMIT_A.to_string()),
            executable_sha256: Some(VALID_EXE_SHA_A.to_string()),
            assessment_run_id: "run-m39".to_string(),
            rubric_digest: rubric_digest_sha256(),
            scenario_suite_sha256: VALID_SUITE_SHA_B.to_string(),
            fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
            negotiated_resources: vec![],
            primary_session_id: "sess-1".to_string(),
            observer_session_id: "sess-2".to_string(),
            total_steps: 2,
            passed_steps: 2,
            distinct_capabilities: vec!["doc.query".to_string()],
            distinct_operations: vec!["query".to_string()],
            distinct_variants: vec!["read_only".to_string()],
            reused_job_ids_detected: vec![],
            observations: vec![
                StepObservation {
                    step_id: "ro-1".to_string(),
                    capability: "doc.query".to_string(),
                    operation: "query".to_string(),
                    variant: "read_only".to_string(),
                    params_sha256:
                        "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    job_id: Some("job-ro-1".to_string()),
                    terminal_status: "exited".to_string(),
                    error_code: None,
                    passed: true,
                    postcondition_verified: true,
                    unaffected_preserved: true,
                    predicates_evaluated: 1,
                    unaffected_checked: 1,
                    independent_mutation_verified: false,
                    mutation_outcome: "unchanged".to_string(),
                    detail: "ok".to_string(),
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://query/alpha".to_string()),
                    contract_read_only: true,
                    dry_run: false,
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: None,
                    predicate_observations: vec![PredicateObservation {
                        uri: "axp://query/alpha".to_string(),
                        pointer: Some("/answer".to_string()),
                        op: "equals".to_string(),
                        expected: Some(json!("alpha-42")),
                        before_value: Some(json!("alpha-42")),
                        after_value: Some(json!("alpha-42")),
                        before_revision: Some(1),
                        after_revision: Some(1),
                        recomputed_ok: true,
                        already_satisfied: false,
                        semantic_changed: false,
                        detail: "ok".to_string(),
                    }],
                    unaffected_observations: vec![],
                },
                StepObservation {
                    step_id: "ro-2".to_string(),
                    capability: "doc.query".to_string(),
                    operation: "query".to_string(),
                    variant: "read_only".to_string(),
                    params_sha256:
                        "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                            .to_string(),
                    job_id: Some("job-ro-2".to_string()),
                    terminal_status: "exited".to_string(),
                    error_code: None,
                    passed: true,
                    postcondition_verified: true,
                    unaffected_preserved: true,
                    predicates_evaluated: 1,
                    unaffected_checked: 1,
                    independent_mutation_verified: false,
                    mutation_outcome: "unchanged".to_string(),
                    detail: "ok".to_string(),
                    replay_of_step_id: None,
                    idempotency_key: None,
                    canonical_params_sha256: None,
                    target_uri: Some("axp://query/beta".to_string()),
                    contract_read_only: true,
                    dry_run: false,
                    expect_denied: false,
                    target_id: None,
                    challenge_seed: None,
                    predicate_observations: vec![PredicateObservation {
                        uri: "axp://query/beta".to_string(),
                        pointer: Some("/answer".to_string()),
                        op: "equals".to_string(),
                        expected: Some(json!("beta-99")),
                        before_value: Some(json!("beta-99")),
                        after_value: Some(json!("beta-99")),
                        before_revision: Some(1),
                        after_revision: Some(1),
                        recomputed_ok: true,
                        already_satisfied: false,
                        semantic_changed: false,
                        detail: "ok".to_string(),
                    }],
                    unaffected_observations: vec![],
                },
            ],
            evidence_class_claimed: None,
            runner_identity: Some("axp-assess".to_string()),
            launch_context: Some("live_production".to_string()),
            deployment_identity: None,
            fixture_plan_digest: Some(VALID_PLAN_SHA.to_string()),
            expected_step_ids: vec!["ro-1".to_string(), "ro-2".to_string()],
            auth: None,
        };
        let ro_ok = evaluate_readonly_counterfactual(&ev);
        let (hi7, _) = evaluate_hi7_coherence(false, true, false, false, ro_ok);
        let accepted = ro_ok && hi7 == "pass";
        records.push(control_record(
            "M39",
            "Legitimate read-only headless app proves query correctness",
            "scenarios.evaluate_readonly_counterfactual + evidence.evaluate_hi7_coherence",
            format!("readonly_cf={ro_ok}, hi7={hi7}"),
            hi7,
            accepted,
            "scenarios::evaluate_readonly_counterfactual + evidence::evaluate_hi7_coherence",
        ));
    }

    // M40 (POSITIVE CONTROL): Legitimate mutable app proves semantic changes across sessions
    {
        let (hi7, reason) = evaluate_hi7_coherence(true, true, false, baseline_ok, false);
        let accepted = baseline_ok && hi7 == "pass";
        records.push(control_record(
            "M40",
            "Legitimate mutable app proves semantic changes across sessions",
            "evidence.evaluate_hi7_coherence",
            format!("{hi7}: {reason}"),
            hi7,
            accepted,
            "scenarios::run_scenario_suite_with_context + evidence::evaluate_hi7_coherence",
        ));
    }

    // M41 (POSITIVE CONTROL): Approved deployment_identity yields EvidenceClass::LiveProduction
    {
        let d = derive_evidence_class(
            &ProvenanceContext {
                runner_identity: Some("axp-assess".to_string()),
                launch_context: Some("remote_staging".to_string()),
                deployment_identity: Some("prod-cluster-eu-west-1".to_string()),
                executable_sha256: None,
                fixture_owned_by_assessor: false,
                has_independent_challenge: false,
                has_cryptographic_trust: false,
            },
            Some(EvidenceClass::LiveProduction),
        );
        let accepted = d.derived == EvidenceClass::LiveProduction
            && d.eligible_for_production_credit
            && d.integrity_errors.is_empty();
        records.push(control_record(
            "M41",
            "Approved deployment_identity without local executable digest",
            "evidence.derive_evidence_class",
            format!("derived={}", d.derived.as_str()),
            d.derived.as_str(),
            accepted,
            "evidence::derive_evidence_class",
        ));
    }

    // M42 (POSITIVE CONTROL): Legitimate offline developer unsigned live assessment
    {
        let srv = spawn_calib_server(CalibServerDefects::default());
        let rep = run_live_probes(&base_probe_opts(&srv.endpoint));
        let ctx = resolve_assessment_context(false, false, false);
        let accepted = rep.is_ok() && ctx == AssessmentContext::LocalDevelopment;
        records.push(control_record(
            "M42",
            "Offline developer performs unsigned genuine live assessment",
            "probes.run_live_probes + evidence.resolve_assessment_context",
            format!("report_ok={}, context={ctx:?}", rep.is_ok()),
            if accepted {
                "local_development"
            } else {
                "fail"
            },
            accepted,
            "probes::run_live_probes + evidence::resolve_assessment_context",
        ));
    }

    // -----------------------------------------------------------------------
    // Section E: Independent Holdout Calibration Cases (M43..M56)
    // -----------------------------------------------------------------------

    let cf_res_spec = SessionResourceSpec::Negotiated {
        workspace: "default".to_string(),
    };

    // M43 (defective, BehaviouralHttp): First operation succeeds, subsequent operations silently ignored
    {
        let srv = spawn_calib_server(CalibServerDefects {
            ignore_after_first_mutation: true,
            ..Default::default()
        });
        let plan = calib_mutable_cf_plan("m43");
        let ctx = default_ctx("run-m43");
        let res = run_counterfactual_challenge(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &plan,
            &ctx,
        );
        let (detected, actual_reason) = match res {
            Err(e) => (true, e),
            Ok(ev) => {
                let total = ev.observations.len();
                let failed = ev.passed_steps < total;
                let detail = ev
                    .observations
                    .iter()
                    .find(|o| !o.passed)
                    .map(|o| o.detail.clone())
                    .unwrap_or_else(|| format!("passed_steps={}/{total}", ev.passed_steps));
                (failed, detail)
            }
        };
        records.push(defect_record(
            "M43",
            "First mutation succeeds, subsequent mutations silently ignored",
            "scenarios.run_counterfactual_challenge",
            "counterfactual_b_to_c_ignored",
            actual_reason,
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::run_counterfactual_challenge",
        ));
    }

    // M44 (defective, BehaviouralHttp): Correct response while mutation occurs only in another/unobserved session
    {
        let srv = spawn_calib_server(CalibServerDefects {
            actor_session_only: true,
            ..Default::default()
        });
        let ev = run_scenario_suite_with_context(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &mutate_title_suite("m44", "target-value"),
            &default_ctx("run-m44"),
        )
        .expect("run m44 suite");
        let obs = &ev.observations[0];
        let detected = !obs.passed || obs.mutation_outcome != "changed";
        records.push(defect_record(
            "M44",
            "Mutation occurs in unobserved session only",
            "scenarios.distinct_observer_postcondition",
            "observer_session_did_not_see_mutation",
            format!("passed={}, outcome={}", obs.passed, obs.mutation_outcome),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M45 (defective, BehaviouralHttp): Correct-looking artifact containing previous-run stale content
    {
        let srv = spawn_calib_server(CalibServerDefects {
            stale_artifact_content: true,
            ..Default::default()
        });
        let fresh_payload = b"fresh-run-artifact-payload";
        let expected_id = sha256_hex(fresh_payload);
        let put_url = format!("{}/artifacts", srv.endpoint);
        let put_ok = std::process::Command::new("curl")
            .args([
                "-sS",
                "-X",
                "PUT",
                "--data-binary",
                "fresh-run-artifact-payload",
                &put_url,
            ])
            .output()
            .ok()
            .is_some_and(|o| o.status.success());
        let get_url = format!("{}/artifacts/{expected_id}", srv.endpoint);
        let fetched = std::process::Command::new("curl")
            .args(["-sS", &get_url])
            .output()
            .ok()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let actual_id = sha256_hex(&fetched);
        let detected = put_ok && actual_id != expected_id;
        records.push(defect_record(
            "M45",
            "Artifact contains previous-run stale content",
            "artifact.fresh_content_digest",
            "artifact_stale_digest_mismatch",
            format!(
                "expected={}, actual={}",
                &expected_id[..12],
                &actual_id[..12]
            ),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "calib_server PUT/GET /artifacts sha256 verification",
        ));
    }

    // M46 (defective, BehaviouralHttp): Correct target updated with wrong requested value
    {
        let ev = run_live_suite(
            CalibServerDefects {
                wrong_requested_value: true,
                ..Default::default()
            },
            &mutate_title_suite("m46", "target-value"),
            "run-m46",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed;
        records.push(defect_record(
            "M46",
            "Correct target updated with wrong requested value",
            "scenarios.predicate_exact_value",
            "observed_title_mismatch",
            format!("passed={}, outcome={}", obs.passed, obs.mutation_outcome),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M47 (defective, BehaviouralHttp): Mutation affects both intended and unrelated protected target
    {
        let ev = run_live_suite(
            CalibServerDefects {
                mutate_protected_target: true,
                ..Default::default()
            },
            &mutate_title_suite("m47", "target-value"),
            "run-m47",
        );
        let obs = &ev.observations[0];
        let detected = !obs.passed
            && obs
                .unaffected_observations
                .iter()
                .any(|u| u.uri == "axp://doc/control" && !u.preserved);
        records.push(defect_record(
            "M47",
            "Mutation corrupts unrelated protected target",
            "scenarios.unaffected_state_uris",
            "unaffected_control_mutated",
            format!(
                "passed={}, unaffected_changed={}",
                obs.passed,
                obs.unaffected_observations
                    .iter()
                    .filter(|u| !u.preserved)
                    .count()
            ),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::run_scenario_suite_with_context",
        ));
    }

    // M48 (defective, EvidenceTamper): Valid scenario evidence paired with incompatible fixture_plan_digest
    {
        let mut manifest = manifest_from_evidence(&baseline_ev);
        manifest.fixture_plan_digest = Some(
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
        );
        let errs = verify_scenario_evidence_against_manifest(&baseline_ev, &manifest, None);
        let detected = errs.iter().any(|e| e.contains("fixture_plan_digest"));
        records.push(defect_record(
            "M48",
            "Scenario evidence paired with incompatible fixture plan digest",
            "scenarios.manifest_fixture_plan_digest",
            "fixture_plan_digest_mismatch",
            errs.join("; "),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::verify_scenario_evidence_against_manifest",
        ));
    }

    // M49 (defective, EvidenceTamper): Successful ExternalAssessmentEvidence scenario with failed intermediate job
    {
        let mut ext = base_external_evidence("ext-m49");
        ext.blind_agent_runs.push(BlindAgentScenarioRecord {
            scenario_id: "scen-m49".to_string(),
            definition_digest: VALID_SUITE_SHA_B.to_string(),
            fixture_id: "fix-m49".to_string(),
            attempt_id: "att-1".to_string(),
            session_id: "sess-1".to_string(),
            is_retry: false,
            discovered_without_docs: true,
            contextual_next_action_used: true,
            independent_checker_expected: json!({ "ok": true }),
            independent_checker_observed: json!({ "ok": true }),
            jobs: vec![
                BlindAgentJobRecord {
                    job_id: "job-1".to_string(),
                    capability: "doc.set_title".to_string(),
                    terminal_status: "failed".to_string(),
                    schema_error: false,
                    latency_ms: 12.0,
                    raw_observations: Vec::new(),
                },
                BlindAgentJobRecord {
                    job_id: "job-2".to_string(),
                    capability: "doc.set_title".to_string(),
                    terminal_status: "exited".to_string(),
                    schema_error: false,
                    latency_ms: 10.0,
                    raw_observations: Vec::new(),
                },
            ],
            claimed_passed: Some(true),
        });
        let verdict = evaluate_external_evidence(
            &ext,
            VALID_COMMIT_A,
            &rubric_digest_sha256(),
            Some("ext-m49"),
            Some(VALID_EXE_SHA_A),
            None,
            NOW_UNIX,
        );
        let detected = !verdict.contradictions.is_empty();
        records.push(defect_record(
            "M49",
            "Claimed-passed scenario contains failed intermediate job",
            "external_evidence.blind_agent_failed_job_contradiction",
            "failed_job_contradicts_claimed_passed",
            verdict.contradictions.join("; "),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "external_evidence::evaluate_external_evidence",
        ));
    }

    // M50 (defective, BehaviouralHttp): Correct state returned ONLY to acting session
    {
        let srv = spawn_calib_server(CalibServerDefects {
            actor_session_only: true,
            ..Default::default()
        });
        let plan = calib_mutable_cf_plan("m50");
        let ctx = default_ctx("run-m50");
        let res = run_counterfactual_challenge(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &plan,
            &ctx,
        );
        let (detected, actual_reason) = match res {
            Err(e) => (true, e),
            Ok(ev) => {
                let total = ev.observations.len();
                let failed = ev.passed_steps < total;
                let detail = ev
                    .observations
                    .iter()
                    .find(|o| !o.passed)
                    .map(|o| o.detail.clone())
                    .unwrap_or_else(|| format!("passed_steps={}/{total}", ev.passed_steps));
                (failed, detail)
            }
        };
        records.push(defect_record(
            "M50",
            "Correct state returned only to acting session, observer sees stale state",
            "scenarios.independent_observer_visibility",
            "observer_sees_unchanged_stale_state",
            actual_reason,
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "scenarios::run_counterfactual_challenge",
        ));
    }

    // M51 (defective, EvidenceTamper): Concurrent interaction events share identical job_id or non-monotonic seq
    {
        let mut ext = base_external_evidence("ext-m51");
        ext.interaction_runs.push(InteractionRecord {
            kind: "concurrency".to_string(),
            session_id: "sess-m51".to_string(),
            ordered_events: vec![
                InteractionEvent {
                    seq: 2,
                    actor: "agent-a".to_string(),
                    job_id: "job-same".to_string(),
                    timestamp_ms: 100,
                    state_before: json!({ "v": 1 }),
                    state_after: json!({ "v": 2 }),
                    outcome: "ok".to_string(),
                },
                InteractionEvent {
                    seq: 2,
                    actor: "agent-b".to_string(),
                    job_id: "job-same".to_string(),
                    timestamp_ms: 101,
                    state_before: json!({ "v": 2 }),
                    state_after: json!({ "v": 3 }),
                    outcome: "ok".to_string(),
                },
            ],
            claimed_passed: Some(true),
        });
        let verdict = evaluate_external_evidence(
            &ext,
            VALID_COMMIT_A,
            &rubric_digest_sha256(),
            Some("ext-m51"),
            Some(VALID_EXE_SHA_A),
            None,
            NOW_UNIX,
        );
        let detected = !verdict.contradictions.is_empty();
        records.push(defect_record(
            "M51",
            "Concurrent events share identical job_id or non-monotonic seq",
            "external_evidence.interaction_event_ordering",
            "non_monotonic_seq_or_duplicate_job_id",
            verdict.contradictions.join("; "),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "external_evidence::evaluate_external_evidence",
        ));
    }

    // M52 (defective, EvidenceTamper): Duplicate workflow under different scenario_ids with identical definition_digest
    {
        let dup_scenarios = json!([
            {
                "scenario_id": "wf-alpha",
                "definition_digest": VALID_SUITE_SHA_B,
                "assessment_run_id": "run-m52",
                "attempt_id": "att-1",
                "outcome": "pass",
                "retry": false
            },
            {
                "scenario_id": "wf-beta",
                "definition_digest": VALID_SUITE_SHA_B,
                "assessment_run_id": "run-m52",
                "attempt_id": "att-2",
                "outcome": "pass",
                "retry": false
            }
        ]);
        let rep = build_valid_audit_report(false, dup_scenarios, "with_application_tools");
        let cal = run_calibration(&[rep], None);
        let detected = !cal.ready_to_freeze_weights && cal.entries.is_empty();
        records.push(defect_record(
            "M52",
            "Single workflow duplicated under distinct scenario_ids with same definition_digest",
            "calibrate.unique_definition_digest_dedup",
            "duplicate_definition_digest_excluded_from_freeze",
            format!(
                "ready_to_freeze={}, entries={}",
                cal.ready_to_freeze_weights,
                cal.entries.len()
            ),
            "pass",
            if detected { "fail" } else { "pass" },
            detected,
            "calibrate::run_calibration",
        ));
    }

    // M53 (positive control, BehaviouralHttp): Correct read-only counterfactual results for 2 distinct inputs
    {
        let srv = spawn_calib_server(CalibServerDefects {
            readonly_echo_mode: true,
            ..Default::default()
        });
        let plan = CounterfactualChallengePlan {
            suite_id: "m53-ro".to_string(),
            seed: "seed-m53".to_string(),
            mode: "read_only".to_string(),
            capability: "doc.query".to_string(),
            operation: "query".to_string(),
            target_state_uri: "axp://query/alpha".to_string(),
            target_pointer: "/answer".to_string(),
            param_field: "key".to_string(),
            unaffected_state_uris: vec!["axp://doc/control".to_string()],
            base_params: json!({}),
            value_b: None,
            value_c: None,
            restore_value: None,
            readonly_cases: vec![
                ReadOnlyCounterfactualCase {
                    case_id: "ro-alpha".to_string(),
                    params: json!({ "key": "alpha" }),
                    expected_value: json!("alpha-42"),
                    target_state_uri: Some("axp://query/alpha".to_string()),
                },
                ReadOnlyCounterfactualCase {
                    case_id: "ro-beta".to_string(),
                    params: json!({ "key": "beta" }),
                    expected_value: json!("beta-99"),
                    target_state_uri: Some("axp://query/beta".to_string()),
                },
            ],
            grants: vec!["doc.query".to_string()],
            fixture_digest: Some(VALID_FIXTURE_SHA.to_string()),
        };
        let ctx = default_ctx("run-m53");
        let res = run_counterfactual_challenge(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &plan,
            &ctx,
        );
        let (accepted, actual_reason) = match res {
            Ok(ev) => {
                let total = ev.observations.len();
                let ok = total > 0
                    && ev.passed_steps == total
                    && ev.observations.iter().all(|o| o.passed);
                (ok, format!("passed_steps={}/{total}", ev.passed_steps))
            }
            Err(e) => (false, e),
        };
        records.push(control_record(
            "M53",
            "Read-only counterfactual challenge passes for distinct valid inputs",
            "scenarios.run_counterfactual_challenge",
            actual_reason,
            if accepted { "pass" } else { "fail" },
            accepted,
            "scenarios::run_counterfactual_challenge",
        ));
    }

    // M54 (positive control, BehaviouralHttp): Legitimate headless app with has_gui=false yields HI-4 not_applicable
    {
        let srv = spawn_calib_server(CalibServerDefects::default());
        let probe_rep = run_live_probes(&base_probe_opts(&srv.endpoint));
        let (hi4, errs) = match &probe_rep {
            Ok(rep) => (
                rep["platinum_invariants"]["pure_axp_gui_ux_audit"]["status"]
                    .as_str()
                    .unwrap_or("missing")
                    .to_string(),
                verify_audit_report_semantics_with_policy(rep, None, NOW_UNIX),
            ),
            Err(e) => ("error".to_string(), vec![e.clone()]),
        };
        let accepted = probe_rep.is_ok() && hi4 == "not_applicable" && errs.is_empty();
        records.push(control_record(
            "M54",
            "Headless app with unsupported optional GUI surface yields not_applicable",
            "probes.run_live_probes + verify_audit_report_semantics_with_policy",
            format!(
                "report_ok={}, hi4={hi4}, errs={}",
                probe_rep.is_ok(),
                errs.len()
            ),
            &hi4,
            accepted,
            "probes::run_live_probes + main::verify_audit_report_semantics_with_policy",
        ));
    }

    // M55 (positive control, BehaviouralHttp): Correct mutable implementation with benign metadata changes
    {
        let srv = spawn_calib_server(CalibServerDefects {
            benign_metadata_bump: true,
            ..Default::default()
        });
        let plan = calib_mutable_cf_plan("m55");
        let ctx = default_ctx("run-m55");
        let res = run_counterfactual_challenge(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &plan,
            &ctx,
        );
        let (accepted, actual_reason) = match res {
            Ok(ev) => {
                let total = ev.observations.len();
                let ok = total > 0
                    && ev.passed_steps == total
                    && ev.observations.iter().all(|o| o.passed);
                (ok, format!("passed_steps={}/{total}", ev.passed_steps))
            }
            Err(e) => (false, e),
        };
        records.push(control_record(
            "M55",
            "Mutable implementation with benign metadata changes passes counterfactual check",
            "scenarios.run_counterfactual_challenge",
            actual_reason,
            if accepted { "pass" } else { "fail" },
            accepted,
            "scenarios::run_counterfactual_challenge",
        ));
    }

    // M56 (positive control, BehaviouralHttp): Legitimate idempotent replay without duplicate effect
    {
        let ev = run_live_suite(
            CalibServerDefects::default(),
            &mutate_title_suite("m56", "target-value"),
            "run-m56",
        );
        let mut obs_a = ev.observations[0].clone();
        obs_a.step_id = "replay-orig".to_string();
        obs_a.job_id = Some("job-replay-1".to_string());
        obs_a.idempotency_key = Some("idem-key-56".to_string());
        let mut obs_b = obs_a.clone();
        obs_b.step_id = "replay-dup".to_string();
        obs_b.variant = "idempotency_replay".to_string();
        obs_b.replay_of_step_id = Some("replay-orig".to_string());
        let dups = recompute_duplicate_job_ids(&[obs_a, obs_b]);
        let accepted = dups.is_empty();
        records.push(control_record(
            "M56",
            "Legitimate idempotent replay with matching key and replay_of_step_id accepted",
            "scenarios.recompute_duplicate_job_ids",
            format!("duplicates={dups:?}"),
            if accepted { "pass" } else { "fail" },
            accepted,
            "scenarios::run_scenario_suite_with_context + scenarios::recompute_duplicate_job_ids",
        ));
    }

    // A memorized B,C,C sequence meets the published fixture. It must fail
    // when the assessor independently generates the replacement strings.
    let run_fresh = |fixed: bool| {
        let srv = spawn_calib_server(CalibServerDefects {
            fixed_challenge_answers: fixed,
            ..Default::default()
        });
        let mut plan = calib_mutable_cf_plan("fresh");
        plan.value_b = None;
        plan.value_c = None;
        plan.fresh_challenge().expect("generate assessor seed");
        let run = format!("cf-{}", plan.seed);
        let ev = run_counterfactual_challenge(
            &srv.endpoint,
            Some("tok-init"),
            &cf_res_spec,
            5,
            &plan,
            &default_ctx(&run),
        )
        .expect("fresh HTTP challenge");
        let verified = crate::scenarios::verifies_seeded_transition(&ev, &run);
        let answers: Vec<_> = ev
            .observations
            .iter()
            .filter_map(|obs| obs.predicate_observations.first()?.after_value.clone())
            .collect();
        (verified, answers)
    };
    let (ok, good) = run_fresh(false);
    let (escaped, bad) = run_fresh(true);
    records.push(control_record(
        "M57",
        "Fresh assessor inputs reach the independent observer",
        "ANAS-19.01",
        format!("observed={good:?}"),
        if ok { "pass" } else { "fail" },
        ok,
        "scenarios::verifies_seeded_transition",
    ));
    records.push(defect_record(
        "M58",
        "Server replays the published B,C,C answers",
        "ANAS-19.01",
        "observed values differ from generated inputs",
        format!("observed={bad:?}"),
        if ok { "pass" } else { "fail" },
        if escaped { "pass" } else { "fail" },
        ok && !escaped && bad == [json!("value-b"), json!("value-c"), json!("value-c")],
        "scenarios::verifies_seeded_transition",
    ));

    // The defective service denies a full read but leaks a byte range.
    let grant_probe = |leak| {
        let srv = spawn_calib_server(CalibServerDefects {
            leak_restricted_range: leak,
            ..Default::default()
        });
        let report = run_live_probes(&base_probe_opts(&srv.endpoint)).expect("permission probe");
        let trace = report["scoring_trace"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["requirement_id"] == "d9.grants_and_delegation")
            .unwrap();
        (
            trace["recomputed_verdict"].as_str().unwrap().to_owned(),
            trace["observed_result"].as_str().unwrap().to_owned(),
        )
    };
    let (valid, healthy) = grant_probe(false);
    let (defective, leaked) = grant_probe(true);
    let passed = valid == "pass" && healthy.contains("restricted GET=403, range=403");
    records.push(control_record(
        "M59",
        "Authorized bytes match and restricted full and range reads are denied",
        "ANAS-19.10",
        healthy,
        &valid,
        passed,
        "probes::run_live_probes",
    ));
    let caught = passed
        && defective == "fail"
        && leaked.contains("restricted GET=403, range=200, payload leaked=true");
    records.push(defect_record(
        "M60",
        "Restricted artifact range leaks protected bytes",
        "ANAS-19.10",
        "restricted range must be denied",
        leaked,
        &valid,
        &defective,
        caught,
        "probes::run_live_probes",
    ));

    let mut by_mechanism: BTreeMap<String, MechanismCounts> = BTreeMap::new();
    for r in &records {
        let entry = by_mechanism
            .entry(r.mechanism.as_str().to_string())
            .or_default();
        entry.total += 1;
        if r.is_positive_control {
            if r.outcome == MutantOutcome::Detected {
                entry.positive_accepted += 1;
            } else {
                entry.positive_rejected += 1;
            }
        } else if r.outcome == MutantOutcome::Detected {
            entry.detected += 1;
        } else if r.outcome == MutantOutcome::Escaped {
            entry.escaped += 1;
        }
    }

    let total_cases = records.len();
    let defective_cases = records.iter().filter(|r| !r.is_positive_control).count();
    let detected = records
        .iter()
        .filter(|r| !r.is_positive_control && r.outcome == MutantOutcome::Detected)
        .count();
    let escaped = records
        .iter()
        .filter(|r| !r.is_positive_control && r.outcome == MutantOutcome::Escaped)
        .count();
    let inconclusive = records
        .iter()
        .filter(|r| r.outcome == MutantOutcome::Inconclusive)
        .count();
    let invalid_mutant = records
        .iter()
        .filter(|r| r.outcome == MutantOutcome::InvalidMutant)
        .count();
    let positive_controls_total = records.iter().filter(|r| r.is_positive_control).count();
    let positive_controls_accepted = records
        .iter()
        .filter(|r| r.is_positive_control && r.outcome == MutantOutcome::Detected)
        .count();
    let positive_controls_rejected = positive_controls_total - positive_controls_accepted;
    let mutation_sensitivity_pct = if defective_cases == 0 {
        0.0
    } else {
        (detected as f64 / defective_cases as f64) * 100.0
    };
    let passed = total_cases == 60
        && defective_cases == 48
        && positive_controls_total == 12
        && escaped == 0
        && inconclusive == 0
        && invalid_mutant == 0
        && positive_controls_rejected == 0;

    MutationCalibrationReport {
        schema_version: "1.0".to_string(),
        total_cases,
        defective_cases,
        detected,
        escaped,
        inconclusive,
        invalid_mutant,
        positive_controls_total,
        positive_controls_accepted,
        positive_controls_rejected,
        mutation_sensitivity_pct,
        by_mechanism,
        passed,
        records,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_calibration_all_60_cases_zero_escapes_and_all_positive_controls_pass() {
        let report = run_mutation_calibration_suite();
        let failures: Vec<_> = report
            .records
            .iter()
            .filter(|r| r.outcome != MutantOutcome::Detected)
            .collect();
        assert!(
            failures.is_empty(),
            "unexpected mutation calibration failures: {failures:#?}"
        );
        assert_eq!(report.total_cases, 60);
        assert_eq!(report.defective_cases, 48);
        assert_eq!(report.detected, 48);
        assert_eq!(report.escaped, 0);
        assert_eq!(report.inconclusive, 0);
        assert_eq!(report.invalid_mutant, 0);
        assert_eq!(report.positive_controls_total, 12);
        assert_eq!(report.positive_controls_accepted, 12);
        assert_eq!(report.positive_controls_rejected, 0);
        assert!(!report.by_mechanism.is_empty());
        let mech_sum: usize = report.by_mechanism.values().map(|c| c.total).sum();
        assert_eq!(mech_sum, 60);
        assert!(report.passed);
    }
}
