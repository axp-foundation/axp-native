//! Closure verification test suite covering:
//! - Section F: Legacy report downgrade & missing-field handling (9 cases)
//! - Section G: `scoring_trace` recomputation tamper tests (10 cases)
//! - Section C: Real compiled CLI `run-counterfactual` E2E against an in-process AXP 1.0 server (5 cases)
//! - Section H: Cross-entry-point compiled CLI consistency (`test` -> `verify` -> `explain` -> `calibrate`)

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use crate::calibrate::run_calibration;
use crate::evidence::{RawStepCheckInput, recompute_step_verdict};
use crate::probes::run_live_probes;
use crate::probes::tests::{MockDefects, base_test_opts, spawn_mock_axp_server};
use crate::trust::{TrustPolicy, TrustedSigner, hex_encode, rubric_digest_sha256, sign_report};
use crate::verify_audit_report_semantics_with_policy;

const TEST_SIGN_KEY_BYTE: u8 = 0x57;
const TEST_KEY_ID: &str = "closure-test-key-1";
const TEST_ISSUER: &str = "https://token.actions.githubusercontent.com";
const TEST_PROJECT: &str = "axp-foundation/closure-demo";
const TEST_WORKFLOW: &str = ".github/workflows/axp-assess.yml";
const TEST_NOW_UNIX: u64 = 1_760_000_000;
const TEST_VALID_UNTIL: &str = "2099-01-01T00:00:00Z";
const TEST_RUN_ID: &str = "run-closure-suite-001";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp_file(label: &str, ext: &str) -> TempFileGuard {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "axp-closure-{label}-{}-{seq}.{ext}",
        std::process::id()
    ));
    TempFileGuard(path)
}

fn write_temp_json(label: &str, value: &Value) -> TempFileGuard {
    let guard = temp_file(label, "json");
    fs::write(
        &guard.0,
        serde_json::to_string_pretty(value).expect("serialize temp json"),
    )
    .expect("write temp json");
    guard
}

fn axp_assess_bin() -> PathBuf {
    static BUILD_ONCE: std::sync::Once = std::sync::Once::new();
    let exe = std::env::current_exe().expect("current_exe");
    let dir_candidate = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|d| d.join(format!("axp-assess{}", std::env::consts::EXE_SUFFIX)));
    if let Some(ref c) = dir_candidate
        && c.exists()
    {
        return c.clone();
    }
    BUILD_ONCE.call_once(|| {
        let status = Command::new(env!("CARGO"))
            .args(["build", "-p", "axp-assess", "--bin", "axp-assess"])
            .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .status()
            .expect("invoke cargo build for axp-assess");
        assert!(status.success(), "cargo build -p axp-assess failed");
    });
    if let Some(c) = dir_candidate
        && c.exists()
    {
        return c;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../target/debug/axp-assess{}",
        std::env::consts::EXE_SUFFIX
    ))
}

fn test_key_and_policy() -> (String, TrustPolicy) {
    let seed = [TEST_SIGN_KEY_BYTE; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());
    let sk_hex = hex_encode(&seed);
    let policy = TrustPolicy {
        policy_version: "1.0".to_string(),
        require_non_expired: false,
        allow_self_assessed: false,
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

fn generate_live_report(label: &str) -> Value {
    let srv = spawn_mock_axp_server(MockDefects::default());
    let sa = write_temp_json(&format!("{label}-sa"), &json!({ "self_audit": "ok" }));
    let opts = base_test_opts(srv.endpoint.clone(), Some(sa.0.clone()));
    let rep = run_live_probes(&opts).expect("run live probes against mock server");
    assert_eq!(rep["verification"]["status"], "self_assessed");
    rep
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

// ============================================================================
// Self-contained in-process HTTP AXP 1.0 server for Section C & Section H
// ============================================================================

#[derive(Clone, Copy)]
enum CfServerMode {
    CorrectMutable,
    ConstantPlausible,
    RevisionOnly,
    WrongTarget,
    ReadOnlyCounterfactual,
}

struct CfMockServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for CfMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_len);
    Some((method, path, body))
}

fn send_http_json(stream: &mut std::net::TcpStream, status: &str, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

fn spawn_cf_server(mode: CfServerMode) -> CfMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind cf mock server");
    listener
        .set_nonblocking(true)
        .expect("set cf listener nonblocking");
    let addr = listener.local_addr().expect("cf server local addr");
    let endpoint = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let session_counter = Arc::new(AtomicU64::new(0));
    let job_counter = Arc::new(AtomicU64::new(0));
    let rev_counter = Arc::new(AtomicU64::new(1));
    let ro_read_count = Arc::new(AtomicUsize::new(0));

    let mut initial_state: BTreeMap<String, Value> = BTreeMap::new();
    initial_state.insert(
        "state://notes/1".to_string(),
        json!({ "body": "initial-A" }),
    );
    initial_state.insert(
        "state://notes/2".to_string(),
        json!({ "body": "untouched-control" }),
    );
    let state = Arc::new(Mutex::new(initial_state));

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((method, path, body)) = read_http_request(&mut stream) else {
                continue;
            };

            if method == "GET" && (path == "/" || path.starts_with("/.well-known/")) {
                send_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({
                        "protocol": "axp",
                        "version": "1.0.0",
                        "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"]
                    }),
                );
                continue;
            }

            let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                send_http_json(
                    &mut stream,
                    "400 Bad Request",
                    &json!({ "error": "invalid json" }),
                );
                continue;
            };
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let rpc_method = req["method"].as_str().unwrap_or("");
            let params = &req["params"];

            let resp = match rpc_method {
                "session.open" => {
                    let sid = session_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "session_id": format!("cf-sess-{sid}"),
                            "cap_token": format!("cf-tok-{sid}"),
                            "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"],
                            "sandbox": { "enforced_by": "process" }
                        }
                    })
                }
                "session.close" => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": { "closed": true } })
                }
                "axp.index" => {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "entries": [
                                { "name": "note.set", "description": "Set note body" },
                                { "name": "note.get", "description": "Read note body without mutation" }
                            ]
                        }
                    })
                }
                "axp.describe" => {
                    let name = params["name"].as_str().unwrap_or("");
                    if name == "note.get" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "name": "note.get",
                                "read_only": true,
                                "input_schema": {
                                    "type": "object",
                                    "properties": { "id": { "type": "string" } },
                                    "additionalProperties": false
                                },
                                "output_schema": { "type": "object", "additionalProperties": true },
                                "side_effects": []
                            }
                        })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "name": name,
                                "read_only": false,
                                "input_schema": {
                                    "type": "object",
                                    "properties": {
                                        "id": { "type": "string" },
                                        "body": { "type": "string" }
                                    },
                                    "additionalProperties": false
                                },
                                "output_schema": { "type": "object", "additionalProperties": true },
                                "side_effects": ["state_write"]
                            }
                        })
                    }
                }
                "state.read" => {
                    let uri = params["uri"].as_str().unwrap_or("");
                    let rev = rev_counter.load(Ordering::Relaxed);
                    let val = if matches!(mode, CfServerMode::ReadOnlyCounterfactual)
                        && uri == "state://notes/1"
                    {
                        let idx = ro_read_count.fetch_add(1, Ordering::Relaxed);
                        if idx < 2 {
                            json!({ "body": "alpha" })
                        } else {
                            json!({ "body": "beta" })
                        }
                    } else {
                        state
                            .lock()
                            .unwrap()
                            .get(uri)
                            .cloned()
                            .unwrap_or(Value::Null)
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "revision": rev, "value": val }
                    })
                }
                "state.read_batch" => {
                    let rev = rev_counter.load(Ordering::Relaxed);
                    let uris = params["uris"].as_array().cloned().unwrap_or_default();
                    let guard = state.lock().unwrap();
                    let entries: Vec<Value> = uris
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|u| {
                            let val = guard.get(u).cloned().unwrap_or(Value::Null);
                            json!({ "uri": u, "revision": rev, "value": val })
                        })
                        .collect();
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "entries": entries }
                    })
                }
                "job.start" => {
                    let jid_num = job_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    let cap = params["name"].as_str().unwrap_or("");
                    let cap_params = &params["params"];
                    if cap == "note.set" {
                        let new_body = cap_params
                            .get("body")
                            .cloned()
                            .unwrap_or(json!("missing-body"));
                        match mode {
                            CfServerMode::CorrectMutable => {
                                state.lock().unwrap().insert(
                                    "state://notes/1".to_string(),
                                    json!({ "body": new_body }),
                                );
                                rev_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            CfServerMode::ConstantPlausible => {
                                state.lock().unwrap().insert(
                                    "state://notes/1".to_string(),
                                    json!({ "body": "constant-plausible-val" }),
                                );
                                rev_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            CfServerMode::RevisionOnly => {
                                rev_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            CfServerMode::WrongTarget => {
                                state.lock().unwrap().insert(
                                    "state://notes/2".to_string(),
                                    json!({ "body": new_body }),
                                );
                                rev_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            CfServerMode::ReadOnlyCounterfactual => {}
                        }
                    }
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "job_id": format!("cf-job-{jid_num}"), "status": "exited" }
                    })
                }
                "job.status" => {
                    let jid = params["job_id"].as_str().unwrap_or("");
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "job_id": jid, "status": "exited", "seq": 1 }
                    })
                }
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("method not found: {rpc_method}") }
                }),
            };

            send_http_json(&mut stream, "200 OK", &resp);
        }
    });

    CfMockServer {
        endpoint,
        stop,
        handle: Some(handle),
    }
}

fn mutable_plan_json() -> Value {
    json!({
        "suite_id": "cf-mutable-e2e",
        "seed": "closure-seed-2026",
        "mode": "mutable",
        "capability": "note.set",
        "operation": "set",
        "target_state_uri": "state://notes/1",
        "target_pointer": "/body",
        "param_field": "body",
        "unaffected_state_uris": ["state://notes/2"],
        "base_params": { "id": "1" },
        "value_b": "value-beta-unique",
        "value_c": "value-gamma-unique",
        "grants": []
    })
}

fn readonly_plan_json() -> Value {
    json!({
        "suite_id": "cf-readonly-e2e",
        "seed": "closure-ro-seed-2026",
        "mode": "read_only",
        "capability": "note.get",
        "operation": "get",
        "target_state_uri": "state://notes/1",
        "target_pointer": "/body",
        "param_field": "id",
        "unaffected_state_uris": ["state://notes/2"],
        "base_params": {},
        "readonly_cases": [
            { "case_id": "ro-case-1", "params": { "id": "1" }, "expected_value": "alpha" },
            { "case_id": "ro-case-2", "params": { "id": "2" }, "expected_value": "beta" }
        ],
        "grants": []
    })
}

fn run_cf_cli(mode: CfServerMode, plan: &Value, label: &str) -> (std::process::ExitStatus, Value) {
    let srv = spawn_cf_server(mode);
    let plan_file = write_temp_json(&format!("{label}-plan"), plan);
    let out_file = temp_file(&format!("{label}-out"), "json");
    let mut command = Command::new(axp_assess_bin());
    let status = command
        .args([
            "run-counterfactual",
            &srv.endpoint,
            plan_file.0.to_str().unwrap(),
            "--output",
            out_file.0.to_str().unwrap(),
        ])
        .args((plan["mode"] == "mutable" && plan.get("value_b").is_none()).then_some("--fresh"))
        .status()
        .expect("execute axp-assess run-counterfactual");
    let raw = fs::read_to_string(&out_file.0).unwrap_or_else(|_| "{}".to_string());
    let ev: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    (status, ev)
}

// ============================================================================
// Section F — Legacy Report Downgrade & Missing-Field Handling (9 cases)
// ============================================================================

#[test]
fn section_f_missing_tool_coverage_downgrades_to_compatible_cap() {
    let mut rep = generate_live_report("secf-tool-cov");
    rep["conformance"]
        .as_object_mut()
        .expect("conformance object")
        .remove("tool_coverage");
    rep["conformance"]["passed"] = json!(true);
    rep["platinum_invariants"]["axp_conformance_pass"]["status"] = json!("pass");
    rep["computed_verdict"]["tier"] = json!("bronze");
    rep["computed_verdict"]["platinum_eligible"] = json!(false);
    rep["computed_verdict"]["max_permitted_tier"] = json!("bronze");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/computed_verdict/max_permitted_tier") && e.contains("compatible")),
        "missing tool_coverage must downgrade max_permitted_tier to compatible: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("/computed_verdict/tier")),
        "missing tool_coverage must reject bronze claim: {errs:?}"
    );

    let cal = run_calibration(&[rep], None);
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_evidence_class_cannot_claim_verified_or_platinum() {
    let mut rep = generate_live_report("secf-ev-class");
    rep["verification"]
        .as_object_mut()
        .expect("verification object")
        .remove("evidence_class");
    rep["verification"]["status"] = json!("verified");
    rep["computed_verdict"]["platinum_eligible"] = json!(true);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/verification/evidence_class")),
        "missing evidence_class must reject verified/platinum claim: {errs:?}"
    );

    let cal = run_calibration(&[rep], None);
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_assessment_context_cannot_claim_verified() {
    let mut rep = generate_live_report("secf-ctx");
    rep["verification"]
        .as_object_mut()
        .expect("verification object")
        .remove("assessment_context");
    rep["verification"]["status"] = json!("verified");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/verification/assessment_context")),
        "missing assessment_context must reject verified status: {errs:?}"
    );

    let cal = run_calibration(&[rep], None);
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_scoring_trace_never_upgrades_assurance_or_tier() {
    let baseline = generate_live_report("secf-trace-base");
    let baseline_tier = baseline["computed_verdict"]["tier"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let mut rep = baseline.clone();
    rep.as_object_mut()
        .expect("report object")
        .remove("scoring_trace");

    let errs_same = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs_same.is_empty(),
        "removing scoring_trace without upgrading claims should keep baseline semantics: {errs_same:?}"
    );

    // Attempting to upgrade tier or verification status without scoring_trace must fail.
    rep["computed_verdict"]["tier"] = json!("platinum");
    rep["computed_verdict"]["platinum_eligible"] = json!(true);
    rep["verification"]["status"] = json!("verified");
    let errs_upgraded = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs_upgraded
            .iter()
            .any(|e| e.contains("/computed_verdict/tier")),
        "missing scoring_trace must never allow tier upgrade from `{baseline_tier}` to platinum: {errs_upgraded:?}"
    );
    assert!(
        errs_upgraded.iter().any(|e| e.contains("/verification")),
        "missing scoring_trace must never allow verified upgrade: {errs_upgraded:?}"
    );

    let cal = run_calibration(&[rep], None);
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_raw_predicate_observations_withholds_credit() {
    let recomputed = recompute_step_verdict(&RawStepCheckInput {
        terminal_status: "exited",
        job_id: "job-mut-1",
        contract_read_only: false,
        dry_run: false,
        expect_denied: false,
        predicate_results: &[],
        unaffected_results: &[("state://notes/2".to_string(), true)],
        claimed_passed: true,
        claimed_postcondition_verified: true,
        claimed_independent_mutation_verified: true,
        distinct_observer: true,
    });
    assert!(!recomputed.recomputed_passed);
    assert!(!recomputed.awards_mutation_credit);
    assert!(!recomputed.awards_functional_credit);
}

#[test]
fn section_f_missing_raw_unaffected_observations_cannot_prove_mutation() {
    let recomputed = recompute_step_verdict(&RawStepCheckInput {
        terminal_status: "exited",
        job_id: "job-mut-2",
        contract_read_only: false,
        dry_run: false,
        expect_denied: false,
        predicate_results: &[("equals".to_string(), true, false, true)],
        unaffected_results: &[],
        claimed_passed: true,
        claimed_postcondition_verified: true,
        claimed_independent_mutation_verified: true,
        distinct_observer: true,
    });
    assert!(!recomputed.awards_mutation_credit);
}

#[test]
fn section_f_missing_expected_bindings_under_trust_policy_withholds_credit() {
    let (sk_hex, policy) = test_key_and_policy();
    let mut rep = generate_live_report("secf-bindings");
    sign_live_report(&mut rep, &sk_hex);
    rep.as_object_mut()
        .expect("report object")
        .remove("rubric_digest");

    let errs = verify_audit_report_semantics_with_policy(&rep, Some(&policy), TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("/verification:")),
        "missing expected binding rubric_digest under trust policy must fail closed: {errs:?}"
    );

    let cal = run_calibration(&[rep], Some(&policy));
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_provenance_cannot_claim_verified() {
    let (_, policy) = test_key_and_policy();
    let mut rep = generate_live_report("secf-provenance");
    rep["verification"]["status"] = json!("verified");
    if let Some(v) = rep["verification"].as_object_mut() {
        v.remove("provenance");
        v.remove("signature");
        v.remove("key_id");
    }

    let errs = verify_audit_report_semantics_with_policy(&rep, Some(&policy), TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("/verification")),
        "missing provenance must reject verified status under trust policy: {errs:?}"
    );

    let cal = run_calibration(&[rep], Some(&policy));
    assert!(!cal.ready_to_freeze_weights);
}

#[test]
fn section_f_missing_max_permitted_tier_still_enforces_tier_cap() {
    let mut rep = generate_live_report("secf-max-tier");
    rep["computed_verdict"]
        .as_object_mut()
        .expect("computed_verdict object")
        .remove("max_permitted_tier");
    rep["conformance"]["tool_coverage"] = json!("unknown_legacy");
    rep["computed_verdict"]["tier"] = json!("platinum");
    rep["computed_verdict"]["platinum_eligible"] = json!(true);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("/computed_verdict/tier")),
        "removing max_permitted_tier must still enforce recomputed tier cap: {errs:?}"
    );
    assert!(
        errs.iter()
            .any(|e| e.contains("/computed_verdict/platinum_eligible")),
        "removing max_permitted_tier must still reject platinum_eligible=true: {errs:?}"
    );
}

// ============================================================================
// Section G — `scoring_trace` Recomputation Tamper Tests (10 cases)
// ============================================================================

#[test]
fn section_g_tamper_01_incorrect_awarded_points() {
    let mut rep = generate_live_report("secg-01");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let orig = trace[0]["points_earned"].as_u64().unwrap_or(0);
    trace[0]["points_earned"] = json!(orig + 1);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("points_earned")),
        "tampered points_earned must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_02_incorrect_evidence_refs() {
    let mut rep = generate_live_report("secg-02");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    trace[0]["evidence_refs"] = json!(["forged:nonexistent"]);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("evidence_refs")),
        "tampered evidence_refs must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_03_changed_evidence_class() {
    let mut rep = generate_live_report("secg-03");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    trace[0]["evidence_class"] = json!("live_production");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("evidence_class")),
        "tampered evidence_class must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_04_changed_applicability() {
    let mut rep = generate_live_report("secg-04");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let cur = trace[0]["applicability"].as_str().unwrap_or("applicable");
    trace[0]["applicability"] = json!(if cur == "applicable" {
        "not_applicable"
    } else {
        "applicable"
    });

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("applicability")),
        "tampered applicability must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_05_missing_failed_requirement() {
    let mut rep = generate_live_report("secg-05");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let remove_idx = trace
        .iter()
        .position(|e| e["recomputed_verdict"].as_str() == Some("fail"))
        .unwrap_or(0);
    trace.remove(remove_idx);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter().any(|e| e.contains("/scoring_trace")
            && e.contains("missing authoritative rubric requirement")),
        "missing requirement in scoring_trace must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_06_duplicate_check_ids() {
    let mut rep = generate_live_report("secg-06");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let dup = trace[0].clone();
    trace.push(dup);

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("duplicate requirement_id")),
        "duplicate requirement_id in scoring_trace must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_07_contradictory_predicates_or_withheld_on_pass() {
    let mut rep = generate_live_report("secg-07");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let pass_entry = trace
        .iter_mut()
        .find(|e| e["recomputed_verdict"].as_str() == Some("pass"))
        .expect("at least one passing entry in scoring_trace");
    pass_entry["withheld_reason"] = json!("contradictory missing evidence");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("withheld_reason")),
        "withheld_reason on passing check must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_08_incorrect_assurance_level() {
    let mut rep = generate_live_report("secg-08");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    trace[0]["assurance_level"] = json!("E3");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/scoring_trace") && e.contains("assurance_level")),
        "tampered assurance_level must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_09_incorrect_mandatory_invariant_result() {
    let mut rep = generate_live_report("secg-09");
    let conf_passed = rep["conformance"]["passed"].as_bool().unwrap_or(false);
    rep["platinum_invariants"]["axp_conformance_pass"]["status"] =
        json!(if conf_passed { "fail" } else { "pass" });

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/platinum_invariants/axp_conformance_pass")),
        "contradictory mandatory invariant status must fail: {errs:?}"
    );
}

#[test]
fn section_g_tamper_10_incorrect_computed_max_tier() {
    let mut rep = generate_live_report("secg-10");
    rep["computed_verdict"]["max_permitted_tier"] = json!("platinum");

    let errs = verify_audit_report_semantics_with_policy(&rep, None, TEST_NOW_UNIX);
    assert!(
        errs.iter()
            .any(|e| e.contains("/computed_verdict/max_permitted_tier")),
        "tampered max_permitted_tier must fail: {errs:?}"
    );
}

// ============================================================================
// Section C — Real Compiled Production CLI `run-counterfactual` E2E (5 cases)
// ============================================================================

#[test]
fn fresh_cli_challenge_rejects_replay_and_modified_observations() {
    let mut plan = mutable_plan_json();
    for k in ["value_b", "value_c", "seed"] {
        plan.as_object_mut().unwrap().remove(k);
    }
    let (first, a) = run_cf_cli(CfServerMode::CorrectMutable, &plan, "fresh-a");
    let (second, b) = run_cf_cli(CfServerMode::CorrectMutable, &plan, "fresh-b");
    assert!(first.success() && second.success(), "{a} {b}");
    assert_ne!(a["assessment_run_id"], b["assessment_run_id"]);
    let mut raw: crate::scenarios::ScenarioEvidence = serde_json::from_value(a).unwrap();
    let verify = crate::scenarios::verifies_seeded_transition;
    assert!(verify(&raw, &raw.assessment_run_id));
    assert!(!verify(&raw, b["assessment_run_id"].as_str().unwrap()));
    raw.observations[1].predicate_observations[0].after_value = Some(json!("wrong"));
    assert!(!verify(&raw, &raw.assessment_run_id));
    let (bad, ev) = run_cf_cli(CfServerMode::ConstantPlausible, &plan, "fresh-bad");
    assert!(!bad.success() && ev["observations"].is_array());
}

#[test]
fn section_c_cli_01_correct_mutable_passes() {
    let (status, ev) = run_cf_cli(
        CfServerMode::CorrectMutable,
        &mutable_plan_json(),
        "secc-01",
    );
    assert!(
        status.success(),
        "correct mutable counterfactual must exit 0, got {status:?}, ev={ev}"
    );
    let total = ev["total_steps"].as_u64().unwrap_or(0);
    let passed = ev["passed_steps"].as_u64().unwrap_or(0);
    assert!(total > 0 && passed == total, "expected passed==total: {ev}");

    // The tool accepts its own evidence, but not a control step without the changes before it.
    let errors = |ev: &Value| {
        crate::verify_evidence_bundle(
            crate::EvidenceBundleKind::ScenarioEvidence,
            &ev.to_string(),
            None,
            TEST_NOW_UNIX,
        )
        .expect("parses")
    };
    assert_eq!(errors(&ev), Vec::<String>::new());
    let mut lone = ev.clone();
    lone["observations"]
        .as_array_mut()
        .expect("observations")
        .retain(|o| o["variant"] == "counterfactual_already_satisfied");
    assert!(
        errors(&lone)
            .iter()
            .any(|e| e.contains("claim_contradiction"))
    );
}

#[test]
fn section_c_cli_02_constant_plausible_fails() {
    let (status, ev) = run_cf_cli(
        CfServerMode::ConstantPlausible,
        &mutable_plan_json(),
        "secc-02",
    );
    assert!(
        !status.success(),
        "constant plausible implementation must fail counterfactual CLI: {ev}"
    );
}

#[test]
fn section_c_cli_03_revision_only_increment_fails() {
    let (status, ev) = run_cf_cli(CfServerMode::RevisionOnly, &mutable_plan_json(), "secc-03");
    assert!(
        !status.success(),
        "revision-only increment without value change must fail counterfactual CLI: {ev}"
    );
}

#[test]
fn section_c_cli_04_wrong_target_mutation_fails() {
    let (status, ev) = run_cf_cli(CfServerMode::WrongTarget, &mutable_plan_json(), "secc-04");
    assert!(
        !status.success(),
        "wrong-target mutation must fail counterfactual CLI: {ev}"
    );
}

#[test]
fn section_c_cli_05_legitimate_readonly_counterfactual_passes() {
    let (status, ev) = run_cf_cli(
        CfServerMode::ReadOnlyCounterfactual,
        &readonly_plan_json(),
        "secc-05",
    );
    assert!(
        status.success(),
        "legitimate read_only counterfactual must exit 0, got {status:?}, ev={ev}"
    );
    let total = ev["total_steps"].as_u64().unwrap_or(0);
    let passed = ev["passed_steps"].as_u64().unwrap_or(0);
    assert!(
        total >= 2 && passed == total,
        "expected passed==total>=2: {ev}"
    );
}

// ============================================================================
// Section H — Cross-Entry-Point Compiled CLI Consistency
// ============================================================================

#[test]
fn section_h_cli_cross_entry_point_consistency() {
    let srv = spawn_cf_server(CfServerMode::CorrectMutable);
    let report_file = temp_file("sech-report", "json");
    let tampered_file = temp_file("sech-tampered", "json");
    let bin = axp_assess_bin();

    // 1. Run real compiled `axp-assess test --json --output report.json`
    let test_out = Command::new(&bin)
        .args([
            "test",
            &srv.endpoint,
            "--app",
            "closure-consistency-app",
            "--org",
            "axp-foundation",
            "--commit-sha",
            "48f71a8b75b8120af8885c694091be974f5c426d",
            "--json",
            "--output",
            report_file.0.to_str().unwrap(),
        ])
        .output()
        .expect("run axp-assess test");
    assert!(
        test_out.status.success(),
        "axp-assess test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );

    // 2. `verify audit-report report.json` exits 0
    let verify_out = Command::new(&bin)
        .args(["verify", "audit-report", report_file.0.to_str().unwrap()])
        .output()
        .expect("run axp-assess verify audit-report");
    assert!(
        verify_out.status.success(),
        "verify audit-report failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 3. `explain report.json` exits 0 and prints INTEGRITY: VALID
    let explain_out = Command::new(&bin)
        .args(["explain", report_file.0.to_str().unwrap()])
        .output()
        .expect("run axp-assess explain");
    let explain_stdout = String::from_utf8_lossy(&explain_out.stdout);
    assert!(
        explain_out.status.success() && explain_stdout.contains("INTEGRITY: VALID"),
        "explain failed or missing INTEGRITY: VALID: status={:?} stdout={explain_stdout} stderr={}",
        explain_out.status,
        String::from_utf8_lossy(&explain_out.stderr)
    );

    // Engineering references accompany both scoring trace and invariant evidence.
    for check in ["d2.no_noop_stubs", "HI-6"] {
        let output = Command::new(&bin)
            .args([
                "explain",
                report_file.0.to_str().unwrap(),
                "--check",
                check,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(diagnostic["report_anas"], crate::anas::reference());
        assert_eq!(diagnostic["guidance"]["version"], "0.3.0");
        assert_eq!(diagnostic["guidance"]["status"], "draft");
        assert_eq!(diagnostic["guidance"]["subject"], check);
        assert!(
            diagnostic["guidance"]["requirements"]
                .as_array()
                .is_some_and(|r| !r.is_empty())
        );
        if check == "HI-6" {
            assert!(diagnostic["invariant"]["observed"]["status"].is_string());
        } else {
            assert_eq!(diagnostic["scoring_trace"][0]["requirement_id"], check);
        }
    }

    // 4. `calibrate report.json` parses exact same report bytes and reports consistent counts
    let cal_out = Command::new(&bin)
        .args(["calibrate", report_file.0.to_str().unwrap()])
        .output()
        .expect("run axp-assess calibrate");
    assert!(
        cal_out.status.success(),
        "calibrate failed: stderr={}",
        String::from_utf8_lossy(&cal_out.stderr)
    );
    let cal_json: Value = serde_json::from_slice(&cal_out.stdout).expect("parse calibrate json");
    assert_eq!(cal_json["research_distinct_apps"].as_u64(), Some(1));
    assert_eq!(cal_json["ready_to_freeze_weights"].as_bool(), Some(false));

    // 5. Tamper `scoring_trace` in report.json -> BOTH verify and explain exit non-zero
    let mut rep: Value =
        serde_json::from_str(&fs::read_to_string(&report_file.0).expect("read report.json"))
            .expect("parse report.json");
    let trace = rep["scoring_trace"]
        .as_array_mut()
        .expect("scoring_trace array");
    let orig = trace[0]["points_earned"].as_u64().unwrap_or(0);
    trace[0]["points_earned"] = json!(orig + 1);
    fs::write(
        &tampered_file.0,
        serde_json::to_string_pretty(&rep).expect("serialize tampered report"),
    )
    .expect("write tampered report");

    let verify_bad = Command::new(&bin)
        .args(["verify", "audit-report", tampered_file.0.to_str().unwrap()])
        .output()
        .expect("run verify on tampered report");
    assert!(
        !verify_bad.status.success(),
        "verify audit-report must reject tampered scoring_trace"
    );

    let explain_bad = Command::new(&bin)
        .args(["explain", tampered_file.0.to_str().unwrap()])
        .output()
        .expect("run explain on tampered report");
    assert!(
        !explain_bad.status.success(),
        "explain must reject tampered scoring_trace"
    );

    let v_err = format!(
        "{}{}",
        String::from_utf8_lossy(&verify_bad.stdout),
        String::from_utf8_lossy(&verify_bad.stderr)
    );
    let e_err = format!(
        "{}{}",
        String::from_utf8_lossy(&explain_bad.stdout),
        String::from_utf8_lossy(&explain_bad.stderr)
    );
    assert!(
        v_err.contains("/scoring_trace") && e_err.contains("/scoring_trace"),
        "both verify and explain must report /scoring_trace integrity error: verify={v_err} explain={e_err}"
    );
}
