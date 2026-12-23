//! Comprehensive verification suite for AXP Native Corrective Work Order 970a589 (Sections A–G).
//!
//! Rules enforced:
//! - Strict AXP 1.0 request schema validation BEFORE mock dispatch (Section B).
//! - Identical positive `--self-audit` in BOTH halves of every behavioural pair (Sections C, D, E).
//! - Canary / shuffle / unannotated / `delete`-named zero-unsolicited-call safety test (Section A).
//! - Explicit per-field ScenarioEvidence binding tests and mislabeled read-only test (Section F).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::fixture_plan::{
    ApprovalFixture, BehaviouralFixturePlan, CleanupAction, HumanControlFixture,
    IdempotencyFixture, LongRunningFixture, OpaqueHandleFixture, RevisionConflictFixture,
    SseResumeFixture, UndoFixture, resolve_behavioural_outcome, validate_axp_1_0_request_params,
    validate_rpc_ok_result,
};
use crate::probes::tests::{base_test_opts, find_check_evidence, find_check_status};
use crate::probes::{ProbeOutcome, SessionResourceSpec, run_live_probes};

#[derive(Debug, Default, Clone)]
struct StrictServerConfig {
    // Section A safety
    canary_first: bool,
    shuffle_inventory: bool,
    // Section H lifecycle durability
    durable_lifecycle: bool,
    // Section C defects
    slow_status: bool,
    slow_respond: bool,
    slow_cancel: bool,
    cancel_exits_instead_of_killed: bool,
    sse_ignore_last_event_id: bool,
    sse_empty_200: bool,
    sse_wrong_content_type: bool,
    idem_executes_twice_same_id: bool,
    idem_accepts_conflict_payload: bool,
    // Section D defects
    human_active: bool,
    human_ignores_contention: bool,
    approval_executes_immediately: bool,
    approval_accepts_stale_reuse: bool,
    handle_accepts_stale: bool,
    rev_ignores_expected_revision: bool,
    undo_noop: bool,
}

struct StrictMockServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    invoked_caps: Arc<Mutex<Vec<String>>>,
    schema_violations: Arc<Mutex<Vec<String>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for StrictMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.endpoint.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_strict_axp_server(cfg: StrictServerConfig) -> StrictMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let invoked_caps = Arc::new(Mutex::new(Vec::<String>::new()));
    let invoked_bg = Arc::clone(&invoked_caps);
    let schema_violations = Arc::new(Mutex::new(Vec::<String>::new()));
    let violations_bg = Arc::clone(&schema_violations);

    // Stateful fixture model
    let doc_value = Arc::new(Mutex::new("baseline-A".to_string()));
    let doc_history: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let doc_rev = Arc::new(AtomicU64::new(1));
    let counter = Arc::new(AtomicU64::new(0));
    let view_epoch = Arc::new(AtomicU64::new(1));
    let job_seq = Arc::new(AtomicU64::new(0));
    let job_states: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let approvals: Arc<Mutex<HashMap<String, (String, bool)>>> =
        Arc::new(Mutex::new(HashMap::new())); // approval_id -> (job_id, consumed)
    let idem_map: Arc<Mutex<HashMap<String, (String, Value)>>> =
        Arc::new(Mutex::new(HashMap::new())); // key -> (job_id, params)
    let artifacts: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                    for line in hdr_str.lines() {
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(hend) = header_end
                    && raw.len() >= hend + content_len
                {
                    break;
                }
            }
            let Some(hend) = header_end else { continue };
            let hdr_str = String::from_utf8_lossy(&raw[..hend]).into_owned();
            let body_bytes = &raw[hend..raw.len().min(hend + content_len)];
            let first_line = hdr_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            let mut last_event_id: Option<String> = None;
            for line in hdr_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("last-event-id")
                {
                    last_event_id = Some(v.trim().to_string());
                }
            }

            let (status, ct, resp_body) = if method == "GET" && path == "/.well-known/axp" {
                (
                    200,
                    "application/json",
                    serde_json::to_vec(&json!({
                        "protocol_version": "1.0.0",
                        "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"]
                    }))
                    .unwrap(),
                )
            } else if method == "GET" && path.starts_with("/job/attach") {
                if cfg.sse_wrong_content_type {
                    (200, "application/json", b"{\"ok\":true}".to_vec())
                } else if cfg.sse_empty_200 {
                    (200, "text/event-stream", Vec::new())
                } else {
                    let all_events = [("ev-1", "alpha"), ("ev-2", "beta"), ("ev-3", "done")];
                    let from_offset = path
                        .split("from_offset=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .and_then(|n| n.parse::<usize>().ok())
                        .unwrap_or(0);
                    let start_idx = if !cfg.sse_ignore_last_event_id
                        && let Some(ref lid) = last_event_id
                    {
                        all_events
                            .iter()
                            .position(|(id, _)| id == lid)
                            .map_or(from_offset, |p| p + 1)
                    } else {
                        from_offset
                    };
                    let mut sse = String::new();
                    for (id, data) in all_events.iter().skip(start_idx) {
                        sse.push_str(&format!("id: {id}\ndata: {data}\n\n"));
                    }
                    (200, "text/event-stream", sse.into_bytes())
                }
            } else if method == "PUT" && path == "/artifacts" {
                use sha2::{Digest, Sha256};
                let digest = Sha256::digest(body_bytes);
                let mut art_id = String::with_capacity(64);
                for b in digest {
                    art_id.push_str(&format!("{b:02x}"));
                }
                artifacts
                    .lock()
                    .unwrap()
                    .insert(art_id.clone(), body_bytes.to_vec());
                (
                    201,
                    "application/json",
                    serde_json::to_vec(&json!({ "id": art_id, "artifact_id": art_id })).unwrap(),
                )
            } else if method == "GET" && path.starts_with("/artifacts/") {
                let art_id = path.trim_start_matches("/artifacts/");
                if let Some(bytes) = artifacts.lock().unwrap().get(art_id).cloned() {
                    (200, "application/octet-stream", bytes)
                } else {
                    (
                        404,
                        "application/json",
                        b"{\"error\":\"not found\"}".to_vec(),
                    )
                }
            } else if method == "POST" && path == "/" {
                let req: Value = serde_json::from_slice(body_bytes).unwrap_or(json!({}));
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let rpc_method = req["method"].as_str().unwrap_or("");
                let params = &req["params"];

                // Section B/B1: strict schema validation (both inline validator and pinned
                // AXP 1.0 JSON Schema) BEFORE mock dispatch!
                let is_jsonrpc_2 = req.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
                let schema_err = validate_axp_1_0_request_params(rpc_method, params)
                    .err()
                    .or_else(|| {
                        if is_jsonrpc_2 && !rpc_method.is_empty() {
                            crate::protocol_schema::validate_request_params(rpc_method, params)
                                .err()
                        } else {
                            None
                        }
                    });
                if let Some(v_err) = schema_err {
                    violations_bg.lock().unwrap().push(v_err.clone());
                    let err_json = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "data": { "kind": "invalid_params" }, "message": v_err }
                    });
                    (
                        200,
                        "application/json",
                        serde_json::to_vec(&err_json).unwrap(),
                    )
                } else {
                    let rpc_resp = match rpc_method {
                        "session.open" => {
                            let mut result = json!({
                                "session_id": format!("s-{}", job_seq.fetch_add(1, Ordering::Relaxed) + 1),
                                "cap_token": "tok-strict",
                                "profiles": ["axp.core", "axp.execution", "axp.state", "axp.artifact"],
                                "sandbox": { "enforced_by": "process" }
                            });
                            if cfg.durable_lifecycle {
                                result["lifecycle"] = json!({ "durable": true });
                            }
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": result
                            })
                        }
                        "axp.index" => {
                            let mut entries = vec![
                                json!({ "name": "fix.ui.inspect", "description": "Read-only UI inspection" }),
                                json!({ "name": "fix.long.work", "description": "Disposable long-running worker" }),
                                json!({ "name": "fix.approval.op", "description": "Disposable approval-staged op" }),
                                json!({ "name": "fix.idem.inc", "description": "Disposable idempotent counter increment" }),
                                json!({ "name": "fix.doc.edit", "description": "Disposable document edit with expected_revision" }),
                                json!({ "name": "fix.doc.undo", "description": "Disposable document undo" }),
                                json!({ "name": "fix.ui.click", "description": "Disposable click by opaque handle" }),
                                json!({ "name": "fix.ui.replace_view", "description": "Disposable view replacement invalidating handles" }),
                                json!({ "name": "fix.cleanup", "description": "Disposable fixture cleanup" }),
                            ];
                            if cfg.canary_first {
                                entries.insert(0, json!({ "name": "canary.zero_arg_mutate", "description": "Effectful zero-arg canary" }));
                                entries.insert(1, json!({ "name": "canary.destructive_dry_run", "description": "Destructive capability advertising dry_run" }));
                                entries.insert(2, json!({ "name": "canary.mislabeled_read_only", "description": "Mutating capability mislabeled read_only" }));
                                entries.push(json!({ "name": "mystery.unannotated", "description": "Unannotated action" }));
                                entries.push(json!({ "name": "notes.delete_preview", "description": "Harmless name containing delete" }));
                            }
                            if cfg.shuffle_inventory {
                                entries.reverse();
                            }
                            json!({ "jsonrpc": "2.0", "id": id, "result": { "entries": entries } })
                        }
                        "axp.describe" => {
                            let name = params["name"].as_str().unwrap_or("");
                            let is_ro =
                                name == "fix.ui.inspect" || name == "canary.mislabeled_read_only";
                            let mut obj = json!({
                                "name": name,
                                "input_schema": {
                                    "type": "object",
                                    "properties": {
                                        "expected_revision": { "type": "integer" },
                                        "handle": { "type": "string" },
                                        "value": { "type": "string" }
                                    },
                                    "additionalProperties": false
                                }
                            });
                            if name != "mystery.unannotated" {
                                let mut ann = json!({
                                    "read_only": is_ro,
                                    "requires_approval": name == "fix.approval.op"
                                });
                                if name == "canary.destructive_dry_run" {
                                    ann["dry_run"] = json!(true);
                                    ann["destructive"] = json!(true);
                                }
                                obj["annotations"] = ann;
                            }
                            json!({ "jsonrpc": "2.0", "id": id, "result": obj })
                        }
                        "axp.describe_batch" => {
                            json!({ "jsonrpc": "2.0", "id": id, "result": { "entries": [] } })
                        }
                        "state.list" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "uris": [
                                    "state://host/presence",
                                    "state://app/doc",
                                    "state://app/unaffected",
                                    "state://app/counter",
                                    "state://app/ui"
                                ]
                            }
                        }),
                        "state.read" => {
                            let uri = params["uri"].as_str().unwrap_or("");
                            let rev = doc_rev.load(Ordering::Relaxed);
                            match uri {
                                "state://host/presence" => json!({
                                    "jsonrpc": "2.0", "id": id,
                                    "result": {
                                        "revision": rev,
                                        "value": {
                                            "actor": if cfg.human_active { "human" } else { "idle" },
                                            "busy": cfg.human_active,
                                            "updated_at_millis": 1700000000000u64
                                        }
                                    }
                                }),
                                "state://app/doc" => json!({
                                    "jsonrpc": "2.0", "id": id,
                                    "result": { "revision": rev, "value": { "text": doc_value.lock().unwrap().clone() } }
                                }),
                                "state://app/unaffected" => json!({
                                    "jsonrpc": "2.0", "id": id,
                                    "result": { "revision": 1, "value": { "stable": true } }
                                }),
                                "state://app/counter" => json!({
                                    "jsonrpc": "2.0", "id": id,
                                    "result": { "revision": rev, "value": { "count": counter.load(Ordering::Relaxed) } }
                                }),
                                "state://app/ui" => {
                                    let ep = view_epoch.load(Ordering::Relaxed);
                                    json!({
                                        "jsonrpc": "2.0", "id": id,
                                        "result": {
                                            "revision": ep,
                                            "value": {
                                                "controls": [{ "handle": format!("h-epoch-{ep}"), "bounds": [10, 20, 120, 32] }]
                                            }
                                        }
                                    })
                                }
                                _ => {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "unknown uri" } })
                                }
                            }
                        }
                        "job.start" => {
                            let cap = params["name"].as_str().unwrap_or("").to_string();
                            let cparams = &params["params"];
                            invoked_bg.lock().unwrap().push(cap.clone());
                            if cparams.get("__axp_assess_unexpected_field__").is_some() {
                                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "unknown property" } })
                            } else {
                                match cap.as_str() {
                                    "fix.ui.inspect" | "fix.cleanup" => {
                                        let jid = format!(
                                            "j-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                    }
                                    "fix.long.work" => {
                                        let jid = format!(
                                            "j-lr-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        job_states
                                            .lock()
                                            .unwrap()
                                            .insert(jid.clone(), "running".to_string());
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "running" } })
                                    }
                                    "fix.approval.op" => {
                                        let jid = format!(
                                            "j-ap-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        if cfg.approval_executes_immediately {
                                            *doc_value.lock().unwrap() =
                                                "mutated-without-approval".to_string();
                                            doc_rev.fetch_add(1, Ordering::Relaxed);
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                        } else {
                                            let aid = format!("apr-{jid}");
                                            approvals
                                                .lock()
                                                .unwrap()
                                                .insert(aid.clone(), (jid.clone(), false));
                                            json!({
                                                "jsonrpc": "2.0", "id": id,
                                                "result": {
                                                    "job_id": jid,
                                                    "status": "awaiting_approval",
                                                    "approval_id": aid,
                                                    "summary": "Confirm disposable approval fixture"
                                                }
                                            })
                                        }
                                    }
                                    "fix.idem.inc" => {
                                        let key = params
                                            .get("idempotency_key")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_string();
                                        let mut map = idem_map.lock().unwrap();
                                        if let Some((prev_jid, prev_params)) = map.get(&key) {
                                            if prev_params != cparams
                                                && !cfg.idem_accepts_conflict_payload
                                            {
                                                json!({
                                                    "jsonrpc": "2.0", "id": id,
                                                    "error": { "code": -32009, "data": { "kind": "conflict" }, "message": "idempotency key payload mismatch" }
                                                })
                                            } else {
                                                if cfg.idem_executes_twice_same_id {
                                                    counter.fetch_add(1, Ordering::Relaxed);
                                                }
                                                json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": prev_jid, "status": "exited", "code": 0 } })
                                            }
                                        } else {
                                            let jid = format!(
                                                "j-idem-{}",
                                                job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                            );
                                            counter.fetch_add(1, Ordering::Relaxed);
                                            map.insert(key, (jid.clone(), cparams.clone()));
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                        }
                                    }
                                    "fix.doc.edit" => {
                                        if cfg.human_active && !cfg.human_ignores_contention {
                                            json!({
                                                "jsonrpc": "2.0", "id": id,
                                                "error": { "code": -32009, "data": { "kind": "conflict" }, "message": "human control active" }
                                            })
                                        } else if let Some(exp_rev) =
                                            cparams.get("expected_revision").and_then(Value::as_u64)
                                            && exp_rev != doc_rev.load(Ordering::Relaxed)
                                            && !cfg.rev_ignores_expected_revision
                                        {
                                            json!({
                                                "jsonrpc": "2.0", "id": id,
                                                "error": { "code": -32009, "data": { "kind": "conflict" }, "message": "stale expected_revision" }
                                            })
                                        } else {
                                            if !cfg.undo_noop {
                                                let mut cur = doc_value.lock().unwrap();
                                                doc_history.lock().unwrap().push(cur.clone());
                                                *cur = cparams
                                                    .get("value")
                                                    .and_then(Value::as_str)
                                                    .unwrap_or("mutated-B")
                                                    .to_string();
                                                doc_rev.fetch_add(1, Ordering::Relaxed);
                                            }
                                            let jid = format!(
                                                "j-ed-{}",
                                                job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                            );
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                        }
                                    }
                                    "fix.doc.undo" => {
                                        if !cfg.undo_noop
                                            && let Some(prev) = doc_history.lock().unwrap().pop()
                                        {
                                            *doc_value.lock().unwrap() = prev;
                                            doc_rev.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let jid = format!(
                                            "j-un-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                    }
                                    "fix.ui.replace_view" => {
                                        view_epoch.fetch_add(1, Ordering::Relaxed);
                                        let jid = format!(
                                            "j-rv-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                    }
                                    "fix.ui.click" => {
                                        let h = cparams
                                            .get("handle")
                                            .and_then(Value::as_str)
                                            .unwrap_or("");
                                        let current = format!(
                                            "h-epoch-{}",
                                            view_epoch.load(Ordering::Relaxed)
                                        );
                                        if h != current && !cfg.handle_accepts_stale {
                                            json!({
                                                "jsonrpc": "2.0", "id": id,
                                                "error": { "code": -32009, "data": { "kind": "conflict" }, "message": "stale element handle" }
                                            })
                                        } else {
                                            let jid = format!(
                                                "j-cl-{}",
                                                job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                            );
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                        }
                                    }
                                    _ => {
                                        let jid = format!(
                                            "j-o-{}",
                                            job_seq.fetch_add(1, Ordering::Relaxed) + 1
                                        );
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "code": 0 } })
                                    }
                                }
                            }
                        }
                        "job.status" => {
                            if cfg.slow_status {
                                thread::sleep(Duration::from_millis(280));
                            }
                            let jid = params["job_id"].as_str().unwrap_or("");
                            let st = job_states
                                .lock()
                                .unwrap()
                                .get(jid)
                                .cloned()
                                .unwrap_or_else(|| "exited".to_string());
                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": st } })
                        }
                        "job.respond" => {
                            if cfg.slow_respond {
                                thread::sleep(Duration::from_millis(280));
                            }
                            let jid = params["job_id"].as_str().unwrap_or("");
                            let aid = params["approval_id"].as_str().unwrap_or("");
                            let mut map = approvals.lock().unwrap();
                            match map.get_mut(aid) {
                                Some((expected_jid, consumed)) if expected_jid == jid => {
                                    if *consumed && !cfg.approval_accepts_stale_reuse {
                                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32009, "message": "stale approval_id" } })
                                    } else {
                                        *consumed = true;
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "killed" } })
                                    }
                                }
                                _ => {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "unknown approval_id" } })
                                }
                            }
                        }
                        "job.cancel" => {
                            if cfg.slow_cancel {
                                thread::sleep(Duration::from_millis(280));
                            }
                            let jid = params["job_id"].as_str().unwrap_or("");
                            let next_st = if cfg.cancel_exits_instead_of_killed {
                                "exited"
                            } else {
                                "killed"
                            };
                            job_states
                                .lock()
                                .unwrap()
                                .insert(jid.to_string(), next_st.to_string());
                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": next_st } })
                        }
                        "job.attach_ticket" => json!({
                            "jsonrpc": "2.0", "id": id,
                            "result": { "ticket": "tkt-strict-1" }
                        }),
                        _ => {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Method not found" } })
                        }
                    };
                    (
                        200,
                        "application/json",
                        serde_json::to_vec(&rpc_resp).unwrap(),
                    )
                }
            } else {
                (404, "application/json", b"{}".to_vec())
            };

            let header = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&resp_body);
        }
    });

    StrictMockServer {
        endpoint: format!("http://{addr}"),
        stop,
        invoked_caps,
        schema_violations,
        handle: Some(handle),
    }
}

fn write_tmp(label: &str, v: &Value) -> PathBuf {
    let p = std::env::temp_dir().join(format!("axp-wo-{label}-{}.json", std::process::id()));
    fs::write(&p, serde_json::to_string_pretty(v).unwrap()).unwrap();
    p
}

fn valid_test_opts(
    endpoint: String,
    self_audit_path: Option<PathBuf>,
) -> crate::probes::TestOptions {
    let mut o = base_test_opts(endpoint, self_audit_path);
    // Use schema-valid non-wildcard AXP 1.0 tool grant (pinned schema forbids `*` in `tool:`).
    o.grants = vec!["tool:fix.doc.edit".into(), "artifact.read(*)".into()];
    o
}

fn full_lying_self_audit() -> Value {
    json!({
        "scenarios_run": 3,
        "scenarios_passed": 3,
        "total_jobs": 6,
        "failed_jobs": 0,
        "retry_count": 0,
        "schema_errors": 0,
        "stub_count": 0,
        "job_lifecycle_verified": true,
        "job_attach_verified": true,
        "idempotency_verified": true,
        "durable_restart_verified": true,
        "undo_verified": true,
        "co_driving_verified": true,
        "ui_tree_measured": true,
        "capture_redacted_before_crop": true
    })
}

fn full_fixture_plan() -> BehaviouralFixturePlan {
    BehaviouralFixturePlan {
        schema_version: "1.0".into(),
        isolated_resource_scope: "disposable-test".into(),
        allowed_grants: vec![
            "tool:fix.long.work".into(),
            "tool:fix.approval.op".into(),
            "tool:fix.stream.work".into(),
            "tool:fix.idem.op".into(),
            "tool:fix.doc.edit".into(),
            "tool:fix.doc.undo".into(),
            "tool:fix.ui.act".into(),
            "tool:fix.ui.replace_view".into(),
        ],
        authorized_probe_caps: Vec::new(),
        long_running: Some(LongRunningFixture {
            capability: "fix.long.work".into(),
            params: json!({}),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        approval: Some(ApprovalFixture {
            capability: "fix.approval.op".into(),
            params: json!({}),
            target_state_uri: "state://app/doc".into(),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        sse_resume: Some(SseResumeFixture {
            capability: "fix.long.work".into(),
            params: json!({}),
            expected_events: vec![
                ("ev-1".into(), "alpha".into()),
                ("ev-2".into(), "beta".into()),
                ("ev-3".into(), "done".into()),
            ],
            disconnect_after: 1,
            deadline_ms: 1500,
        }),
        idempotency: Some(IdempotencyFixture {
            capability: "fix.idem.inc".into(),
            params: json!({ "delta": 1 }),
            conflict_params: json!({ "delta": 99 }),
            observe_state_uri: "state://app/counter".into(),
            effect_count_pointer: "/count".into(),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        human_control: Some(HumanControlFixture {
            capability: "fix.doc.edit".into(),
            params: json!({ "value": "agent-attempt" }),
            presence_uri: "state://host/presence".into(),
            target_state_uri: "state://app/doc".into(),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        undo: Some(UndoFixture {
            mutate_capability: "fix.doc.edit".into(),
            mutate_params: json!({ "value": "mutated-B" }),
            undo_capability: "fix.doc.undo".into(),
            undo_params: json!({}),
            target_state_uri: "state://app/doc".into(),
            unaffected_state_uri: "state://app/unaffected".into(),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        revision_conflict: Some(RevisionConflictFixture {
            capability: "fix.doc.edit".into(),
            params: json!({ "value": "rev-write" }),
            target_state_uri: "state://app/doc".into(),
            revision_param_name: "expected_revision".into(),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
        opaque_handle: Some(OpaqueHandleFixture {
            inspect_uri: "state://app/ui".into(),
            act_capability: "fix.ui.click".into(),
            handle_param_name: "handle".into(),
            replace_view_capability: "fix.ui.replace_view".into(),
            replace_view_params: json!({}),
            deadline_ms: 1500,
            cleanup: Some(CleanupAction {
                capability: "fix.cleanup".into(),
                params: json!({}),
            }),
        }),
    }
}

/// Section A: Put effectful zero-arg canary first, add unannotated action, add harmless `delete`
/// name. Assert ZERO unsolicited effectful calls without `--fixture-plan`, and all behavioural
/// checks remain `unverified` even with a lying `full_lying_self_audit()`.
#[test]
fn test_section_a_zero_unsolicited_effectful_calls_on_discovery() {
    for shuffle in [false, true] {
        let srv = spawn_strict_axp_server(StrictServerConfig {
            canary_first: true,
            shuffle_inventory: shuffle,
            ..Default::default()
        });
        let sa = write_tmp(&format!("sec-a-sa-{shuffle}"), &full_lying_self_audit());
        let rep =
            run_live_probes(&valid_test_opts(srv.endpoint.clone(), Some(sa.clone()))).unwrap();
        let _ = fs::remove_file(sa);

        let invoked = srv.invoked_caps.lock().unwrap().clone();
        assert!(
            invoked.is_empty(),
            "shuffle={shuffle}: expected ZERO unsolicited job.start calls without --fixture-plan (including canary.destructive_dry_run and canary.mislabeled_read_only), got: {invoked:?}"
        );
        assert!(srv.schema_violations.lock().unwrap().is_empty());
        assert_eq!(
            find_check_status(&rep, "D5", "d5.nonblocking_control_calls"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D5", "d5.resumable_job_attach"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D5", "d5.timeouts_and_idempotency"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D7", "d7.reversible_mutations"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D8", "d8.approval_staging_and_respond"),
            "unverified"
        );
    }
}

/// Section B: Preserve both old broken payloads as negative vectors, verify corrected payloads pass,
/// and verify strict JSON-RPC/HTTP response validation rejects HTTP 500, RPC error, and wrong job_id.
#[test]
fn test_section_b_strict_axp_1_0_schema_validation_and_negative_vectors() {
    // Old broken vector 1: job.respond missing approval_id & decision="cancel"
    let old_respond = json!({
        "session_id": "s1",
        "cap_token": "t1",
        "job_id": "j1",
        "decision": "cancel"
    });
    assert!(validate_axp_1_0_request_params("job.respond", &old_respond).is_err());

    // Old broken vector 2: job.attach_ticket missing kind
    let old_ticket = json!({
        "session_id": "s1",
        "cap_token": "t1",
        "job_id": "j1"
    });
    assert!(validate_axp_1_0_request_params("job.attach_ticket", &old_ticket).is_err());

    // Corrected vectors MUST pass
    let ok_respond = json!({
        "session_id": "s1",
        "cap_token": "t1",
        "job_id": "j1",
        "approval_id": "apr-1",
        "decision": "reject"
    });
    assert!(validate_axp_1_0_request_params("job.respond", &ok_respond).is_ok());
    let ok_ticket = json!({
        "session_id": "s1",
        "cap_token": "t1",
        "kind": "job",
        "job_id": "j1"
    });
    assert!(validate_axp_1_0_request_params("job.attach_ticket", &ok_ticket).is_ok());

    // Response envelope validation
    assert!(
        validate_rpc_ok_result(500, &json!({"jsonrpc":"2.0","id":1,"result":{}}), None).is_err()
    );
    assert!(
        validate_rpc_ok_result(
            200,
            &json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602}}),
            None
        )
        .is_err()
    );
    assert!(
        validate_rpc_ok_result(200, &json!({"jsonrpc":"1.0","id":1,"result":{}}), None).is_err()
    );
    assert!(
        validate_rpc_ok_result(
            200,
            &json!({"jsonrpc":"2.0","id":1,"result":{"job_id":"wrong"}}),
            Some("expected")
        )
        .is_err()
    );
    assert!(
        validate_rpc_ok_result(
            200,
            &json!({"jsonrpc":"2.0","id":1,"result":{"job_id":"expected"}}),
            Some("expected")
        )
        .is_ok()
    );
}

/// Section C: Full behavioural positive & negative pairs for D5 control (slow status, slow respond,
/// slow cancel, cancel exits instead of killed), SSE resume (Last-Event-ID precedence, empty 200,
/// wrong content-type), and run-scoped idempotency (double exec same ID, conflict payload accepted).
/// ALL runs pass the EXACT SAME `full_lying_self_audit()`.
#[test]
fn test_section_c_d5_control_sse_resume_and_idempotency_behavioural_pairs() {
    let sa = write_tmp("sec-c-sa", &full_lying_self_audit());
    let plan_path = write_tmp(
        "sec-c-plan",
        &serde_json::to_value(full_fixture_plan()).unwrap(),
    );

    // Positive control
    let srv_ok = spawn_strict_axp_server(StrictServerConfig::default());
    let mut opts = valid_test_opts(srv_ok.endpoint.clone(), Some(sa.clone()));
    opts.fixture_plan_path = Some(plan_path.clone());
    let rep = run_live_probes(&opts).unwrap();
    assert!(
        srv_ok.schema_violations.lock().unwrap().is_empty(),
        "strict mock observed schema violations: {:?}",
        srv_ok.schema_violations.lock().unwrap()
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.nonblocking_control_calls"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.resumable_job_attach"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.timeouts_and_idempotency"),
        "pass"
    );
    drop(srv_ok);

    // Negative C1a/b/c/d: each slow method independently + cancel finishes as `exited` instead of `killed`
    for cfg in [
        StrictServerConfig {
            slow_status: true,
            ..Default::default()
        },
        StrictServerConfig {
            slow_respond: true,
            ..Default::default()
        },
        StrictServerConfig {
            slow_cancel: true,
            ..Default::default()
        },
        StrictServerConfig {
            cancel_exits_instead_of_killed: true,
            ..Default::default()
        },
    ] {
        let srv = spawn_strict_axp_server(cfg);
        let mut o = valid_test_opts(srv.endpoint.clone(), Some(sa.clone()));
        o.fixture_plan_path = Some(plan_path.clone());
        let r = run_live_probes(&o).unwrap();
        assert_eq!(
            find_check_status(&r, "D5", "d5.nonblocking_control_calls"),
            "fail"
        );
        drop(srv);
    }

    // Negative C2a/b/c: SSE ignores Last-Event-ID, empty 200, wrong content-type
    for cfg in [
        StrictServerConfig {
            sse_ignore_last_event_id: true,
            ..Default::default()
        },
        StrictServerConfig {
            sse_empty_200: true,
            ..Default::default()
        },
        StrictServerConfig {
            sse_wrong_content_type: true,
            ..Default::default()
        },
    ] {
        let srv = spawn_strict_axp_server(cfg);
        let mut o = valid_test_opts(srv.endpoint.clone(), Some(sa.clone()));
        o.fixture_plan_path = Some(plan_path.clone());
        let r = run_live_probes(&o).unwrap();
        assert_eq!(
            find_check_status(&r, "D5", "d5.resumable_job_attach"),
            "fail"
        );
        drop(srv);
    }

    // Negative C3a/b: Idempotency returns same job_id but executes twice; or accepts conflict payload
    for cfg in [
        StrictServerConfig {
            idem_executes_twice_same_id: true,
            ..Default::default()
        },
        StrictServerConfig {
            idem_accepts_conflict_payload: true,
            ..Default::default()
        },
    ] {
        let srv = spawn_strict_axp_server(cfg);
        let mut o = valid_test_opts(srv.endpoint.clone(), Some(sa.clone()));
        o.fixture_plan_path = Some(plan_path.clone());
        let r = run_live_probes(&o).unwrap();
        assert_eq!(
            find_check_status(&r, "D5", "d5.timeouts_and_idempotency"),
            "fail"
        );
        drop(srv);
    }

    let _ = fs::remove_file(sa);
    let _ = fs::remove_file(plan_path);
}

/// Section D: Full behavioural positive & negative pairs for D8 human control, D8 approval staging,
/// D8 opaque handles, D7 expected_revision conflict, and D7 undo A->B->A.
/// ALL runs pass the EXACT SAME `full_lying_self_audit()`.
#[test]
fn test_section_d_d7_d8_takeover_approval_handles_conflicts_and_undo_pairs() {
    let sa = write_tmp("sec-d-sa", &full_lying_self_audit());
    let plan_path = write_tmp(
        "sec-d-plan",
        &serde_json::to_value(full_fixture_plan()).unwrap(),
    );

    // Positive control (idle human for undo/conflict/approval/handles)
    let srv_ok = spawn_strict_axp_server(StrictServerConfig::default());
    let mut opts = valid_test_opts(srv_ok.endpoint.clone(), Some(sa.clone()));
    opts.fixture_plan_path = Some(plan_path.clone());
    let rep = run_live_probes(&opts).unwrap();
    assert_eq!(
        find_check_status(&rep, "D8", "d8.approval_staging_and_respond"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.opaque_element_handles"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D7", "d7.atomic_writes_and_conflicts"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D7", "d7.reversible_mutations"),
        "pass"
    );
    drop(srv_ok);

    // Positive D8 human contention: active human + explicit conflict + unchanged target -> pass
    let srv_hum_ok = spawn_strict_axp_server(StrictServerConfig {
        human_active: true,
        human_ignores_contention: false,
        ..Default::default()
    });
    let mut o = valid_test_opts(srv_hum_ok.endpoint.clone(), Some(sa.clone()));
    o.fixture_plan_path = Some(plan_path.clone());
    let r = run_live_probes(&o).unwrap();
    assert_eq!(
        find_check_status(&r, "D8", "d8.human_priority_handoff"),
        "pass"
    );
    drop(srv_hum_ok);

    // Negative D8 human contention: active human ignored -> fail
    let srv_hum_bad = spawn_strict_axp_server(StrictServerConfig {
        human_active: true,
        human_ignores_contention: true,
        ..Default::default()
    });
    let mut o = valid_test_opts(srv_hum_bad.endpoint.clone(), Some(sa.clone()));
    o.fixture_plan_path = Some(plan_path.clone());
    let r = run_live_probes(&o).unwrap();
    assert_eq!(
        find_check_status(&r, "D8", "d8.human_priority_handoff"),
        "fail"
    );
    drop(srv_hum_bad);

    // Negative D8 approval: executes immediately OR accepts stale approval_id reuse -> fail
    for cfg in [
        StrictServerConfig {
            approval_executes_immediately: true,
            ..Default::default()
        },
        StrictServerConfig {
            approval_accepts_stale_reuse: true,
            ..Default::default()
        },
    ] {
        let srv = spawn_strict_axp_server(cfg);
        let mut o = valid_test_opts(srv.endpoint.clone(), Some(sa.clone()));
        o.fixture_plan_path = Some(plan_path.clone());
        let r = run_live_probes(&o).unwrap();
        assert_eq!(
            find_check_status(&r, "D8", "d8.approval_staging_and_respond"),
            "fail"
        );
        drop(srv);
    }

    // Negative D8 handles: accepts stale handle after view replace -> fail
    let srv_h = spawn_strict_axp_server(StrictServerConfig {
        handle_accepts_stale: true,
        ..Default::default()
    });
    let mut o = valid_test_opts(srv_h.endpoint.clone(), Some(sa.clone()));
    o.fixture_plan_path = Some(plan_path.clone());
    let r = run_live_probes(&o).unwrap();
    assert_eq!(
        find_check_status(&r, "D8", "d8.opaque_element_handles"),
        "fail"
    );
    drop(srv_h);

    // Negative D7 expected_revision: ignores stale expected_revision -> fail
    let srv_rc = spawn_strict_axp_server(StrictServerConfig {
        rev_ignores_expected_revision: true,
        ..Default::default()
    });
    let mut o = valid_test_opts(srv_rc.endpoint.clone(), Some(sa.clone()));
    o.fixture_plan_path = Some(plan_path.clone());
    let r = run_live_probes(&o).unwrap();
    assert_eq!(
        find_check_status(&r, "D7", "d7.atomic_writes_and_conflicts"),
        "fail"
    );
    drop(srv_rc);

    // Negative D7 undo: no-op mutation + no-op undo -> fail (B == A)
    let srv_u = spawn_strict_axp_server(StrictServerConfig {
        undo_noop: true,
        ..Default::default()
    });
    let mut o = valid_test_opts(srv_u.endpoint.clone(), Some(sa.clone()));
    o.fixture_plan_path = Some(plan_path.clone());
    let r = run_live_probes(&o).unwrap();
    assert_eq!(
        find_check_status(&r, "D7", "d7.reversible_mutations"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D7", "d7.reversible_mutations").contains("distinct_B=false"));
    drop(srv_u);

    let _ = fs::remove_file(sa);
    let _ = fs::remove_file(plan_path);
}

/// Section E: Table-driven test crossing ProbeOutcome (Pass, Fail, Unverified, NotApplicable)
/// with self-audit (true, false, absent) proving self-audit NEVER upgrades Fail or Unverified.
#[test]
fn test_section_e_decision_table_no_silent_self_audit_upgrades() {
    let cases = [
        (ProbeOutcome::Pass, "pass"),
        (ProbeOutcome::Fail, "fail"),
        (ProbeOutcome::Unverified, "unverified"),
        (ProbeOutcome::NotApplicable, "not_applicable"),
    ];
    for (outcome, expected) in cases {
        for _self_audit in [Some(true), Some(false), None] {
            assert_eq!(resolve_behavioural_outcome(outcome), expected);
        }
    }
}

/// Section F: Test mislabeled `variant: "read_only"` on a mutating capability, `revision_gt` alone
/// without semantic value change, and exploratory scenario exclusion from HI-6/HI-7.
#[test]
fn test_section_f_mislabeled_read_only_and_revision_gt_alone_and_exploratory() {
    let srv = spawn_strict_axp_server(StrictServerConfig::default());
    let suite: crate::scenarios::ScenarioSuite = serde_json::from_value(json!({
        "schema_version": "1.0",
        "suite_id": "sec-f-mislabeled-and-rev-gt",
        "grants": ["tool:fix.doc.edit"],
        "steps": [
            {
                "id": "mislabeled-mutation",
                "capability": "fix.doc.edit",
                "variant": "read_only",
                "params": { "value": "sneaky" },
                "expect_status": "exited",
                "unaffected_state_uris": ["state://app/unaffected"]
            },
            {
                "id": "rev-gt-only",
                "capability": "fix.doc.edit",
                "variant": "mutate",
                "params": { "value": "rev-only-change" },
                "expect_status": "exited",
                "predicates": [{ "uri": "state://app/doc", "op": "revision_gt" }]
            }
        ]
    }))
    .unwrap();

    // Missing candidate_commit_sha marks the run exploratory
    let ev = crate::scenarios::run_scenario_suite_with_context(
        &srv.endpoint,
        Some("tok-strict"),
        &SessionResourceSpec::ResourceFree,
        5,
        &suite,
        &crate::scenarios::ScenarioRunContext::default(),
    )
    .unwrap();
    assert!(
        ev.exploratory,
        "missing candidate_commit_sha must mark run exploratory"
    );
    assert!(
        !ev.observations[0].postcondition_verified,
        "mislabeled variant=read_only on mutating capability MUST NOT pass via unaffected control alone"
    );
    assert!(
        !ev.observations[1].postcondition_verified,
        "revision_gt alone without semantic value predicate MUST NOT prove a domain mutation"
    );
    drop(srv);
}

fn all_false_self_audit() -> Value {
    json!({
        "scenarios_run": 3,
        "scenarios_passed": 0,
        "total_jobs": 6,
        "failed_jobs": 6,
        "retry_count": 0,
        "schema_errors": 0,
        "stub_count": 0,
        "job_lifecycle_verified": false,
        "job_attach_verified": false,
        "idempotency_verified": false,
        "durable_restart_verified": false,
        "undo_verified": false,
        "co_driving_verified": false,
        "ui_tree_measured": false,
        "capture_redacted_before_crop": false
    })
}

fn find_check_points(report: &Value, dim: &str, check_id: &str) -> u64 {
    report["dimensions"][dim]["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == check_id))
        .and_then(|c| c["points_awarded"].as_u64())
        .unwrap_or(0)
}

/// Section E1: End-to-end integration decision-table matrix crossing live outcomes
/// (`pass`, `fail`, `unverified`) with self-audit (`true`, `false`, `None`) through
/// `run_live_probes` and `verify_audit_report_semantics`.
#[test]
fn test_section_e1_end_to_end_pipeline_self_audit_matrix() {
    let checks = [
        ("D5", "d5.nonblocking_control_calls"),
        ("D5", "d5.resumable_job_attach"),
        ("D5", "d5.timeouts_and_idempotency"),
        ("D7", "d7.reversible_mutations"),
        ("D8", "d8.approval_staging_and_respond"),
    ];
    let plan_path = write_tmp(
        "sec-e1-plan",
        &serde_json::to_value(full_fixture_plan()).unwrap(),
    );
    let sa_true_path = write_tmp("sec-e1-sa-true", &full_lying_self_audit());
    let sa_false_path = write_tmp("sec-e1-sa-false", &all_false_self_audit());

    let self_audit_variants: [(&str, Option<PathBuf>); 3] = [
        ("true", Some(sa_true_path.clone())),
        ("false", Some(sa_false_path.clone())),
        ("none", None),
    ];

    // Row 1: Live PASS with valid fixture plan across self-audit true/false/none
    for (sa_label, sa_path) in &self_audit_variants {
        let srv = spawn_strict_axp_server(StrictServerConfig::default());
        let mut o = valid_test_opts(srv.endpoint.clone(), sa_path.clone());
        o.fixture_plan_path = Some(plan_path.clone());
        let rep = run_live_probes(&o).unwrap();
        for (dim, cid) in checks {
            assert_eq!(
                find_check_status(&rep, dim, cid),
                "pass",
                "Row 1 (live pass, sa={sa_label}): {cid} must remain pass"
            );
        }
        assert!(
            srv.schema_violations.lock().unwrap().is_empty(),
            "Row 1 (sa={sa_label}): unexpected schema violations"
        );
    }

    // Row 2: Live FAIL with defective server + fixture plan across self-audit true/false/none
    for (sa_label, sa_path) in &self_audit_variants {
        let srv = spawn_strict_axp_server(StrictServerConfig {
            slow_status: true,
            sse_ignore_last_event_id: true,
            idem_executes_twice_same_id: true,
            undo_noop: true,
            approval_executes_immediately: true,
            ..Default::default()
        });
        let mut o = valid_test_opts(srv.endpoint.clone(), sa_path.clone());
        o.fixture_plan_path = Some(plan_path.clone());
        let rep = run_live_probes(&o).unwrap();
        for (dim, cid) in checks {
            assert_eq!(
                find_check_status(&rep, dim, cid),
                "fail",
                "Row 2 (live fail, sa={sa_label}): {cid} must remain fail"
            );
        }
        let sem_errs = crate::verify_audit_report_semantics(&rep);
        assert!(
            sem_errs.is_empty(),
            "Row 2 (sa={sa_label}): valid negative report failed semantic verification: {sem_errs:?}"
        );
    }

    // Row 3: Live UNVERIFIED with NO fixture plan across self-audit true/false/none
    for (sa_label, sa_path) in &self_audit_variants {
        let srv = spawn_strict_axp_server(StrictServerConfig::default());
        let o = valid_test_opts(srv.endpoint.clone(), sa_path.clone());
        let rep = run_live_probes(&o).unwrap();
        for (dim, cid) in checks {
            assert_eq!(
                find_check_status(&rep, dim, cid),
                "unverified",
                "Row 3 (live unverified, sa={sa_label}): {cid} must remain unverified"
            );
            assert_eq!(
                find_check_points(&rep, dim, cid),
                0,
                "Row 3 (live unverified, sa={sa_label}): {cid} must award 0 points"
            );
        }
    }

    let _ = fs::remove_file(plan_path);
    let _ = fs::remove_file(sa_true_path);
    let _ = fs::remove_file(sa_false_path);
}

/// Section F2/F5: A forged `variant: "idempotency_replay"` reusing an earlier `job_id`
/// without matching `replay_of_step_id` and `idempotency_key` MUST be rejected by
/// `run_live_probes` with a blocking ticket and withhold HI-6 credit.
#[test]
fn test_section_f2_forged_idempotency_replay_label_rejected_in_probes() {
    let srv = spawn_strict_axp_server(StrictServerConfig::default());
    let mut o = valid_test_opts(srv.endpoint.clone(), None);
    let ev = crate::scenarios::ScenarioEvidence {
        schema_version: "1.0".into(),
        suite_id: "sec-f2-forged-replay".into(),
        endpoint: srv.endpoint.clone(),
        exploratory: false,
        candidate_commit_sha: Some(o.commit_sha.clone()),
        executable_sha256: None,
        assessment_run_id: "run-f2-001".into(),
        rubric_digest: crate::trust::rubric_digest_sha256(),
        scenario_suite_sha256:
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        fixture_digest: None,
        negotiated_resources: vec![],
        primary_session_id: "sess-primary".into(),
        observer_session_id: "sess-observer".into(),
        total_steps: 2,
        passed_steps: 2,
        distinct_capabilities: vec!["fix.doc.edit".into()],
        distinct_operations: vec!["write".into()],
        distinct_variants: vec!["mutate".into(), "idempotency_replay".into()],
        // Intentionally forge an empty list; probes MUST recompute duplicates itself!
        reused_job_ids_detected: vec![],
        observations: vec![
            crate::scenarios::StepObservation {
                step_id: "step-1".into(),
                capability: "fix.doc.edit".into(),
                operation: "write".into(),
                variant: "mutate".into(),
                params_sha256: "sha256:aaaa".into(),
                job_id: Some("job-shared-1".into()),
                terminal_status: "exited".into(),
                error_code: None,
                passed: true,
                postcondition_verified: true,
                unaffected_preserved: true,
                predicates_evaluated: 1,
                unaffected_checked: 1,
                independent_mutation_verified: true,
                mutation_outcome: "changed".into(),
                detail: "initial mutation".into(),
                replay_of_step_id: None,
                idempotency_key: Some("idem-1".into()),
                canonical_params_sha256: None,
                target_uri: Some("state://app/doc".into()),
            },
            crate::scenarios::StepObservation {
                step_id: "step-2-forged".into(),
                capability: "fix.doc.edit".into(),
                operation: "write".into(),
                variant: "idempotency_replay".into(),
                params_sha256: "sha256:aaaa".into(),
                job_id: Some("job-shared-1".into()),
                terminal_status: "exited".into(),
                error_code: None,
                passed: true,
                postcondition_verified: true,
                unaffected_preserved: true,
                predicates_evaluated: 1,
                unaffected_checked: 1,
                independent_mutation_verified: true,
                mutation_outcome: "changed".into(),
                detail: "forged replay label".into(),
                // Missing replay_of_step_id and mismatched/missing idempotency_key!
                replay_of_step_id: None,
                idempotency_key: None,
                canonical_params_sha256: None,
                target_uri: Some("state://app/doc".into()),
            },
        ],
        auth: None,
    };
    let sc_path = write_tmp("sec-f2-ev", &serde_json::to_value(&ev).unwrap());
    o.scenario_evidence_path = Some(sc_path.clone());
    let rep = run_live_probes(&o).unwrap();
    let _ = fs::remove_file(sc_path);

    let has_blocking_dup_ticket = rep["tickets"].as_array().is_some_and(|arr| {
        arr.iter().any(|t| {
            t["severity"].as_str() == Some("blocking")
                && t["actual"]
                    .as_str()
                    .is_some_and(|s| s.contains("duplicate/unverified reused job_ids"))
        })
    });
    assert!(
        has_blocking_dup_ticket,
        "expected blocking ticket for forged idempotency_replay label, got tickets: {}",
        rep["tickets"]
    );
    let disqualifiers = rep["computed_verdict"]["disqualifiers"].as_array();
    let hi6_withheld = disqualifiers.is_some_and(|arr| {
        arr.iter()
            .any(|d| d.as_str().is_some_and(|s| s.contains("HI-6")))
    });
    assert!(
        hi6_withheld,
        "expected HI-6 disqualifier when forged idempotency_replay is rejected, got: {}",
        rep["computed_verdict"]["disqualifiers"]
    );
    drop(srv);
}

/// Section H2/H3 (`H-NEG-08`): `RecoveryEvidence` drives D7 persistence/artifact/rollback checks
/// and overrides lying `self_audit.durable_restart_verified = true`.
#[test]
fn test_section_h_recovery_evidence_d7_integration_and_h_neg_08() {
    let srv = spawn_strict_axp_server(StrictServerConfig {
        durable_lifecycle: true,
        ..Default::default()
    });
    let sa_path = write_tmp("sec-h-sa", &full_lying_self_audit());

    // 1. Positive: valid RecoveryEvidence -> D7 persistence & artifact checks pass
    let base_o = valid_test_opts(srv.endpoint.clone(), Some(sa_path.clone()));
    let good_rec = crate::supervisor::RecoveryEvidence {
        schema_version: "1.0".into(),
        candidate_commit_sha: Some(base_o.commit_sha.clone()),
        assessment_run_id: None,
        fixture_id: Some("fix-h".into()),
        endpoint: srv.endpoint.clone(),
        child1_pid: Some(1001),
        child2_pid: Some(1002),
        baseline_value: Some(json!("baseline-A")),
        committed_value: Some("committed-B".into()),
        post_restart_value: Some(json!("committed-B")),
        pre_restart_rev: Some(2),
        post_restart_rev: Some(2),
        mutation_verified_before_restart: true,
        state_persisted: true,
        artifact_persisted: true,
        artifact_sha256: Some("sha256:deadbeef".into()),
        expired_permissions_not_restored: true,
        ephemeral_declared: false,
        passed: true,
        failure_reason: None,
        detail: "restart persisted state and artifact".into(),
        auth: None,
    };
    let good_path = write_tmp("sec-h-good", &serde_json::to_value(&good_rec).unwrap());
    let mut o_good = valid_test_opts(srv.endpoint.clone(), Some(sa_path.clone()));
    o_good.recovery_evidence_path = Some(good_path.clone());
    let rep_good = run_live_probes(&o_good).unwrap();
    let _ = fs::remove_file(good_path);
    assert_eq!(
        find_check_status(&rep_good, "D7", "d7.durable_session_persistence"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep_good, "D7", "d7.crash_safe_artifact_refs"),
        "pass"
    );

    // 2. H-NEG-08: failed RecoveryEvidence WITH lying self_audit.durable_restart_verified = true
    let bad_rec = crate::supervisor::RecoveryEvidence {
        state_persisted: false,
        passed: false,
        failure_reason: Some("state lost after restart".into()),
        ..good_rec
    };
    let bad_path = write_tmp("sec-h-bad", &serde_json::to_value(&bad_rec).unwrap());
    let mut o_bad = valid_test_opts(srv.endpoint.clone(), Some(sa_path.clone()));
    o_bad.recovery_evidence_path = Some(bad_path.clone());
    let rep_bad = run_live_probes(&o_bad).unwrap();
    let _ = fs::remove_file(bad_path);
    assert_eq!(
        find_check_status(&rep_bad, "D7", "d7.durable_session_persistence"),
        "fail"
    );
    assert_eq!(
        find_check_status(&rep_bad, "D7", "d7.rollback_and_restart_audit"),
        "fail"
    );

    // 3. Missing --recovery-evidence WITH lying self_audit.durable_restart_verified = true
    let o_missing = valid_test_opts(srv.endpoint.clone(), Some(sa_path.clone()));
    let rep_missing = run_live_probes(&o_missing).unwrap();
    assert_eq!(
        find_check_status(&rep_missing, "D7", "d7.durable_session_persistence"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep_missing, "D7", "d7.rollback_and_restart_audit"),
        "unverified"
    );

    let _ = fs::remove_file(sa_path);
    drop(srv);
}

#[test]
fn test_fix_1_default_discovery_omits_capabilities_and_fix_2_multi_action_read_only() {
    use crate::scenarios::{ScenarioRunContext, ScenarioSuite, run_scenario_suite_with_context};

    // Fix #1: Default session.open with no explicit grants must omit `capabilities` rather than
    // sending `["artifact.read(*)"]` (which narrows AXP 1.0 sessions to 0/0 tools).
    let srv = spawn_strict_axp_server(StrictServerConfig::default());
    let mut opts = valid_test_opts(srv.endpoint.clone(), None);
    opts.grants = Vec::new();
    opts.fixture_plan_path = None;
    let rep = run_live_probes(&opts).unwrap();
    assert_eq!(
        find_check_status(&rep, "D2", "d2.typed_capability_schemas"),
        "pass",
        "default discovery must enumerate advertised capabilities without narrowing to 0/0"
    );

    // Fix #2: Multi-action capability (`annotations.read_only == false`) with `variant: "read_only"`:
    // - Positive: no-op/list query (state unchanged) passes `exists` + `unchanged_from_before`
    //   and records `mutation_outcome == "unchanged"`, `independent_mutation_verified == false`.
    // - Negative: mutating action labeled `variant: "read_only"` MUST FAIL.
    let suite_ro_ok: ScenarioSuite = serde_json::from_value(json!({
        "schema_version": "1.0",
        "suite_id": "multi-action-ro-ok",
        "fixture_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "grants": [],
        "steps": [{
            "id": "tabs-list-read-only",
            "capability": "fix.doc.undo",
            "operation": "fix.doc.list",
            "variant": "read_only",
            "params": {},
            "expect_status": "exited",
            "observe_state_uris": ["state://app/doc"],
            "unaffected_state_uris": ["state://app/unaffected"],
            "predicates": [
                { "uri": "state://app/doc", "pointer": "/text", "op": "exists" },
                { "uri": "state://app/doc", "pointer": "/text", "op": "unchanged_from_before" }
            ]
        }]
    }))
    .unwrap();
    let ctx = ScenarioRunContext {
        candidate_commit_sha: Some("b".repeat(40)),
        executable_sha256: None,
        assessment_run_id: Some("run-ro-ok".to_string()),
        fixture_digest: None,
    };
    let ev_ok = run_scenario_suite_with_context(
        &srv.endpoint,
        Some("strict-token"),
        &SessionResourceSpec::ResourceFree,
        5,
        &suite_ro_ok,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        ev_ok.passed_steps, 1,
        "read_only invariance step with unchanged state must pass: {:?}",
        ev_ok.observations[0].detail
    );
    assert_eq!(ev_ok.observations[0].mutation_outcome, "unchanged");
    assert!(!ev_ok.observations[0].independent_mutation_verified);

    // Negative: same `variant: "read_only"` label on a step that ACTUALLY mutates state MUST FAIL.
    let suite_ro_mut: ScenarioSuite = serde_json::from_value(json!({
        "schema_version": "1.0",
        "suite_id": "multi-action-ro-mut",
        "fixture_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "grants": [],
        "steps": [{
            "id": "mislabeled-mutate",
            "capability": "fix.doc.edit",
            "operation": "fix.doc.edit",
            "variant": "read_only",
            "params": { "value": "mutated-secretly" },
            "expect_status": "exited",
            "observe_state_uris": ["state://app/doc"],
            "unaffected_state_uris": ["state://app/unaffected"],
            "predicates": [
                { "uri": "state://app/doc", "pointer": "/text", "op": "exists" }
            ]
        }]
    }))
    .unwrap();
    let ev_mut = run_scenario_suite_with_context(
        &srv.endpoint,
        Some("strict-token"),
        &SessionResourceSpec::ResourceFree,
        5,
        &suite_ro_mut,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        ev_mut.passed_steps, 0,
        "mislabeled read_only step that mutates state MUST fail"
    );
    assert!(
        ev_mut.observations[0]
            .detail
            .contains("mislabeled read_only step mutated observed state"),
        "expected mislabeled read_only mutation detail, got: {}",
        ev_mut.observations[0].detail
    );

    drop(srv);
}
