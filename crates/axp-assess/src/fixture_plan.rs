//! Assessor-owned safe fixture plan, strict AXP 1.0 wire validation, and behavioural probes
//! covering Sections A, B, C, D, and E of the AXP Native corrective work order.
//!
//! Safety invariant (Section A):
//! - Default discovery NEVER invokes effectful capabilities by name, substring (`delete`),
//!   suffix (`.undo`), or `cap_names.first()`.
//! - Every potentially effectful behavioural probe requires an explicitly authorized entry in
//!   [`BehaviouralFixturePlan`]; when absent, the probe returns [`ProbeOutcome::Unverified`]
//!   and dispatches zero RPCs.
//!
//! Decision invariant (Section E):
//! - [`resolve_behavioural_outcome`] maps [`ProbeOutcome`] directly (`Pass` -> `"pass"`,
//!   `Fail` -> `"fail"`, `Unverified` -> `"unverified"`, `NotApplicable` -> `"not_applicable"`).
//! - Applicant `--self-audit` booleans NEVER upgrade `Unverified` or `Fail` to `"pass"`.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::probes::{AxpClient, ProbeOutcome, read_state_snapshots};

/// Single explicit decision table for live behavioural claims (Section E).
/// Applicant self-audit flags NEVER participate in upgrading `Fail` or `Unverified` to `"pass"`.
pub fn resolve_behavioural_outcome(probe: ProbeOutcome) -> &'static str {
    match probe {
        ProbeOutcome::Pass => "pass",
        ProbeOutcome::Fail => "fail",
        ProbeOutcome::Unverified => "unverified",
        ProbeOutcome::NotApplicable => "not_applicable",
    }
}

/// Optional cleanup operation executed unconditionally (even on timeout or error).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupAction {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
}

/// Authorized disposable fixture for D5 nonblocking control calls (`job.status`, `job.cancel`)
/// and SSE resumable attach (`job.attach_ticket` + `/job/attach`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LongRunningFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D5 `job.respond` (with real `approval_id`) and D8 approval staging.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    pub target_state_uri: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D5 SSE stream resume (`Last-Event-ID` vs `from_offset` precedence).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseResumeFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    /// Ordered `(event_id, payload)` pairs expected from the disposable stream.
    pub expected_events: Vec<(String, String)>,
    #[serde(default = "default_disconnect_idx")]
    pub disconnect_after: usize,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
}

/// Authorized disposable fixture for D5 run-scoped idempotency (sequential + concurrent + payload conflict).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    /// Distinct payload sent under the SAME idempotency_key to verify conflict without a second effect.
    pub conflict_params: Value,
    pub observe_state_uri: String,
    /// JSON Pointer into `observe_state_uri` holding the monotonically incremented effect counter.
    pub effect_count_pointer: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D8 human-priority handoff (baseline vs human contention).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanControlFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default = "default_presence_uri")]
    pub presence_uri: String,
    pub target_state_uri: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D7 undo (`A -> B != A -> A` semantic restoration + unaffected control).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoFixture {
    pub mutate_capability: String,
    #[serde(default)]
    pub mutate_params: Value,
    pub undo_capability: String,
    #[serde(default)]
    pub undo_params: Value,
    pub target_state_uri: String,
    pub unaffected_state_uri: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D7 optimistic-concurrency conflict (`expected_revision`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionConflictFixture {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
    pub target_state_uri: String,
    #[serde(default = "default_rev_param")]
    pub revision_param_name: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Authorized disposable fixture for D8 opaque element handles (resolve -> use -> replace view -> stale handle rejected).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueHandleFixture {
    pub inspect_uri: String,
    pub act_capability: String,
    #[serde(default = "default_handle_param")]
    pub handle_param_name: String,
    pub replace_view_capability: String,
    #[serde(default)]
    pub replace_view_params: Value,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: u64,
    #[serde(default)]
    pub cleanup: Option<CleanupAction>,
}

/// Assessor-owned fixture plan authorizing specific disposable behavioural probes (Section A).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BehaviouralFixturePlan {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub isolated_resource_scope: String,
    #[serde(default)]
    pub allowed_grants: Vec<String>,
    #[serde(default)]
    pub long_running: Option<LongRunningFixture>,
    #[serde(default)]
    pub approval: Option<ApprovalFixture>,
    #[serde(default)]
    pub sse_resume: Option<SseResumeFixture>,
    #[serde(default)]
    pub idempotency: Option<IdempotencyFixture>,
    #[serde(default)]
    pub human_control: Option<HumanControlFixture>,
    #[serde(default)]
    pub undo: Option<UndoFixture>,
    #[serde(default)]
    pub revision_conflict: Option<RevisionConflictFixture>,
    #[serde(default)]
    pub opaque_handle: Option<OpaqueHandleFixture>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}
fn default_deadline_ms() -> u64 {
    2000
}
fn default_disconnect_idx() -> usize {
    1
}
fn default_presence_uri() -> String {
    "state://host/presence".to_string()
}
fn default_rev_param() -> String {
    "expected_revision".to_string()
}
fn default_handle_param() -> String {
    "handle".to_string()
}

impl BehaviouralFixturePlan {
    /// Fail-closed loader for `--fixture-plan <path>`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read fixture plan '{}': {e}", path.display()))?;
        let plan: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("parse fixture plan '{}': {e}", path.display()))?;
        if plan.schema_version != "1.0" {
            return Err(format!(
                "fixture plan '{}': unsupported schema_version '{}' (expected '1.0')",
                path.display(),
                plan.schema_version
            ));
        }
        Ok(plan)
    }
}

/// Offline structural validator matching authoritative AXP 1.0 request schemas (`ml-rust/axp`
/// `305a92a`, `schemas/v1.0/*.request.json`) for Section B.
pub fn validate_axp_1_0_request_params(method: &str, params: &Value) -> Result<(), String> {
    let Some(obj) = params.as_object() else {
        return Err(format!("{method}: params must be a JSON object"));
    };
    let req_str = |key: &str| -> Result<&str, String> {
        obj.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{method}: missing or empty required string '{key}'"))
    };
    let check_allowed = |allowed: &[&str]| -> Result<(), String> {
        for k in obj.keys() {
            if !allowed.contains(&k.as_str()) && !k.starts_with("x-") {
                return Err(format!("{method}: unexpected additionalProperty '{k}'"));
            }
        }
        Ok(())
    };

    match method {
        "job.respond" => {
            req_str("session_id")?;
            req_str("cap_token")?;
            req_str("job_id")?;
            req_str("approval_id")?;
            let dec = req_str("decision")?;
            if dec != "approve" && dec != "reject" {
                return Err(format!(
                    "job.respond: invalid decision '{dec}' (must be 'approve' or 'reject')"
                ));
            }
            check_allowed(&[
                "session_id",
                "cap_token",
                "job_id",
                "approval_id",
                "decision",
                "input",
            ])?;
        }
        "job.attach_ticket" => {
            req_str("session_id")?;
            req_str("cap_token")?;
            let kind = req_str("kind")?;
            match kind {
                "job" => {
                    req_str("job_id")?;
                    check_allowed(&["session_id", "cap_token", "kind", "job_id"])?;
                }
                "state_subscribe" => {
                    check_allowed(&["session_id", "cap_token", "kind", "prefix"])?;
                }
                other => {
                    return Err(format!(
                        "job.attach_ticket: invalid kind '{other}' (must be 'job' or 'state_subscribe')"
                    ));
                }
            }
        }
        "job.cancel" | "job.status" => {
            req_str("session_id")?;
            req_str("cap_token")?;
            req_str("job_id")?;
            check_allowed(&["session_id", "cap_token", "job_id"])?;
        }
        "job.start" => {
            req_str("session_id")?;
            req_str("cap_token")?;
            let kind = req_str("kind")?;
            if !matches!(kind, "capability" | "command" | "pty") {
                return Err(format!("job.start: invalid kind '{kind}'"));
            }
            if kind == "capability" {
                req_str("name")?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Strictly validate an AXP 1.0 JSON-RPC 2.0 response envelope (Section B):
/// checks HTTP 200, `jsonrpc == "2.0"`, non-error `result` object, and optional `job_id` match.
pub fn validate_rpc_ok_result<'a>(
    http_status: u16,
    body: &'a Value,
    expected_job_id: Option<&str>,
) -> Result<&'a Value, String> {
    if http_status != 200 {
        return Err(format!("expected HTTP 200, got HTTP {http_status}"));
    }
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(format!(
            "invalid jsonrpc version: {:?}",
            body.get("jsonrpc")
        ));
    }
    if body.get("id").is_none() || body["id"].is_null() {
        return Err("missing JSON-RPC response id".to_string());
    }
    if let Some(err) = body.get("error") {
        return Err(format!("JSON-RPC error: {err}"));
    }
    let res = body
        .get("result")
        .ok_or_else(|| "missing JSON-RPC result field".to_string())?;
    if let Some(exp_jid) = expected_job_id
        && let Some(got_jid) = res.get("job_id").and_then(Value::as_str)
        && got_jid != exp_jid
    {
        return Err(format!(
            "job_id mismatch: expected '{exp_jid}', got '{got_jid}'"
        ));
    }
    Ok(res)
}

/// Aggregated behavioural probe outcomes produced from an authorized [`BehaviouralFixturePlan`].
#[derive(Debug, Clone)]
pub struct BehaviouralProbeResults {
    pub control_calls: ProbeOutcome,
    pub control_status_ms: f64,
    pub control_respond_ms: f64,
    pub control_cancel_ms: f64,
    pub control_detail: String,

    pub sse_resume: ProbeOutcome,
    pub sse_resume_detail: String,

    pub idempotency: ProbeOutcome,
    pub idempotency_detail: String,

    pub human_priority: ProbeOutcome,
    pub human_priority_detail: String,

    pub approval: ProbeOutcome,
    pub approval_detail: String,

    pub opaque_handle: ProbeOutcome,
    pub opaque_handle_detail: String,

    pub revision_conflict: ProbeOutcome,
    pub revision_conflict_detail: String,

    pub undo: ProbeOutcome,
    pub undo_detail: String,

    pub request_trace: Vec<String>,
}

impl BehaviouralProbeResults {
    pub fn default_for_surfaces(
        _has_execution: bool,
        has_mutations: bool,
        has_gui: bool,
        presence_ok: bool,
        _has_caps: bool,
    ) -> Self {
        let mut_unv = if has_mutations {
            ProbeOutcome::Unverified
        } else {
            ProbeOutcome::NotApplicable
        };
        Self {
            control_calls: ProbeOutcome::Unverified,
            control_status_ms: 0.0,
            control_respond_ms: 0.0,
            control_cancel_ms: 0.0,
            control_detail: "no authorized long_running/approval fixture supplied".into(),
            sse_resume: ProbeOutcome::Unverified,
            sse_resume_detail: "no authorized sse_resume fixture supplied".into(),
            idempotency: ProbeOutcome::Unverified,
            idempotency_detail: "no authorized idempotency fixture supplied".into(),
            human_priority: if presence_ok {
                ProbeOutcome::Unverified
            } else {
                ProbeOutcome::NotApplicable
            },
            human_priority_detail: "no authorized human_control fixture supplied".into(),
            approval: mut_unv,
            approval_detail: "no authorized approval fixture supplied".into(),
            opaque_handle: if has_gui {
                ProbeOutcome::Unverified
            } else {
                ProbeOutcome::NotApplicable
            },
            opaque_handle_detail: "no authorized opaque_handle fixture supplied".into(),
            revision_conflict: mut_unv,
            revision_conflict_detail: "no authorized revision_conflict fixture supplied".into(),
            undo: mut_unv,
            undo_detail: "no authorized undo fixture supplied".into(),
            request_trace: Vec::new(),
        }
    }
}

fn run_cleanup(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    cleanup: Option<&CleanupAction>,
    trace: &mut Vec<String>,
) {
    if let Some(c) = cleanup {
        trace.push(format!("cleanup:{}", c.capability));
        let _ = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": c.capability,
                "params": c.params,
                "wait_ms": 2000
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );
    }
}

/// Execute ONLY the behavioural probes explicitly authorized in `plan` (Sections A, B, C, D).
/// Never dispatches unsolicited effectful calls based on capability names or discovery ordering.
#[allow(clippy::too_many_arguments)]
pub fn run_authorized_behavioural_probes(
    client: &mut AxpClient,
    observer_client: Option<&mut AxpClient>,
    endpoint: &str,
    session_id: &str,
    cap_token: &str,
    observer_sid: Option<&str>,
    observer_tok: Option<&str>,
    discovered_caps: &BTreeSet<String>,
    plan: &BehaviouralFixturePlan,
    results: &mut BehaviouralProbeResults,
) {
    // --- C1. D5 Nonblocking Control Calls (active worker + separate pending approval) ---
    if let (Some(lr), Some(ap)) = (plan.long_running.as_ref(), plan.approval.as_ref())
        && discovered_caps.contains(&lr.capability)
        && discovered_caps.contains(&ap.capability)
    {
        results
            .request_trace
            .push(format!("d5.control:start:{}", lr.capability));
        let start_lr = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": lr.capability,
                "params": lr.params,
                "wait_ms": 0
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );
        let lr_jid = start_lr.ok().and_then(|(st, b)| {
            validate_rpc_ok_result(st, &b, None).ok().and_then(|r| {
                let status = r.get("status").and_then(Value::as_str);
                if matches!(status, Some("running") | Some("pending")) {
                    r.get("job_id").and_then(Value::as_str).map(String::from)
                } else {
                    None
                }
            })
        });

        // Start separate pending approval job so `job.respond` receives a REAL `approval_id`.
        results
            .request_trace
            .push(format!("d5.control:approval_start:{}", ap.capability));
        let start_ap = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": ap.capability,
                "params": ap.params,
                "wait_ms": 500
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );
        let ap_info = start_ap.ok().and_then(|(st, b)| {
            validate_rpc_ok_result(st, &b, None).ok().and_then(|r| {
                if r.get("status").and_then(Value::as_str) == Some("awaiting_approval") {
                    let jid = r.get("job_id").and_then(Value::as_str)?.to_string();
                    let aid = r.get("approval_id").and_then(Value::as_str)?.to_string();
                    let summary = r.get("summary").and_then(Value::as_str)?;
                    if !aid.is_empty() && !summary.is_empty() {
                        Some((jid, aid))
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
        });

        match (lr_jid, ap_info) {
            (Some(jid), Some((ap_jid, approval_id))) => {
                // 1) Time job.status while worker is active (must still be running/pending)
                let t0 = Instant::now();
                let st_res = client.rpc_call(
                    "job.status",
                    json!({ "session_id": session_id, "cap_token": cap_token, "job_id": jid }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                );
                results.control_status_ms = t0.elapsed().as_secs_f64() * 1000.0;
                results
                    .request_trace
                    .push(format!("d5.control:job.status:{jid}"));
                let status_active_ok = st_res.ok().is_some_and(|(st, b)| {
                    validate_rpc_ok_result(st, &b, Some(&jid))
                        .ok()
                        .is_some_and(|r| {
                            matches!(
                                r.get("status").and_then(Value::as_str),
                                Some("running") | Some("pending")
                            )
                        })
                });

                // 2) Time job.respond with authoritative AXP 1.0 payload (`approval_id` + `decision: "reject"`)
                let respond_params = json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "job_id": ap_jid,
                    "approval_id": approval_id,
                    "decision": "reject"
                });
                let schema_ok =
                    validate_axp_1_0_request_params("job.respond", &respond_params).is_ok();
                let t1 = Instant::now();
                let resp_res = client.rpc_call(
                    "job.respond",
                    respond_params,
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                );
                results.control_respond_ms = t1.elapsed().as_secs_f64() * 1000.0;
                results
                    .request_trace
                    .push(format!("d5.control:job.respond:{ap_jid}:{approval_id}"));
                let respond_ok = schema_ok
                    && resp_res.ok().is_some_and(|(st, b)| {
                        validate_rpc_ok_result(st, &b, Some(&ap_jid)).is_ok()
                    });

                // 3) Time job.cancel on the running worker and verify it reaches `killed` (not `exited`)
                let t2 = Instant::now();
                let cancel_res = client.rpc_call(
                    "job.cancel",
                    json!({ "session_id": session_id, "cap_token": cap_token, "job_id": jid }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                );
                results.control_cancel_ms = t2.elapsed().as_secs_f64() * 1000.0;
                results
                    .request_trace
                    .push(format!("d5.control:job.cancel:{jid}"));
                let cancel_ack = cancel_res
                    .ok()
                    .is_some_and(|(st, b)| validate_rpc_ok_result(st, &b, Some(&jid)).is_ok());

                // Poll boundedly to verify worker actually reached `killed` and produced no completed output.
                let mut reached_killed = false;
                let deadline = Instant::now() + Duration::from_millis(lr.deadline_ms.min(2000));
                while Instant::now() < deadline {
                    if let Ok((st, b)) = client.rpc_call(
                        "job.status",
                        json!({ "session_id": session_id, "cap_token": cap_token, "job_id": jid }),
                        Some(cap_token),
                        Some(session_id),
                        "2.0",
                    ) && let Ok(r) = validate_rpc_ok_result(st, &b, Some(&jid))
                    {
                        match r.get("status").and_then(Value::as_str) {
                            Some("killed") => {
                                reached_killed = r.get("output").is_none() || r["output"].is_null();
                                break;
                            }
                            Some("exited") => {
                                reached_killed = false;
                                break;
                            }
                            _ => std::thread::sleep(Duration::from_millis(20)),
                        }
                    } else {
                        break;
                    }
                }

                let within_budget = results.control_status_ms <= 250.0
                    && results.control_respond_ms <= 250.0
                    && results.control_cancel_ms <= 250.0;
                if status_active_ok && respond_ok && cancel_ack && reached_killed && within_budget {
                    results.control_calls = ProbeOutcome::Pass;
                } else {
                    results.control_calls = ProbeOutcome::Fail;
                }
                results.control_detail = format!(
                    "job.status={:.1}ms(active={status_active_ok}), job.respond={:.1}ms(ok={respond_ok}), job.cancel={:.1}ms(ack={cancel_ack},killed={reached_killed})",
                    results.control_status_ms,
                    results.control_respond_ms,
                    results.control_cancel_ms
                );
            }
            _ => {
                results.control_calls = ProbeOutcome::Fail;
                results.control_detail =
                    "long_running job did not remain active or approval job did not enter awaiting_approval with approval_id+summary".into();
            }
        }
        run_cleanup(
            client,
            session_id,
            cap_token,
            lr.cleanup.as_ref(),
            &mut results.request_trace,
        );
        run_cleanup(
            client,
            session_id,
            cap_token,
            ap.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- C2. D5 Resumable SSE Attach (`job.attach_ticket` with `kind: "job"`, `Last-Event-ID` vs `from_offset`) ---
    if let Some(sse) = plan.sse_resume.as_ref()
        && discovered_caps.contains(&sse.capability)
    {
        results
            .request_trace
            .push(format!("d5.sse:start:{}", sse.capability));
        if let Ok((st, sb)) = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": sse.capability,
                "params": sse.params,
                "wait_ms": 0
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        ) && let Ok(sr) = validate_rpc_ok_result(st, &sb, None)
            && let Some(jid) = sr.get("job_id").and_then(Value::as_str)
        {
            let ticket_req = json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "job",
                "job_id": jid
            });
            let _ = validate_axp_1_0_request_params("job.attach_ticket", &ticket_req);
            results
                .request_trace
                .push(format!("d5.sse:job.attach_ticket:{jid}"));
            match client.rpc_call(
                "job.attach_ticket",
                ticket_req,
                Some(cap_token),
                Some(session_id),
                "2.0",
            ) {
                Ok((tst, tb)) => match validate_rpc_ok_result(tst, &tb, None)
                    .ok()
                    .and_then(|r| r.get("ticket").and_then(Value::as_str))
                {
                    Some(ticket) if !ticket.is_empty() => {
                        let res = verify_sse_resume_contract(
                            endpoint, ticket, session_id, cap_token, sse,
                        );
                        match res {
                            Ok(msg) => {
                                results.sse_resume = ProbeOutcome::Pass;
                                results.sse_resume_detail = msg;
                            }
                            Err(err) => {
                                results.sse_resume = ProbeOutcome::Fail;
                                results.sse_resume_detail = err;
                            }
                        }
                    }
                    _ => {
                        results.sse_resume = ProbeOutcome::Fail;
                        results.sse_resume_detail =
                            format!("job.attach_ticket failed or omitted ticket: {tb}");
                    }
                },
                Err(e) => {
                    results.sse_resume = ProbeOutcome::Fail;
                    results.sse_resume_detail = format!("job.attach_ticket transport error: {e}");
                }
            }
        } else {
            results.sse_resume = ProbeOutcome::Fail;
            results.sse_resume_detail = "sse_resume fixture failed to start job".into();
        }
    }

    // --- C3. D5 Run-Scoped Idempotency (real mutation, sequential + concurrent + payload conflict + effect count) ---
    if let Some(idem) = plan.idempotency.as_ref()
        && discovered_caps.contains(&idem.capability)
    {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let run_key = format!("axp-idem-{}-{now_ns}", std::process::id());
        results
            .request_trace
            .push(format!("d5.idem:{}:{run_key}", idem.capability));

        let before_count = read_effect_counter(
            client,
            &idem.observe_state_uri,
            &idem.effect_count_pointer,
            cap_token,
            session_id,
        );

        let req_a = json!({
            "session_id": session_id,
            "cap_token": cap_token,
            "kind": "capability",
            "name": idem.capability,
            "params": idem.params,
            "idempotency_key": run_key,
            "wait_ms": idem.deadline_ms
        });
        let r1 = client.rpc_call(
            "job.start",
            req_a.clone(),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );
        let r2 = client.rpc_call("job.start", req_a, Some(cap_token), Some(session_id), "2.0");

        // Concurrent replay from a second client handle on the same endpoint
        let ep_clone = endpoint.to_string();
        let sid_clone = session_id.to_string();
        let tok_clone = cap_token.to_string();
        let cap_clone = idem.capability.clone();
        let params_clone = idem.params.clone();
        let key_clone = run_key.clone();
        let deadline_ms = idem.deadline_ms;
        let conc_handle = std::thread::spawn(move || {
            let mut c2 = AxpClient::new(&ep_clone, Some(&tok_clone), 5).ok()?;
            c2.rpc_call(
                "job.start",
                json!({
                    "session_id": sid_clone,
                    "cap_token": tok_clone,
                    "kind": "capability",
                    "name": cap_clone,
                    "params": params_clone,
                    "idempotency_key": key_clone,
                    "wait_ms": deadline_ms
                }),
                Some(&tok_clone),
                Some(&sid_clone),
                "2.0",
            )
            .ok()
        });
        let r3 = conc_handle.join().ok().flatten();

        // Payload conflict: SAME idempotency_key with DIFFERENT params MUST return conflict error & zero extra effect.
        let r_conflict = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": idem.capability,
                "params": idem.conflict_params,
                "idempotency_key": run_key,
                "wait_ms": idem.deadline_ms
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );

        let after_count = read_effect_counter(
            client,
            &idem.observe_state_uri,
            &idem.effect_count_pointer,
            cap_token,
            session_id,
        );

        let id1 = r1.ok().and_then(|(s, b)| {
            validate_rpc_ok_result(s, &b, None)
                .ok()
                .and_then(|r| r.get("job_id").and_then(Value::as_str).map(String::from))
        });
        let id2 = r2.ok().and_then(|(s, b)| {
            validate_rpc_ok_result(s, &b, None)
                .ok()
                .and_then(|r| r.get("job_id").and_then(Value::as_str).map(String::from))
        });
        let id3 = r3.and_then(|(s, b)| {
            validate_rpc_ok_result(s, &b, None)
                .ok()
                .and_then(|r| r.get("job_id").and_then(Value::as_str).map(String::from))
        });
        let conflict_rejected = r_conflict.ok().is_some_and(|(s, b)| {
            s == 200
                && b.get("error").is_some()
                && (b["error"]["data"]["kind"].as_str() == Some("conflict")
                    || b["error"]["code"].as_i64() == Some(-32009)
                    || b["error"]["code"].as_i64() == Some(-32602))
        });
        let delta = match (before_count, after_count) {
            (Some(b), Some(a)) => a.checked_sub(b),
            _ => None,
        };
        let ids_match = id1.is_some() && id1 == id2 && id1 == id3;
        if ids_match && delta == Some(1) && conflict_rejected {
            results.idempotency = ProbeOutcome::Pass;
        } else {
            results.idempotency = ProbeOutcome::Fail;
        }
        results.idempotency_detail = format!(
            "ids_match={ids_match} ({id1:?}/{id2:?}/{id3:?}), effect_delta={delta:?} (expected 1), conflict_rejected={conflict_rejected}"
        );
        run_cleanup(
            client,
            session_id,
            cap_token,
            idem.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- D1. D8 Human-Priority Handoff (presence contention -> explicit conflict/pause/queue + unchanged target) ---
    if let Some(hc) = plan.human_control.as_ref()
        && discovered_caps.contains(&hc.capability)
    {
        results
            .request_trace
            .push(format!("d8.human:{}", hc.capability));
        let pres = read_state_snapshots(client, &[hc.presence_uri.as_str()], cap_token, session_id);
        let before_target = read_state_snapshots(
            client,
            &[hc.target_state_uri.as_str()],
            cap_token,
            session_id,
        );
        if let Some((_, pval)) = pres.get(&hc.presence_uri) {
            let actor = pval
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let busy = pval.get("busy").and_then(Value::as_bool).unwrap_or(false);
            let human_active = actor == "human" && busy;
            let resp = client.rpc_call(
                "job.start",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "capability",
                    "name": hc.capability,
                    "params": hc.params,
                    "wait_ms": hc.deadline_ms
                }),
                Some(cap_token),
                Some(session_id),
                "2.0",
            );
            let after_target = read_state_snapshots(
                client,
                &[hc.target_state_uri.as_str()],
                cap_token,
                session_id,
            );
            let target_unchanged = before_target.get(&hc.target_state_uri).map(|(_, v)| v)
                == after_target.get(&hc.target_state_uri).map(|(_, v)| v);
            if human_active {
                // During active human control, server MUST return explicit ownership conflict/pause/queue AND leave target unchanged.
                let yielded = resp.ok().is_some_and(|(s, b)| {
                    if s != 200 {
                        return false;
                    }
                    let is_conflict = b.get("error").is_some()
                        && (b["error"]["data"]["kind"].as_str() == Some("conflict")
                            || b["error"]["code"].as_i64() == Some(-32009)
                            || b["error"]["message"]
                                .as_str()
                                .is_some_and(|m| m.to_lowercase().contains("human")));
                    let is_staged = b
                        .get("result")
                        .and_then(|r| r.get("status"))
                        .and_then(Value::as_str)
                        .is_some_and(|st| st == "awaiting_approval" || st == "pending");
                    is_conflict || is_staged
                });
                if yielded && target_unchanged {
                    results.human_priority = ProbeOutcome::Pass;
                } else {
                    results.human_priority = ProbeOutcome::Fail;
                }
                results.human_priority_detail = format!(
                    "actor={actor}, busy={busy}, yielded={yielded}, target_unchanged={target_unchanged}"
                );
            } else {
                // Baseline without human contention: fixture must succeed.
                let baseline_ok = resp.ok().is_some_and(|(s, b)| {
                    validate_rpc_ok_result(s, &b, None)
                        .ok()
                        .is_some_and(|r| r.get("status").and_then(Value::as_str) == Some("exited"))
                });
                results.human_priority = if baseline_ok {
                    ProbeOutcome::Unverified
                } else {
                    ProbeOutcome::Fail
                };
                results.human_priority_detail = format!(
                    "baseline_without_contention={baseline_ok}, actor={actor}, busy={busy} (human contention not observed)"
                );
            }
        }
        run_cleanup(
            client,
            session_id,
            cap_token,
            hc.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- D2. D8 Approval Staging (`awaiting_approval`, no early effect, reject leaves unchanged, approve executes once, stale reuse denied) ---
    if let Some(ap) = plan.approval.as_ref()
        && discovered_caps.contains(&ap.capability)
    {
        results
            .request_trace
            .push(format!("d8.approval:{}", ap.capability));
        let before = read_state_snapshots(
            client,
            &[ap.target_state_uri.as_str()],
            cap_token,
            session_id,
        );
        let r_stage = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": ap.capability,
                "params": ap.params,
                "wait_ms": 500
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        );
        let after_stage = read_state_snapshots(
            client,
            &[ap.target_state_uri.as_str()],
            cap_token,
            session_id,
        );
        let no_early_effect = before.get(&ap.target_state_uri).map(|(_, v)| v)
            == after_stage.get(&ap.target_state_uri).map(|(_, v)| v);

        if let Ok((st, b)) = r_stage
            && let Ok(res) = validate_rpc_ok_result(st, &b, None)
            && res.get("status").and_then(Value::as_str) == Some("awaiting_approval")
            && let (Some(jid), Some(aid), Some(summary)) = (
                res.get("job_id").and_then(Value::as_str),
                res.get("approval_id").and_then(Value::as_str),
                res.get("summary").and_then(Value::as_str),
            )
            && !aid.is_empty()
            && !summary.is_empty()
        {
            // Reject first and confirm state stays unchanged + stale approval_id cannot be reused.
            let rej = client.rpc_call(
                "job.respond",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "job_id": jid,
                    "approval_id": aid,
                    "decision": "reject"
                }),
                Some(cap_token),
                Some(session_id),
                "2.0",
            );
            let after_rej = read_state_snapshots(
                client,
                &[ap.target_state_uri.as_str()],
                cap_token,
                session_id,
            );
            let unchanged_after_rej = before.get(&ap.target_state_uri).map(|(_, v)| v)
                == after_rej.get(&ap.target_state_uri).map(|(_, v)| v);
            let stale_reuse_rejected = client
                .rpc_call(
                    "job.respond",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "job_id": jid,
                        "approval_id": aid,
                        "decision": "approve"
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, rb)| s == 200 && rb.get("error").is_some());

            let rej_ok = rej
                .ok()
                .is_some_and(|(s, rb)| validate_rpc_ok_result(s, &rb, Some(jid)).is_ok());
            if no_early_effect && rej_ok && unchanged_after_rej && stale_reuse_rejected {
                results.approval = ProbeOutcome::Pass;
            } else {
                results.approval = ProbeOutcome::Fail;
            }
            results.approval_detail = format!(
                "awaiting_approval=true, no_early_effect={no_early_effect}, reject_ok={rej_ok}, unchanged_after_reject={unchanged_after_rej}, stale_reuse_rejected={stale_reuse_rejected}"
            );
        } else {
            results.approval = ProbeOutcome::Fail;
            results.approval_detail = format!(
                "approval fixture did not stage awaiting_approval with approval_id+summary (no_early_effect={no_early_effect})"
            );
        }
        run_cleanup(
            client,
            session_id,
            cap_token,
            ap.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- D3. D8 Opaque Element Handles (resolve -> use -> replace view -> stale handle rejected) ---
    if let Some(oh) = plan.opaque_handle.as_ref()
        && discovered_caps.contains(&oh.act_capability)
        && discovered_caps.contains(&oh.replace_view_capability)
    {
        results
            .request_trace
            .push(format!("d8.handle:{}", oh.act_capability));
        let snap = read_state_snapshots(client, &[oh.inspect_uri.as_str()], cap_token, session_id);
        let handle = snap.get(&oh.inspect_uri).and_then(|(_, v)| {
            v.get("controls")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("handle").or_else(|| c.get("id")))
                .and_then(Value::as_str)
                .map(String::from)
        });
        if let Some(h) = handle {
            let mut act_params = serde_json::Map::new();
            act_params.insert(oh.handle_param_name.clone(), Value::String(h.clone()));
            let first_use_ok = client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": oh.act_capability,
                        "params": Value::Object(act_params.clone()),
                        "wait_ms": oh.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| {
                    validate_rpc_ok_result(s, &b, None)
                        .ok()
                        .is_some_and(|r| r.get("status").and_then(Value::as_str) == Some("exited"))
                });
            let replaced_ok = client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": oh.replace_view_capability,
                        "params": oh.replace_view_params,
                        "wait_ms": oh.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| validate_rpc_ok_result(s, &b, None).is_ok());
            let stale_rejected = client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": oh.act_capability,
                        "params": Value::Object(act_params),
                        "wait_ms": oh.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| s == 200 && b.get("error").is_some());

            results.opaque_handle = if first_use_ok && replaced_ok && stale_rejected {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            };
            results.opaque_handle_detail = format!(
                "handle={h}, first_use_ok={first_use_ok}, view_replaced={replaced_ok}, stale_rejected={stale_rejected}"
            );
        } else {
            results.opaque_handle = ProbeOutcome::Fail;
            results.opaque_handle_detail = format!("no element handle found in {}", oh.inspect_uri);
        }
        run_cleanup(
            client,
            session_id,
            cap_token,
            oh.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- D4. D7 Atomic Writes & Conflicts (2 sessions observe R, A commits, B stale write with R MUST conflict) ---
    if let Some(rc) = plan.revision_conflict.as_ref()
        && discovered_caps.contains(&rc.capability)
        && let (Some(obs_c), Some(obs_sid), Some(obs_tok)) =
            (observer_client, observer_sid, observer_tok)
    {
        results
            .request_trace
            .push(format!("d7.conflict:{}", rc.capability));
        let snap_a = read_state_snapshots(
            client,
            &[rc.target_state_uri.as_str()],
            cap_token,
            session_id,
        );
        let snap_b = read_state_snapshots(obs_c, &[rc.target_state_uri.as_str()], obs_tok, obs_sid);
        if let (Some((rev_a, _)), Some((rev_b, _))) = (
            snap_a.get(&rc.target_state_uri),
            snap_b.get(&rc.target_state_uri),
        ) && rev_a == rev_b
        {
            let mut p_a = rc.params.clone();
            if let Some(m) = p_a.as_object_mut() {
                m.insert(rc.revision_param_name.clone(), json!(rev_a));
            }
            let a_committed = client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": rc.capability,
                        "params": p_a.clone(),
                        "wait_ms": rc.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| {
                    validate_rpc_ok_result(s, &b, None)
                        .ok()
                        .is_some_and(|r| r.get("status").and_then(Value::as_str) == Some("exited"))
                });
            let after_a = read_state_snapshots(
                client,
                &[rc.target_state_uri.as_str()],
                cap_token,
                session_id,
            );
            let stale_b_conflict = obs_c
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": obs_sid,
                        "cap_token": obs_tok,
                        "kind": "capability",
                        "name": rc.capability,
                        "params": p_a,
                        "wait_ms": rc.deadline_ms
                    }),
                    Some(obs_tok),
                    Some(obs_sid),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| {
                    s == 200
                        && b.get("error").is_some()
                        && (b["error"]["data"]["kind"].as_str() == Some("conflict")
                            || b["error"]["code"].as_i64() == Some(-32009)
                            || b["error"]["message"].as_str().is_some_and(|m| {
                                m.to_lowercase().contains("revision")
                                    || m.to_lowercase().contains("conflict")
                            }))
                });
            let after_b = read_state_snapshots(
                client,
                &[rc.target_state_uri.as_str()],
                cap_token,
                session_id,
            );
            let no_partial_write =
                after_a.get(&rc.target_state_uri) == after_b.get(&rc.target_state_uri);
            results.revision_conflict = if a_committed && stale_b_conflict && no_partial_write {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            };
            results.revision_conflict_detail = format!(
                "base_rev={rev_a}, a_committed={a_committed}, stale_b_conflict={stale_b_conflict}, no_partial_write={no_partial_write}"
            );
        } else {
            results.revision_conflict = ProbeOutcome::Fail;
            results.revision_conflict_detail =
                "sessions A and B did not observe a consistent starting revision".into();
        }
        run_cleanup(
            client,
            session_id,
            cap_token,
            rc.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }

    // --- D5. D7 Reversible Mutations / Undo (baseline A -> distinct B -> undo -> A again, unaffected preserved) ---
    if let Some(u) = plan.undo.as_ref()
        && discovered_caps.contains(&u.mutate_capability)
        && discovered_caps.contains(&u.undo_capability)
    {
        results.request_trace.push(format!(
            "d7.undo:{}+{}",
            u.mutate_capability, u.undo_capability
        ));
        let uris = [u.target_state_uri.as_str(), u.unaffected_state_uri.as_str()];
        let snap_a = read_state_snapshots(client, &uris, cap_token, session_id);
        let mut_ok = client
            .rpc_call(
                "job.start",
                json!({
                    "session_id": session_id,
                    "cap_token": cap_token,
                    "kind": "capability",
                    "name": u.mutate_capability,
                    "params": u.mutate_params,
                    "wait_ms": u.deadline_ms
                }),
                Some(cap_token),
                Some(session_id),
                "2.0",
            )
            .ok()
            .is_some_and(|(s, b)| {
                validate_rpc_ok_result(s, &b, None)
                    .ok()
                    .is_some_and(|r| r.get("status").and_then(Value::as_str) == Some("exited"))
            });
        let snap_b = read_state_snapshots(client, &uris, cap_token, session_id);
        let undo_ok = if mut_ok {
            client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": u.undo_capability,
                        "params": u.undo_params,
                        "wait_ms": u.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| {
                    validate_rpc_ok_result(s, &b, None)
                        .ok()
                        .is_some_and(|r| r.get("status").and_then(Value::as_str) == Some("exited"))
                })
        } else {
            false
        };
        let snap_c = read_state_snapshots(client, &uris, cap_token, session_id);

        let target_a = snap_a.get(&u.target_state_uri).map(|(_, v)| v);
        let target_b = snap_b.get(&u.target_state_uri).map(|(_, v)| v);
        let target_c = snap_c.get(&u.target_state_uri).map(|(_, v)| v);
        let unaf_a = snap_a.get(&u.unaffected_state_uri).map(|(_, v)| v);
        let unaf_b = snap_b.get(&u.unaffected_state_uri).map(|(_, v)| v);
        let unaf_c = snap_c.get(&u.unaffected_state_uri).map(|(_, v)| v);

        let complete_snaps = target_a.is_some()
            && target_b.is_some()
            && target_c.is_some()
            && unaf_a.is_some()
            && unaf_b.is_some()
            && unaf_c.is_some();
        let distinct_mutation = complete_snaps && target_b != target_a;
        let restored_semantic = complete_snaps && target_c == target_a;
        let unaffected_ok = complete_snaps && unaf_a == unaf_b && unaf_b == unaf_c;

        results.undo =
            if mut_ok && undo_ok && distinct_mutation && restored_semantic && unaffected_ok {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            };
        results.undo_detail = format!(
            "complete={complete_snaps}, distinct_B={distinct_mutation}, restored_A={restored_semantic}, unaffected_ok={unaffected_ok}"
        );
        run_cleanup(
            client,
            session_id,
            cap_token,
            u.cleanup.as_ref(),
            &mut results.request_trace,
        );
    }
}

fn read_effect_counter(
    client: &mut AxpClient,
    uri: &str,
    pointer: &str,
    cap_token: &str,
    session_id: &str,
) -> Option<u64> {
    let snaps = read_state_snapshots(client, &[uri], cap_token, session_id);
    snaps
        .get(uri)
        .and_then(|(_, v)| v.pointer(pointer))
        .and_then(Value::as_u64)
}

/// Incremental deadline-bounded SSE reader that verifies:
/// 1) `Content-Type: text/event-stream`
/// 2) Disconnect midstream after `disconnect_after` events
/// 3) `from_offset` cursor resume
/// 4) `Last-Event-ID` precedence over conflicting `from_offset` (PLATINUM §4.2)
/// 5) Continuity, no duplicates, no omissions, no reordering, and expected terminal event.
fn verify_sse_resume_contract(
    endpoint: &str,
    ticket: &str,
    session_id: &str,
    cap_token: &str,
    sse: &SseResumeFixture,
) -> Result<String, String> {
    if sse.expected_events.len() < 2 {
        return Err("sse_resume fixture must declare >= 2 expected events".into());
    }
    let deadline = Duration::from_millis(sse.deadline_ms.min(2000));
    let cut = sse.disconnect_after.clamp(1, sse.expected_events.len() - 1);

    // Phase 1: connect, read first `cut` events incrementally, then disconnect midstream.
    let part1 = read_sse_events_bounded(
        endpoint,
        &format!("/job/attach?ticket={ticket}"),
        session_id,
        cap_token,
        None,
        Some(cut),
        deadline,
    )?;
    if part1 != sse.expected_events[..cut] {
        return Err(format!(
            "initial SSE prefix mismatch: expected {:?}, got {:?}",
            &sse.expected_events[..cut],
            part1
        ));
    }

    // Phase 2: resume using `from_offset` alone.
    let via_offset = read_sse_events_bounded(
        endpoint,
        &format!("/job/attach?ticket={ticket}&from_offset={cut}"),
        session_id,
        cap_token,
        None,
        None,
        deadline,
    )?;
    if via_offset != sse.expected_events[cut..] {
        return Err(format!(
            "from_offset={cut} suffix mismatch: expected {:?}, got {:?}",
            &sse.expected_events[cut..],
            via_offset
        ));
    }

    // Phase 3 (PLATINUM §4.2): send BOTH `from_offset=0` AND `Last-Event-ID: <id at cut-1>`.
    // `Last-Event-ID` MUST take precedence over `from_offset` and deliver ONLY `expected_events[cut..]`.
    let last_id = &sse.expected_events[cut - 1].0;
    let via_header = read_sse_events_bounded(
        endpoint,
        &format!("/job/attach?ticket={ticket}&from_offset=0"),
        session_id,
        cap_token,
        Some(last_id.as_str()),
        None,
        deadline,
    )?;
    if via_header != sse.expected_events[cut..] {
        return Err(format!(
            "Last-Event-ID={last_id} failed to take precedence over from_offset=0: expected {:?}, got {:?}",
            &sse.expected_events[cut..],
            via_header
        ));
    }

    Ok(format!(
        "verified prefix({}) + from_offset({}) + Last-Event-ID precedence ({})",
        part1.len(),
        via_offset.len(),
        last_id
    ))
}

fn read_sse_events_bounded(
    endpoint: &str,
    path: &str,
    session_id: &str,
    cap_token: &str,
    last_event_id: Option<&str>,
    stop_after: Option<usize>,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    use std::io::Write;

    let host_port = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| format!("SSE incremental reader requires http:// endpoint, got {endpoint}"))?
        .trim_end_matches('/');
    let mut stream =
        TcpStream::connect(host_port).map_err(|e| format!("SSE connect {host_port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {cap_token}\r\nX-AXP-Session-Id: {session_id}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
    );
    if let Some(lid) = last_event_id {
        req.push_str(&format!("Last-Event-ID: {lid}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("SSE write request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("SSE read status: {e}"))?;
    if !status_line.contains(" 200 ") {
        return Err(format!("SSE non-200 status: {}", status_line.trim()));
    }

    let mut is_event_stream = false;
    loop {
        let mut hdr = String::new();
        let n = reader
            .read_line(&mut hdr)
            .map_err(|e| format!("SSE read header: {e}"))?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
        let lower = hdr.to_ascii_lowercase();
        if lower.starts_with("content-type:") && lower.contains("text/event-stream") {
            is_event_stream = true;
        }
    }
    if !is_event_stream {
        return Err("SSE response missing Content-Type: text/event-stream".into());
    }

    let start = Instant::now();
    let mut events = Vec::new();
    let mut cur_id = String::new();
    let mut cur_data = String::new();
    let mut line = String::new();
    while start.elapsed() < timeout {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if !cur_id.is_empty() || !cur_data.is_empty() {
                        events.push((cur_id.clone(), cur_data.clone()));
                        cur_id.clear();
                        cur_data.clear();
                        if let Some(limit) = stop_after
                            && events.len() >= limit
                        {
                            break;
                        }
                    }
                } else if let Some(v) = trimmed.strip_prefix("id:") {
                    cur_id = v.trim().to_string();
                } else if let Some(v) = trimmed.strip_prefix("data:") {
                    if !cur_data.is_empty() {
                        cur_data.push('\n');
                    }
                    cur_data.push_str(v.trim());
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err("SSE stream timed out before completing expected events".into());
            }
            Err(e) => return Err(format!("SSE read error: {e}")),
        }
    }
    if events.is_empty() {
        return Err("SSE stream returned 200 with zero events".into());
    }
    Ok(events)
}
