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
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Barrier};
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
#[serde(deny_unknown_fields)]
pub struct CleanupAction {
    pub capability: String,
    #[serde(default)]
    pub params: Value,
}

/// Authorized disposable fixture for D5 nonblocking control calls (`job.status`, `job.cancel`)
/// and SSE resumable attach (`job.attach_ticket` + `/job/attach`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct BehaviouralFixturePlan {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub isolated_resource_scope: String,
    #[serde(default)]
    pub allowed_grants: Vec<String>,
    /// Explicit read-only/dry-run/strict-schema probe capabilities authorized in this disposable scope (Section A1).
    #[serde(default)]
    pub authorized_probe_caps: Vec<String>,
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

const MIN_DEADLINE_MS: u64 = 100;
const MAX_DEADLINE_MS: u64 = 300_000;

fn check_non_empty(label: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("fixture plan: '{label}' must be non-empty"));
    }
    Ok(())
}

fn check_deadline_ms(label: &str, ms: u64) -> Result<(), String> {
    if !(MIN_DEADLINE_MS..=MAX_DEADLINE_MS).contains(&ms) {
        return Err(format!(
            "fixture plan: '{label}.deadline_ms' ({ms}) out of range {MIN_DEADLINE_MS}..={MAX_DEADLINE_MS}"
        ));
    }
    Ok(())
}

fn check_cleanup(
    label: &str,
    cleanup: Option<&CleanupAction>,
    required: bool,
) -> Result<(), String> {
    match cleanup {
        Some(c) => check_non_empty(&format!("{label}.cleanup.capability"), &c.capability),
        None if required => Err(format!(
            "fixture plan: mutating fixture '{label}' requires an explicit cleanup action"
        )),
        None => Ok(()),
    }
}

impl BehaviouralFixturePlan {
    /// Fail-closed loader for `--fixture-plan <path>`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read fixture plan '{}': {e}", path.display()))?;
        let plan: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("parse fixture plan '{}': {e}", path.display()))?;
        plan.validate()
            .map_err(|e| format!("fixture plan '{}': {e}", path.display()))?;
        Ok(plan)
    }

    /// Strict semantic validation for Section A2.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != "1.0" {
            return Err(format!(
                "unsupported schema_version '{}' (expected '1.0')",
                self.schema_version
            ));
        }

        let mut seen_grants = BTreeSet::new();
        for g in &self.allowed_grants {
            check_non_empty("allowed_grants[]", g)?;
            if !seen_grants.insert(g.as_str()) {
                return Err(format!("duplicate grant '{g}' in allowed_grants"));
            }
        }

        let has_any_fixture = self.long_running.is_some()
            || self.approval.is_some()
            || self.sse_resume.is_some()
            || self.idempotency.is_some()
            || self.human_control.is_some()
            || self.undo.is_some()
            || self.revision_conflict.is_some()
            || self.opaque_handle.is_some();

        if has_any_fixture {
            check_non_empty("isolated_resource_scope", &self.isolated_resource_scope)?;
        }

        if let Some(lr) = &self.long_running {
            check_non_empty("long_running.capability", &lr.capability)?;
            check_deadline_ms("long_running", lr.deadline_ms)?;
            check_cleanup("long_running", lr.cleanup.as_ref(), false)?;
        }

        if let Some(ap) = &self.approval {
            check_non_empty("approval.capability", &ap.capability)?;
            check_non_empty("approval.target_state_uri", &ap.target_state_uri)?;
            check_deadline_ms("approval", ap.deadline_ms)?;
            check_cleanup("approval", ap.cleanup.as_ref(), true)?;
        }

        if let Some(sse) = &self.sse_resume {
            check_non_empty("sse_resume.capability", &sse.capability)?;
            check_deadline_ms("sse_resume", sse.deadline_ms)?;
            if sse.expected_events.len() < 2 {
                return Err("sse_resume.expected_events must contain at least 2 events".into());
            }
            if sse.disconnect_after == 0 || sse.disconnect_after >= sse.expected_events.len() {
                return Err(format!(
                    "sse_resume.disconnect_after ({}) must be in 1..{}",
                    sse.disconnect_after,
                    sse.expected_events.len()
                ));
            }
            let mut seen_event_ids = BTreeSet::new();
            for (ev_id, _) in &sse.expected_events {
                check_non_empty("sse_resume.expected_events[].id", ev_id)?;
                if !seen_event_ids.insert(ev_id.as_str()) {
                    return Err(format!(
                        "duplicate event id '{ev_id}' in sse_resume.expected_events"
                    ));
                }
            }
        }

        if let Some(idem) = &self.idempotency {
            check_non_empty("idempotency.capability", &idem.capability)?;
            check_non_empty("idempotency.observe_state_uri", &idem.observe_state_uri)?;
            check_non_empty(
                "idempotency.effect_count_pointer",
                &idem.effect_count_pointer,
            )?;
            if !idem.effect_count_pointer.starts_with('/') {
                return Err(format!(
                    "idempotency.effect_count_pointer '{}' must be a valid JSON Pointer starting with '/'",
                    idem.effect_count_pointer
                ));
            }
            if idem.params == idem.conflict_params {
                return Err(
                    "idempotency.conflict_params must differ from idempotency.params".into(),
                );
            }
            check_deadline_ms("idempotency", idem.deadline_ms)?;
            check_cleanup("idempotency", idem.cleanup.as_ref(), true)?;
        }

        if let Some(hc) = &self.human_control {
            check_non_empty("human_control.capability", &hc.capability)?;
            check_non_empty("human_control.presence_uri", &hc.presence_uri)?;
            check_non_empty("human_control.target_state_uri", &hc.target_state_uri)?;
            check_deadline_ms("human_control", hc.deadline_ms)?;
            check_cleanup("human_control", hc.cleanup.as_ref(), true)?;
        }

        if let Some(u) = &self.undo {
            check_non_empty("undo.mutate_capability", &u.mutate_capability)?;
            check_non_empty("undo.undo_capability", &u.undo_capability)?;
            check_non_empty("undo.target_state_uri", &u.target_state_uri)?;
            check_non_empty("undo.unaffected_state_uri", &u.unaffected_state_uri)?;
            if u.target_state_uri == u.unaffected_state_uri {
                return Err(
                    "undo.unaffected_state_uri must differ from undo.target_state_uri".into(),
                );
            }
            check_deadline_ms("undo", u.deadline_ms)?;
            check_cleanup("undo", u.cleanup.as_ref(), true)?;
        }

        if let Some(rc) = &self.revision_conflict {
            check_non_empty("revision_conflict.capability", &rc.capability)?;
            check_non_empty("revision_conflict.target_state_uri", &rc.target_state_uri)?;
            check_non_empty(
                "revision_conflict.revision_param_name",
                &rc.revision_param_name,
            )?;
            check_deadline_ms("revision_conflict", rc.deadline_ms)?;
            check_cleanup("revision_conflict", rc.cleanup.as_ref(), true)?;
        }

        if let Some(oh) = &self.opaque_handle {
            check_non_empty("opaque_handle.inspect_uri", &oh.inspect_uri)?;
            check_non_empty("opaque_handle.act_capability", &oh.act_capability)?;
            check_non_empty("opaque_handle.handle_param_name", &oh.handle_param_name)?;
            check_non_empty(
                "opaque_handle.replace_view_capability",
                &oh.replace_view_capability,
            )?;
            check_deadline_ms("opaque_handle", oh.deadline_ms)?;
            check_cleanup("opaque_handle", oh.cleanup.as_ref(), true)?;
        }

        Ok(())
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

/// Diagnostics captured for every fixture cleanup action (Section A3).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupDiagnostics {
    pub attempted: bool,
    pub succeeded: bool,
    pub verified_restored: bool,
    pub error: Option<String>,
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
    pub cleanup_diagnostics: Vec<CleanupDiagnostics>,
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
            cleanup_diagnostics: Vec::new(),
        }
    }
}

fn poll_job_terminal_status(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    job_id: &str,
    timeout: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let (st, body) = client
            .rpc_call(
                "job.status",
                json!({ "session_id": session_id, "cap_token": cap_token, "job_id": job_id }),
                Some(cap_token),
                Some(session_id),
                "2.0",
            )
            .map_err(|e| format!("cleanup job.status transport error for {job_id}: {e}"))?;
        let res = validate_rpc_ok_result(st, &body, Some(job_id))?;
        let status = crate::probes::extract_job_status_str(res).unwrap_or("unknown");
        match status {
            "running" | "pending" if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return Ok(other.to_string()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_cleanup(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    cleanup: Option<&CleanupAction>,
    baseline: Option<(&str, &Value)>,
    mut observer: Option<(&mut AxpClient, &str, &str)>,
    trace: &mut Vec<String>,
    diagnostics: &mut Vec<CleanupDiagnostics>,
) -> CleanupDiagnostics {
    let Some(c) = cleanup else {
        return CleanupDiagnostics::default();
    };
    trace.push(format!("cleanup:{}", c.capability));
    let mut diag = CleanupDiagnostics {
        attempted: true,
        succeeded: false,
        verified_restored: false,
        error: None,
    };

    let rpc_res = client.rpc_call(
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

    match rpc_res {
        Ok((st, body)) => match validate_rpc_ok_result(st, &body, None) {
            Ok(res) => {
                let status = crate::probes::extract_job_status_str(res).unwrap_or("unknown");
                let terminal = if matches!(status, "running" | "pending") {
                    match res.get("job_id").and_then(Value::as_str) {
                        Some(jid) => poll_job_terminal_status(
                            client,
                            session_id,
                            cap_token,
                            jid,
                            Duration::from_millis(2000),
                        ),
                        None => Err(format!(
                            "cleanup '{}' returned non-terminal status '{status}' without job_id",
                            c.capability
                        )),
                    }
                } else {
                    Ok(status.to_string())
                };
                match terminal {
                    Ok(term_status) if term_status == "exited" => {
                        diag.succeeded = true;
                    }
                    Ok(term_status) => {
                        diag.error = Some(format!(
                            "cleanup '{}' ended with status '{term_status}' (expected 'exited')",
                            c.capability
                        ));
                    }
                    Err(e) => {
                        diag.error = Some(e);
                    }
                }
            }
            Err(e) => {
                diag.error = Some(format!("cleanup '{}' RPC error: {e}", c.capability));
            }
        },
        Err(e) => {
            diag.error = Some(format!("cleanup '{}' transport error: {e}", c.capability));
        }
    }

    if let Some((uri, expected_val)) = baseline {
        let obs_snap = if let Some((obs_c, obs_sid, obs_tok)) = observer.as_mut() {
            read_state_snapshots(obs_c, &[uri], obs_tok, obs_sid)
        } else {
            read_state_snapshots(client, &[uri], cap_token, session_id)
        };
        if let Some((_, observed_val)) = obs_snap.get(uri) {
            let norm_obs = normalize_baseline_for_cleanup(observed_val);
            let norm_exp = normalize_baseline_for_cleanup(expected_val);
            if norm_obs == norm_exp {
                diag.verified_restored = true;
            } else {
                let diff_hint = first_json_diff_path(&norm_exp, &norm_obs)
                    .map(|p| format!(" (first diff at `{p}`)"))
                    .unwrap_or_default();
                let msg = format!(
                    "cleanup '{}' did not restore baseline at '{uri}'{diff_hint}",
                    c.capability
                );
                diag.error = Some(match diag.error.take() {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg,
                });
            }
        } else {
            let msg = format!(
                "cleanup '{}' could not re-read baseline '{uri}'",
                c.capability
            );
            diag.error = Some(match diag.error.take() {
                Some(prev) => format!("{prev}; {msg}"),
                None => msg,
            });
        }
    }

    diagnostics.push(diag.clone());
    diag
}

/// Normalize a state snapshot for post-cleanup baseline comparison by stripping monotonic
/// bookkeeping fields (`revision`, `view_epoch`, `frame_id`, `updated_at`, `timestamp*`,
/// `*_seq`, `*_rev`, `*_epoch`) and epoch prefixes (`v<digits>:`) on opaque handles, while
/// preserving all semantic domain fields strictly.
fn normalize_baseline_for_cleanup(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let is_monotonic_meta = matches!(
                    lower.as_str(),
                    "revision"
                        | "view_epoch"
                        | "frame_id"
                        | "mutation_seq"
                        | "updated_at"
                        | "timestamp"
                        | "timestamp_utc"
                        | "timestamp_ms"
                ) || lower.ends_with("_seq")
                    || lower.ends_with("_rev")
                    || lower.ends_with("_epoch");
                if !is_monotonic_meta {
                    let is_handle_field = matches!(
                        lower.as_str(),
                        "handle" | "control_id" | "opaque_ref" | "element_handle" | "id"
                    );
                    let normalized = match v {
                        Value::String(s) if is_handle_field => {
                            Value::String(strip_view_epoch_prefix(s).to_owned())
                        }
                        other => normalize_baseline_for_cleanup(other),
                    };
                    out.insert(k.clone(), normalized);
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            Value::Array(arr.iter().map(normalize_baseline_for_cleanup).collect())
        }
        other => other.clone(),
    }
}

fn first_json_diff_path(expected: &Value, observed: &Value) -> Option<String> {
    if expected == observed {
        return None;
    }
    match (expected, observed) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, va) in a {
                match b.get(k) {
                    Some(vb) => {
                        if let Some(sub) = first_json_diff_path(va, vb) {
                            return Some(format!("/{k}{sub}"));
                        }
                    }
                    None => return Some(format!("/{k} (missing)")),
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Some(format!("/{k} (extra)"));
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            for (i, (va, vb)) in a.iter().zip(b.iter()).enumerate() {
                if let Some(sub) = first_json_diff_path(va, vb) {
                    return Some(format!("/{i}{sub}"));
                }
            }
            if a.len() != b.len() {
                return Some(format!(" (len {} vs {})", a.len(), b.len()));
            }
            None
        }
        _ => Some(String::new()),
    }
}

fn strip_view_epoch_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('v')
        && let Some((digits, tail)) = rest.split_once(':')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return tail;
    }
    s
}

/// Execute ONLY the behavioural probes explicitly authorized in `plan` (Sections A, B, C, D).
/// Never dispatches unsolicited effectful calls based on capability names or discovery ordering.
fn make_observer<'a>(
    observer_client: &'a mut Option<&mut AxpClient>,
    observer_sid: Option<&'a str>,
    observer_tok: Option<&'a str>,
) -> Option<(&'a mut AxpClient, &'a str, &'a str)> {
    let obs_c = observer_client.as_deref_mut()?;
    let sid = observer_sid?;
    let tok = observer_tok?;
    Some((obs_c, sid, tok))
}

#[allow(clippy::too_many_arguments)]
pub fn run_authorized_behavioural_probes(
    client: &mut AxpClient,
    mut observer_client: Option<&mut AxpClient>,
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
                let status = r.get("status").and_then(|s| {
                    s.as_str()
                        .or_else(|| s.get("status").and_then(Value::as_str))
                });
                if matches!(status, None | Some("running") | Some("pending")) {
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
                if r.get("status").and_then(|s| {
                    s.as_str()
                        .or_else(|| s.get("status").and_then(Value::as_str))
                }) == Some("awaiting_approval")
                {
                    let jid = r.get("job_id").and_then(Value::as_str)?.to_string();
                    let aid = r
                        .get("approval_id")
                        .or_else(|| r.get("status").and_then(|s| s.get("approval_id")))
                        .and_then(Value::as_str)?
                        .to_string();
                    let summary = r
                        .get("summary")
                        .or_else(|| r.get("status").and_then(|s| s.get("summary")))
                        .and_then(Value::as_str)?;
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
                                r.get("status").and_then(|s| s
                                    .as_str()
                                    .or_else(|| s.get("status").and_then(Value::as_str))),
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
                        match r.get("status").and_then(|s| {
                            s.as_str()
                                .or_else(|| s.get("status").and_then(Value::as_str))
                        }) {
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
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            lr.cleanup.as_ref(),
            None,
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
        );
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            ap.cleanup.as_ref(),
            None,
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
        );
    }

    // --- C3. D5 Resumable SSE Attach (`job.attach_ticket` with `kind: "job"`, fresh ticket on resume, `Last-Event-ID` vs `from_offset`) ---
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
            match verify_sse_resume_contract(
                client,
                endpoint,
                jid,
                session_id,
                cap_token,
                sse,
                &mut results.request_trace,
            ) {
                Ok(msg) => {
                    results.sse_resume = ProbeOutcome::Pass;
                    results.sse_resume_detail = msg;
                }
                Err(err) => {
                    results.sse_resume = ProbeOutcome::Fail;
                    results.sse_resume_detail = err;
                }
            }
        } else {
            results.sse_resume = ProbeOutcome::Fail;
            results.sse_resume_detail = "sse_resume fixture failed to start job".into();
        }
    }

    // --- C1 & C2. D5 Run-Scoped Idempotency (sequential + true barrier concurrent race + validated alternate conflict) ---
    if let Some(idem) = plan.idempotency.as_ref()
        && discovered_caps.contains(&idem.capability)
    {
        let before_idem = read_state_snapshots(
            client,
            &[idem.observe_state_uri.as_str()],
            cap_token,
            session_id,
        );
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        let (outcome, detail) = run_idempotency_probe(
            client,
            obs,
            endpoint,
            session_id,
            cap_token,
            idem,
            &mut results.request_trace,
        );
        results.idempotency = outcome;
        results.idempotency_detail = detail;
        let idem_baseline = before_idem
            .get(&idem.observe_state_uri)
            .map(|(_, v)| (idem.observe_state_uri.as_str(), v));
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            idem.cleanup.as_ref(),
            idem_baseline,
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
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
                let is_staged = resp.as_ref().ok().is_some_and(|(s, b)| {
                    *s == 200
                        && b.get("result")
                            .and_then(|r| r.get("status"))
                            .and_then(Value::as_str)
                            .is_some_and(|st| st == "awaiting_approval" || st == "pending")
                });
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
                    is_conflict || is_staged
                });
                // If queued/staged while human owns control, re-read target after a brief contention
                // window to prove the queued job did not silently commit.
                let stayed_unchanged = if is_staged {
                    std::thread::sleep(Duration::from_millis(30));
                    let later_target = read_state_snapshots(
                        client,
                        &[hc.target_state_uri.as_str()],
                        cap_token,
                        session_id,
                    );
                    before_target.get(&hc.target_state_uri).map(|(_, v)| v)
                        == later_target.get(&hc.target_state_uri).map(|(_, v)| v)
                } else {
                    target_unchanged
                };
                if yielded && target_unchanged && stayed_unchanged {
                    results.human_priority = ProbeOutcome::Pass;
                } else {
                    results.human_priority = ProbeOutcome::Fail;
                }
                results.human_priority_detail = format!(
                    "actor={actor}, busy={busy}, yielded={yielded}, target_unchanged={target_unchanged}, stayed_unchanged={stayed_unchanged}"
                );
            } else {
                // Baseline without human contention: fixture must succeed.
                let baseline_ok = resp.ok().is_some_and(|(s, b)| {
                    validate_rpc_ok_result(s, &b, None).ok().is_some_and(|r| {
                        r.get("status").and_then(|s| {
                            s.as_str()
                                .or_else(|| s.get("status").and_then(Value::as_str))
                        }) == Some("exited")
                    })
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
        let baseline_val = before_target.get(&hc.target_state_uri).map(|(_, v)| v);
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            hc.cleanup.as_ref(),
            baseline_val.map(|v| (hc.target_state_uri.as_str(), v)),
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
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
            && res.get("status").and_then(|s| {
                s.as_str()
                    .or_else(|| s.get("status").and_then(Value::as_str))
            }) == Some("awaiting_approval")
            && let (Some(jid), Some(aid), Some(summary)) = (
                res.get("job_id").and_then(Value::as_str),
                res.get("approval_id")
                    .or_else(|| res.get("status").and_then(|s| s.get("approval_id")))
                    .and_then(Value::as_str),
                res.get("summary")
                    .or_else(|| res.get("status").and_then(|s| s.get("summary")))
                    .and_then(Value::as_str),
            )
            && !aid.is_empty()
            && !summary.is_empty()
        {
            // Reject first and confirm state stays unchanged + stale approval_id cannot be reused.
            let rej_params = json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "job_id": jid,
                "approval_id": aid,
                "decision": "reject"
            });
            let rej_schema_ok = validate_axp_1_0_request_params("job.respond", &rej_params).is_ok();
            let rej = client.rpc_call(
                "job.respond",
                rej_params,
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

            let rej_ok = rej_schema_ok
                && rej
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
        let baseline_val = before.get(&ap.target_state_uri).map(|(_, v)| v);
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            ap.cleanup.as_ref(),
            baseline_val.map(|v| (ap.target_state_uri.as_str(), v)),
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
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
                    validate_rpc_ok_result(s, &b, None).ok().is_some_and(|r| {
                        r.get("status").and_then(|s| {
                            s.as_str()
                                .or_else(|| s.get("status").and_then(Value::as_str))
                        }) == Some("exited")
                    })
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
                .is_some_and(|(s, b)| {
                    if s != 200 {
                        return false;
                    }
                    if b.get("error").is_some() {
                        return true;
                    }
                    b.get("result")
                        .and_then(|r| r.get("status"))
                        .and_then(|st| {
                            st.as_str()
                                .or_else(|| st.get("status").and_then(Value::as_str))
                        })
                        == Some("failed")
                });

            let mut bogus_params = serde_json::Map::new();
            bogus_params.insert(
                oh.handle_param_name.clone(),
                Value::String("opaque:unprefixed_bogus_probe_0000".to_string()),
            );
            let bogus_rejected = client
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": session_id,
                        "cap_token": cap_token,
                        "kind": "capability",
                        "name": oh.act_capability,
                        "params": Value::Object(bogus_params),
                        "wait_ms": oh.deadline_ms
                    }),
                    Some(cap_token),
                    Some(session_id),
                    "2.0",
                )
                .ok()
                .is_some_and(|(s, b)| {
                    if s != 200 {
                        return false;
                    }
                    if b.get("error").is_some() {
                        return true;
                    }
                    b.get("result")
                        .and_then(|r| r.get("status"))
                        .and_then(|st| {
                            st.as_str()
                                .or_else(|| st.get("status").and_then(Value::as_str))
                        })
                        == Some("failed")
                });

            results.opaque_handle =
                if first_use_ok && replaced_ok && stale_rejected && bogus_rejected {
                    ProbeOutcome::Pass
                } else {
                    ProbeOutcome::Fail
                };
            results.opaque_handle_detail = format!(
                "handle={h}, first_use_ok={first_use_ok}, view_replaced={replaced_ok}, stale_rejected={stale_rejected}, bogus_rejected={bogus_rejected}"
            );
        } else {
            results.opaque_handle = ProbeOutcome::Fail;
            results.opaque_handle_detail = format!("no element handle found in {}", oh.inspect_uri);
        }
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        let oh_baseline = snap
            .get(&oh.inspect_uri)
            .map(|(_, v)| (oh.inspect_uri.as_str(), v));
        run_cleanup(
            client,
            session_id,
            cap_token,
            oh.cleanup.as_ref(),
            oh_baseline,
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
        );
    }

    // --- D3. D7 Atomic Writes & Conflicts (2 independent sessions observe R, A commits, B stale write with R MUST conflict) ---
    if let Some(rc) = plan.revision_conflict.as_ref()
        && discovered_caps.contains(&rc.capability)
        && let Some((obs_c, obs_sid, obs_tok)) =
            make_observer(&mut observer_client, observer_sid, observer_tok)
    {
        results
            .request_trace
            .push(format!("d7.conflict:{}", rc.capability));
        let distinct_sessions = obs_sid != session_id;
        let snap_a = read_state_snapshots(
            client,
            &[rc.target_state_uri.as_str()],
            cap_token,
            session_id,
        );
        let snap_b = read_state_snapshots(obs_c, &[rc.target_state_uri.as_str()], obs_tok, obs_sid);
        if !distinct_sessions {
            results.revision_conflict = ProbeOutcome::Fail;
            results.revision_conflict_detail =
                "observer session must be distinct from actor session for revision conflict probe"
                    .into();
        } else if let (Some((rev_a, _)), Some((rev_b, _))) = (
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
                    validate_rpc_ok_result(s, &b, None).ok().is_some_and(|r| {
                        r.get("status").and_then(|s| {
                            s.as_str()
                                .or_else(|| s.get("status").and_then(Value::as_str))
                        }) == Some("exited")
                    })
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
                .is_some_and(|(s, b)| is_revision_conflict_error(s, &b));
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
                "base_rev={rev_a}, distinct_sessions=true, a_committed={a_committed}, stale_b_conflict={stale_b_conflict}, no_partial_write={no_partial_write}"
            );
        } else {
            results.revision_conflict = ProbeOutcome::Fail;
            results.revision_conflict_detail =
                "sessions A and B did not observe a consistent starting revision".into();
        }
        let baseline_val = snap_a.get(&rc.target_state_uri).map(|(_, v)| v);
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            rc.cleanup.as_ref(),
            baseline_val.map(|v| (rc.target_state_uri.as_str(), v)),
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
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
                validate_rpc_ok_result(s, &b, None).ok().is_some_and(|r| {
                    r.get("status").and_then(|s| {
                        s.as_str()
                            .or_else(|| s.get("status").and_then(Value::as_str))
                    }) == Some("exited")
                })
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
                    validate_rpc_ok_result(s, &b, None).ok().is_some_and(|r| {
                        r.get("status").and_then(|s| {
                            s.as_str()
                                .or_else(|| s.get("status").and_then(Value::as_str))
                        }) == Some("exited")
                    })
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
        let obs = make_observer(&mut observer_client, observer_sid, observer_tok);
        run_cleanup(
            client,
            session_id,
            cap_token,
            u.cleanup.as_ref(),
            target_a.map(|v| (u.target_state_uri.as_str(), v)),
            obs,
            &mut results.request_trace,
            &mut results.cleanup_diagnostics,
        );
    }
}

/// Extract the failure reason from an AXP 1.0 `job.start` / `job.status` terminal
/// failed job payload (`result.status = { "status": "failed", "reason": "..." }`).
fn failed_job_reason(body: &Value) -> Option<&str> {
    let status = body.get("result")?.get("status")?;
    if status.get("status").and_then(Value::as_str) != Some("failed") {
        return None;
    }
    status.get("reason").and_then(Value::as_str)
}

/// Explicit idempotency conflict check (Section C2).
/// Generic `-32602` (invalid params) is NOT accepted as an idempotency conflict.
fn is_idempotency_conflict_error(http_status: u16, body: &Value) -> bool {
    if http_status != 200 {
        return false;
    }
    if let Some(err) = body.get("error") {
        let code = err.get("code").and_then(Value::as_i64);
        if code == Some(-32602) {
            return false;
        }
        let kind = err
            .get("data")
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str);
        let msg = err.get("message").and_then(Value::as_str).unwrap_or("");
        let msg_l = msg.to_ascii_lowercase();
        return matches!(kind, Some("conflict" | "idempotency_conflict"))
            || code == Some(-32009)
            || (msg_l.contains("idempot") && msg_l.contains("conflict"));
    }
    if let Some(reason) = failed_job_reason(body) {
        let reason_l = reason.to_ascii_lowercase();
        if reason_l.contains("invalid param") || reason_l.contains("invalid_param") {
            return false;
        }
        return reason_l.contains("idempot") && reason_l.contains("conflict");
    }
    false
}

/// Explicit revision conflict check (Section D3).
/// Generic `-32602` (invalid params) is NOT accepted as a revision conflict.
/// Supports both JSON-RPC error envelopes and AXP 1.0 in-process provider
/// terminal failed job results (`result.status = { "status": "failed", "reason": "..." }`).
fn is_revision_conflict_error(http_status: u16, body: &Value) -> bool {
    if http_status != 200 {
        return false;
    }
    if let Some(err) = body.get("error") {
        let code = err.get("code").and_then(Value::as_i64);
        if code == Some(-32602) {
            return false;
        }
        let kind = err
            .get("data")
            .and_then(|d| d.get("kind"))
            .and_then(Value::as_str);
        let msg = err.get("message").and_then(Value::as_str).unwrap_or("");
        let msg_l = msg.to_ascii_lowercase();
        return kind == Some("conflict")
            || code == Some(-32009)
            || msg_l.contains("revision")
            || msg_l.contains("conflict");
    }
    if let Some(reason) = failed_job_reason(body) {
        let reason_l = reason.to_ascii_lowercase();
        if reason_l.contains("invalid param") || reason_l.contains("invalid_param") {
            return false;
        }
        return reason_l.contains("revision") || reason_l.contains("conflict");
    }
    false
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

fn read_effect_counter_prefer_observer(
    actor: &mut AxpClient,
    actor_sid: &str,
    actor_tok: &str,
    observer: &mut Option<(&mut AxpClient, &str, &str)>,
    uri: &str,
    pointer: &str,
) -> Option<u64> {
    if let Some((obs_c, obs_sid, obs_tok)) = observer.as_mut() {
        read_effect_counter(obs_c, uri, pointer, obs_tok, obs_sid)
    } else {
        read_effect_counter(actor, uri, pointer, actor_tok, actor_sid)
    }
}

/// Sections C1 & C2: sequential replay + synchronized barrier concurrent first-submission race
/// on a fresh run-scoped key + independently validated alternate conflict payload.
fn run_idempotency_probe(
    client: &mut AxpClient,
    mut observer: Option<(&mut AxpClient, &str, &str)>,
    endpoint: &str,
    session_id: &str,
    cap_token: &str,
    idem: &IdempotencyFixture,
    trace: &mut Vec<String>,
) -> (ProbeOutcome, String) {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let run_key = format!("axp-idem-{}-{now_ns}", std::process::id());
    let race_key = format!("{run_key}-race");
    let conflict_ctrl_key = format!("{run_key}-conflict-ctrl");
    let used_independent_observer = observer.is_some();
    trace.push(format!("d5.idem:{}:{run_key}", idem.capability));

    // 1) Sequential replay on `run_key`.
    let seq_before = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
    );
    let req_seq = json!({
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
        req_seq.clone(),
        Some(cap_token),
        Some(session_id),
        "2.0",
    );
    let r2 = client.rpc_call(
        "job.start",
        req_seq,
        Some(cap_token),
        Some(session_id),
        "2.0",
    );
    let seq_after = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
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
    let seq_delta = match (seq_before, seq_after) {
        (Some(b), Some(a)) => a.checked_sub(b),
        _ => None,
    };
    let seq_ok = id1.is_some() && id1 == id2 && seq_delta == Some(1);

    // 2) True synchronized concurrent first-submission race on a FRESH key (`race_key`).
    trace.push(format!("d5.idem.race:{}:{race_key}", idem.capability));
    let race_before = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
    );
    let barrier = Arc::new(Barrier::new(2));
    let spawn_racer = |barrier: Arc<Barrier>| {
        let ep = endpoint.to_string();
        let sid = session_id.to_string();
        let tok = cap_token.to_string();
        let cap = idem.capability.clone();
        let params = idem.params.clone();
        let key = race_key.clone();
        let deadline_ms = idem.deadline_ms;
        std::thread::spawn(move || {
            let mut c = AxpClient::new(&ep, Some(&tok), 5).ok()?;
            barrier.wait();
            let t_start = Instant::now();
            let res = c
                .rpc_call(
                    "job.start",
                    json!({
                        "session_id": sid,
                        "cap_token": tok,
                        "kind": "capability",
                        "name": cap,
                        "params": params,
                        "idempotency_key": key,
                        "wait_ms": deadline_ms
                    }),
                    Some(&tok),
                    Some(&sid),
                    "2.0",
                )
                .ok()?;
            let t_end = Instant::now();
            Some((t_start, t_end, res))
        })
    };
    let h1 = spawn_racer(Arc::clone(&barrier));
    let h2 = spawn_racer(barrier);
    let race1 = h1.join().ok().flatten();
    let race2 = h2.join().ok().flatten();
    let race_after = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
    );
    let (race_id1, race_id2, overlap_observed) = match (race1, race2) {
        (Some((s1, e1, (st1, b1))), Some((s2, e2, (st2, b2)))) => {
            let j1 = validate_rpc_ok_result(st1, &b1, None)
                .ok()
                .and_then(|r| r.get("job_id").and_then(Value::as_str).map(String::from));
            let j2 = validate_rpc_ok_result(st2, &b2, None)
                .ok()
                .and_then(|r| r.get("job_id").and_then(Value::as_str).map(String::from));
            let overlapped = s1 <= e2 && s2 <= e1;
            (j1, j2, overlapped)
        }
        _ => (None, None, false),
    };
    let race_delta = match (race_before, race_after) {
        (Some(b), Some(a)) => a.checked_sub(b),
        _ => None,
    };
    let race_ok = race_id1.is_some() && race_id1 == race_id2 && race_delta == Some(1);

    // 3) Validate `conflict_params` independently under a fresh control key so we know it is
    // schema-valid and does NOT merely trigger `-32602` invalid params.
    trace.push(format!(
        "d5.idem.conflict_ctrl:{}:{conflict_ctrl_key}",
        idem.capability
    ));
    let ctrl_res = client.rpc_call(
        "job.start",
        json!({
            "session_id": session_id,
            "cap_token": cap_token,
            "kind": "capability",
            "name": idem.capability,
            "params": idem.conflict_params,
            "idempotency_key": conflict_ctrl_key,
            "wait_ms": idem.deadline_ms
        }),
        Some(cap_token),
        Some(session_id),
        "2.0",
    );
    let conflict_params_valid = ctrl_res
        .ok()
        .is_some_and(|(s, b)| validate_rpc_ok_result(s, &b, None).is_ok());

    // 4) Payload conflict: reuse `run_key` with validated `conflict_params` -> MUST return explicit
    // idempotency conflict error (NOT `-32602`) and commit zero extra effect.
    let conflict_before = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
    );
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
    let conflict_after = read_effect_counter_prefer_observer(
        client,
        session_id,
        cap_token,
        &mut observer,
        &idem.observe_state_uri,
        &idem.effect_count_pointer,
    );
    let conflict_delta = match (conflict_before, conflict_after) {
        (Some(b), Some(a)) => a.checked_sub(b),
        _ => None,
    };
    let conflict_rejected = r_conflict
        .ok()
        .is_some_and(|(s, b)| is_idempotency_conflict_error(s, &b))
        && conflict_delta == Some(0);

    let outcome = if seq_ok && race_ok && conflict_params_valid && conflict_rejected {
        ProbeOutcome::Pass
    } else {
        ProbeOutcome::Fail
    };
    let detail = format!(
        "seq_ok={seq_ok} (delta={seq_delta:?}, ids={id1:?}/{id2:?}), race_ok={race_ok} (delta={race_delta:?}, ids={race_id1:?}/{race_id2:?}, overlap={overlap_observed}), conflict_params_valid={conflict_params_valid}, conflict_rejected={conflict_rejected} (conflict_delta={conflict_delta:?}), observer={used_independent_observer}"
    );
    (outcome, detail)
}

fn request_attach_ticket(
    client: &mut AxpClient,
    job_id: &str,
    session_id: &str,
    cap_token: &str,
    trace: &mut Vec<String>,
) -> Result<String, String> {
    let ticket_req = json!({
        "session_id": session_id,
        "cap_token": cap_token,
        "kind": "job",
        "job_id": job_id
    });
    validate_axp_1_0_request_params("job.attach_ticket", &ticket_req)?;
    trace.push(format!("d5.sse:job.attach_ticket:{job_id}"));
    let (tst, tb) = client
        .rpc_call(
            "job.attach_ticket",
            ticket_req,
            Some(cap_token),
            Some(session_id),
            "2.0",
        )
        .map_err(|e| format!("job.attach_ticket transport error: {e}"))?;
    let res = validate_rpc_ok_result(tst, &tb, None)
        .map_err(|e| format!("job.attach_ticket failed: {e}"))?;
    res.get("ticket")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| format!("job.attach_ticket omitted ticket: {tb}"))
}

/// Incremental deadline-bounded SSE reader that verifies:
/// 1) `Content-Type: text/event-stream`
/// 2) Disconnect midstream after `disconnect_after` events
/// 3) Fresh `job.attach_ticket` on resume + `from_offset` cursor resume
/// 4) Fresh `job.attach_ticket` on resume + `Last-Event-ID` precedence over conflicting `from_offset`
/// 5) Continuity, no duplicates, no omissions, no reordering.
fn verify_sse_resume_contract(
    client: &mut AxpClient,
    endpoint: &str,
    job_id: &str,
    session_id: &str,
    cap_token: &str,
    sse: &SseResumeFixture,
    trace: &mut Vec<String>,
) -> Result<String, String> {
    if sse.expected_events.len() < 2 {
        return Err("sse_resume fixture must declare >= 2 expected events".into());
    }
    let deadline = Duration::from_millis(sse.deadline_ms.min(2000));
    let cut = sse.disconnect_after.clamp(1, sse.expected_events.len() - 1);

    // Phase 1: request initial ticket, connect, read first `cut` events, disconnect midstream.
    let ticket1 = request_attach_ticket(client, job_id, session_id, cap_token, trace)?;
    let part1 = read_sse_events_incremental(
        endpoint,
        &format!("/job/attach?ticket={ticket1}"),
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

    // Phase 2: request a FRESH ticket and resume using `from_offset` alone.
    let ticket2 = request_attach_ticket(client, job_id, session_id, cap_token, trace)?;
    let via_offset = read_sse_events_incremental(
        endpoint,
        &format!("/job/attach?ticket={ticket2}&from_offset={cut}"),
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

    // Phase 3: request a FRESH ticket and send BOTH `from_offset=0` AND `Last-Event-ID: <id at cut-1>`.
    // `Last-Event-ID` MUST take precedence over `from_offset` and deliver ONLY `expected_events[cut..]`.
    let ticket3 = request_attach_ticket(client, job_id, session_id, cap_token, trace)?;
    let last_id = &sse.expected_events[cut - 1].0;
    let via_header = read_sse_events_incremental(
        endpoint,
        &format!("/job/attach?ticket={ticket3}&from_offset=0"),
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
        "verified prefix({}) + fresh-ticket from_offset({}) + fresh-ticket Last-Event-ID precedence ({})",
        part1.len(),
        via_offset.len(),
        last_id
    ))
}

/// Incremental SSE event parser state preserving partial lines and multiline `data:` across reads.
struct SseParser {
    line_buf: Vec<u8>,
    cur_id: String,
    cur_data: String,
    has_data_or_id: bool,
}

impl SseParser {
    fn new() -> Self {
        Self {
            line_buf: Vec::new(),
            cur_id: String::new(),
            cur_data: String::new(),
            has_data_or_id: false,
        }
    }

    fn feed(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<(String, String)>,
        stop_after: Option<usize>,
    ) -> bool {
        for &b in bytes {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                self.process_line(&line, out);
                if let Some(limit) = stop_after
                    && out.len() >= limit
                {
                    return true;
                }
            } else {
                self.line_buf.push(b);
            }
        }
        false
    }

    fn flush(&mut self, out: &mut Vec<(String, String)>) {
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            self.process_line(&line, out);
        }
        if self.has_data_or_id {
            out.push((
                std::mem::take(&mut self.cur_id),
                std::mem::take(&mut self.cur_data),
            ));
            self.has_data_or_id = false;
        }
    }

    fn process_line(&mut self, line: &str, out: &mut Vec<(String, String)>) {
        if line.is_empty() {
            if self.has_data_or_id {
                out.push((
                    std::mem::take(&mut self.cur_id),
                    std::mem::take(&mut self.cur_data),
                ));
                self.has_data_or_id = false;
            }
            return;
        }
        if line.starts_with(':') {
            // Comment / heartbeat line (e.g. `: heartbeat` or `:keepalive`).
            return;
        }
        if let Some(v) = line.strip_prefix("id:") {
            let v = v.strip_prefix(' ').unwrap_or(v);
            self.cur_id = v.to_string();
            self.has_data_or_id = true;
        } else if let Some(v) = line.strip_prefix("data:") {
            let v = v.strip_prefix(' ').unwrap_or(v);
            if !self.cur_data.is_empty() {
                self.cur_data.push('\n');
            }
            self.cur_data.push_str(v);
            self.has_data_or_id = true;
        }
    }
}

fn read_chunked_sse_body<R: BufRead>(
    reader: &mut R,
    parser: &mut SseParser,
    events: &mut Vec<(String, String)>,
    stop_after: Option<usize>,
    deadline: Instant,
) -> Result<(), String> {
    let mut size_line = String::new();
    let mut buf = vec![0u8; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err("SSE chunked stream exceeded total operation deadline".into());
        }
        size_line.clear();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| map_sse_io_err("read chunk size", e))?;
        if n == 0 {
            break;
        }
        let hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if hex.is_empty() {
            continue;
        }
        let mut remaining = usize::from_str_radix(hex, 16)
            .map_err(|e| format!("SSE invalid chunk size '{hex}': {e}"))?;
        if remaining == 0 {
            // Consume trailing headers/CRLF.
            let mut trailer = String::new();
            while reader.read_line(&mut trailer).unwrap_or(0) > 0 {
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer.clear();
            }
            break;
        }
        while remaining > 0 {
            if Instant::now() >= deadline {
                return Err("SSE chunked stream exceeded total operation deadline".into());
            }
            let to_read = remaining.min(buf.len());
            let got = reader
                .read(&mut buf[..to_read])
                .map_err(|e| map_sse_io_err("read chunk data", e))?;
            if got == 0 {
                return Err("SSE unexpected EOF inside HTTP chunk".into());
            }
            remaining -= got;
            if parser.feed(&buf[..got], events, stop_after) {
                return Ok(());
            }
        }
        // Consume trailing CRLF after chunk payload.
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| map_sse_io_err("read chunk terminator", e))?;
    }
    Ok(())
}

fn map_sse_io_err(ctx: &str, e: std::io::Error) -> String {
    if matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        "SSE stream timed out before completing expected events".into()
    } else {
        format!("SSE {ctx}: {e}")
    }
}

/// Parse an HTTP/1.1 SSE response from any `BufRead` (plain or `Transfer-Encoding: chunked`).
pub(crate) fn parse_http_sse_stream<R: BufRead>(
    reader: &mut R,
    stop_after: Option<usize>,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    let deadline = Instant::now() + timeout;
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| map_sse_io_err("read status", e))?;
    if !status_line.contains(" 200 ") {
        return Err(format!("SSE non-200 status: {}", status_line.trim()));
    }

    let mut is_event_stream = false;
    let mut is_chunked = false;
    loop {
        if Instant::now() >= deadline {
            return Err("SSE header read exceeded total operation deadline".into());
        }
        let mut hdr = String::new();
        let n = reader
            .read_line(&mut hdr)
            .map_err(|e| map_sse_io_err("read header", e))?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
        let lower = hdr.to_ascii_lowercase();
        if lower.starts_with("content-type:") && lower.contains("text/event-stream") {
            is_event_stream = true;
        }
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            is_chunked = true;
        }
    }
    if !is_event_stream {
        return Err("SSE response missing Content-Type: text/event-stream".into());
    }

    let mut parser = SseParser::new();
    let mut events = Vec::new();
    if is_chunked {
        read_chunked_sse_body(reader, &mut parser, &mut events, stop_after, deadline)?;
    } else {
        let mut buf = [0u8; 4096];
        while Instant::now() < deadline {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if parser.feed(&buf[..n], &mut events, stop_after) {
                        break;
                    }
                }
                Err(e) => return Err(map_sse_io_err("read body", e)),
            }
        }
    }
    parser.flush(&mut events);
    if let Some(limit) = stop_after {
        events.truncate(limit);
    }
    if events.is_empty() {
        return Err("SSE stream returned 200 with zero events".into());
    }
    Ok(events)
}

/// Incremental SSE reader supporting both `http://host:port` and `unix:///path/to/sock` (Section C3).
pub(crate) fn read_sse_events_incremental(
    endpoint: &str,
    path: &str,
    session_id: &str,
    cap_token: &str,
    last_event_id: Option<&str>,
    stop_after: Option<usize>,
    timeout: Duration,
) -> Result<Vec<(String, String)>, String> {
    let build_req = |host: &str| {
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {cap_token}\r\nX-AXP-Session-Id: {session_id}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
        );
        if let Some(lid) = last_event_id {
            req.push_str(&format!("Last-Event-ID: {lid}\r\n"));
        }
        req.push_str("\r\n");
        req
    };

    if let Some(host_port) = endpoint.strip_prefix("http://") {
        let host_port = host_port.trim_end_matches('/');
        let mut stream =
            TcpStream::connect(host_port).map_err(|e| format!("SSE connect {host_port}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(build_req(host_port).as_bytes())
            .map_err(|e| format!("SSE write request: {e}"))?;
        let mut reader = BufReader::new(stream);
        parse_http_sse_stream(&mut reader, stop_after, timeout)
    } else if let Some(sock_path) = endpoint.strip_prefix("unix://") {
        #[cfg(unix)]
        {
            let mut stream = std::os::unix::net::UnixStream::connect(sock_path)
                .map_err(|e| format!("SSE connect unix://{sock_path}: {e}"))?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream
                .write_all(build_req("localhost").as_bytes())
                .map_err(|e| format!("SSE write request: {e}"))?;
            let mut reader = BufReader::new(stream);
            parse_http_sse_stream(&mut reader, stop_after, timeout)
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            Err("unix:// SSE endpoints are only supported on Unix platforms".into())
        }
    } else {
        Err(format!(
            "SSE incremental reader requires http:// or unix:// endpoint, got {endpoint}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    fn sample_valid_plan() -> BehaviouralFixturePlan {
        BehaviouralFixturePlan {
            schema_version: "1.0".into(),
            isolated_resource_scope: "unit-disposable".into(),
            allowed_grants: vec!["tool:fix.*".into()],
            authorized_probe_caps: Vec::new(),
            long_running: Some(LongRunningFixture {
                capability: "fix.long".into(),
                params: json!({}),
                deadline_ms: 1500,
                cleanup: Some(CleanupAction {
                    capability: "fix.cleanup".into(),
                    params: json!({}),
                }),
            }),
            approval: Some(ApprovalFixture {
                capability: "fix.approve".into(),
                params: json!({}),
                target_state_uri: "state://app/doc".into(),
                deadline_ms: 1500,
                cleanup: Some(CleanupAction {
                    capability: "fix.cleanup".into(),
                    params: json!({}),
                }),
            }),
            sse_resume: Some(SseResumeFixture {
                capability: "fix.long".into(),
                params: json!({}),
                expected_events: vec![("e1".into(), "a".into()), ("e2".into(), "b".into())],
                disconnect_after: 1,
                deadline_ms: 1500,
            }),
            idempotency: Some(IdempotencyFixture {
                capability: "fix.idem".into(),
                params: json!({ "delta": 1 }),
                conflict_params: json!({ "delta": 2 }),
                observe_state_uri: "state://app/counter".into(),
                effect_count_pointer: "/count".into(),
                deadline_ms: 1500,
                cleanup: Some(CleanupAction {
                    capability: "fix.cleanup".into(),
                    params: json!({}),
                }),
            }),
            human_control: None,
            undo: None,
            revision_conflict: None,
            opaque_handle: None,
        }
    }

    #[test]
    fn a2_validate_accepts_valid_plan_and_rejects_bad_plans() {
        let valid = sample_valid_plan();
        assert!(valid.validate().is_ok());

        let mut bad_ver = valid.clone();
        bad_ver.schema_version = "2.0".into();
        assert!(bad_ver.validate().is_err());

        let mut bad_scope = valid.clone();
        bad_scope.isolated_resource_scope = "   ".into();
        assert!(bad_scope.validate().is_err());

        let mut bad_deadline = valid.clone();
        bad_deadline.idempotency.as_mut().unwrap().deadline_ms = 50;
        assert!(bad_deadline.validate().is_err());

        let mut missing_cleanup = valid.clone();
        missing_cleanup.approval.as_mut().unwrap().cleanup = None;
        assert!(missing_cleanup.validate().is_err());

        let mut dup_event = valid.clone();
        dup_event.sse_resume.as_mut().unwrap().expected_events =
            vec![("e1".into(), "a".into()), ("e1".into(), "b".into())];
        assert!(dup_event.validate().is_err());

        // deny_unknown_fields check
        let mut raw = serde_json::to_value(&valid).unwrap();
        raw["unexpected_field"] = json!(true);
        assert!(serde_json::from_value::<BehaviouralFixturePlan>(raw).is_err());
    }

    #[test]
    fn c1_c2_conflict_classifiers_reject_generic_invalid_params() {
        let invalid_params = json!({
            "error": { "code": -32602, "message": "Invalid params: conflict" }
        });
        assert!(!is_idempotency_conflict_error(200, &invalid_params));
        assert!(!is_revision_conflict_error(200, &invalid_params));

        let real_conflict = json!({
            "error": { "code": -32009, "data": { "kind": "conflict" }, "message": "idempotency key payload mismatch" }
        });
        assert!(is_idempotency_conflict_error(200, &real_conflict));
        assert!(is_revision_conflict_error(200, &real_conflict));

        let idem_kind = json!({
            "error": { "code": -32010, "data": { "kind": "idempotency_conflict" }, "message": "mismatch" }
        });
        assert!(is_idempotency_conflict_error(200, &idem_kind));

        // AXP 1.0 in-process provider failed-job terminal status (e.g. axp-core capability error)
        let failed_job_rev_conflict = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "job_id": "job-1",
                "status": {
                    "status": "failed",
                    "reason": "revision conflict: expected 0, current Some(\"1\")"
                }
            }
        });
        assert!(is_revision_conflict_error(200, &failed_job_rev_conflict));
        assert!(!is_idempotency_conflict_error(
            200,
            &failed_job_rev_conflict
        ));

        let failed_job_invalid_params = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "job_id": "job-2",
                "status": {
                    "status": "failed",
                    "reason": "invalid params: expected_revision missing"
                }
            }
        });
        assert!(!is_revision_conflict_error(200, &failed_job_invalid_params));

        let failed_job_unrelated = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "job_id": "job-3",
                "status": { "status": "failed", "reason": "network timeout" }
            }
        });
        assert!(!is_revision_conflict_error(200, &failed_job_unrelated));

        let exited_job = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "job_id": "job-4",
                "status": { "status": "exited", "code": 0 }
            }
        });
        assert!(!is_revision_conflict_error(200, &exited_job));

        let failed_job_idem_conflict = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "job_id": "job-5",
                "status": {
                    "status": "failed",
                    "reason": "idempotency key conflict: payload mismatch"
                }
            }
        });
        assert!(is_idempotency_conflict_error(
            200,
            &failed_job_idem_conflict
        ));
    }

    #[test]
    fn c3_chunked_sse_handles_split_fields_multiline_and_heartbeats() {
        let chunk1 = ": heartbeat\r\nid: ev-";
        let chunk2 = "1\r\ndata: line1\r\ndata: line2\r\n\r\nid: ev-2\r\ndata: ok\r\n\r\n";
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk1}\r\n{:x}\r\n{chunk2}\r\n0\r\n\r\n",
            chunk1.len(),
            chunk2.len()
        );
        let mut cursor = Cursor::new(raw.into_bytes());
        let events = parse_http_sse_stream(&mut cursor, None, Duration::from_secs(2)).unwrap();
        assert_eq!(
            events,
            vec![
                ("ev-1".to_string(), "line1\nline2".to_string()),
                ("ev-2".to_string(), "ok".to_string()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn c3_unix_socket_sse_incremental_reader() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "axp-sse-unix-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("axp.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let c1 = "id: u1\r\ndata: alpha\r\n\r\n";
            let c2 = ": keepalive\r\nid: u2\r\ndata: beta\r\n\r\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{c1}\r\n{:x}\r\n{c2}\r\n0\r\n\r\n",
                c1.len(),
                c2.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let ep = format!("unix://{}", sock_path.display());
        let events = read_sse_events_incremental(
            &ep,
            "/job/attach?ticket=t1",
            "sess-1",
            "tok-1",
            None,
            None,
            Duration::from_secs(2),
        )
        .unwrap();
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            events,
            vec![
                ("u1".to_string(), "alpha".to_string()),
                ("u2".to_string(), "beta".to_string()),
            ]
        );
    }

    #[test]
    fn a3_cleanup_diagnostics_defaults_and_serializes() {
        let diag = CleanupDiagnostics {
            attempted: true,
            succeeded: false,
            verified_restored: false,
            error: Some("cleanup failed".into()),
        };
        let v = serde_json::to_value(&diag).unwrap();
        let back: CleanupDiagnostics = serde_json::from_value(v).unwrap();
        assert_eq!(diag, back);
    }
}
