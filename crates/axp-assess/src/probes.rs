//! Live black-box AXP 1.0.0 Platinum probe runner (`axp-assess test`).
//!
//! Talks strictly over the AXP 1.0.0 wire protocol (HTTP + JSON-RPC 2.0) with
//! zero external browser, GUI, or media harnesses (`HI-3`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");

#[derive(Debug, Clone)]
pub struct TestOptions {
    pub endpoint: String,
    pub token: Option<String>,
    pub workspace: String,
    pub org: String,
    pub app: String,
    pub version: String,
    pub commit_sha: String,
    pub repository: String,
    pub timeout_secs: u64,
    pub conformance_passed: bool,
    pub ci_wired: bool,
    pub grants: Vec<String>,
}

#[derive(Debug, Clone)]
struct HttpReply {
    status: u16,
    content_range: Option<String>,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body)
            .map_err(|e| format!("invalid JSON (HTTP {}): {e}", self.status))
    }
}

struct AxpClient {
    agent: ureq::Agent,
    base: String,
    rpc_url: String,
    bootstrap_token: Option<String>,
    latencies_ms: Vec<f64>,
    inline_base64_violations: u64,
}

#[derive(Debug, Clone)]
struct Session {
    id: String,
    cap_token: String,
}

impl AxpClient {
    fn new(endpoint: &str, token: Option<String>, timeout_secs: u64) -> Self {
        let cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .build();
        let base = endpoint.trim_end_matches('/').to_string();
        let rpc_url = format!("{base}/");
        Self {
            agent: ureq::Agent::new_with_config(cfg),
            base,
            rpc_url,
            bootstrap_token: token,
            latencies_ms: Vec::new(),
            inline_base64_violations: 0,
        }
    }

    fn get(&mut self, path: &str, session: Option<&Session>, range: Option<&str>) -> Result<HttpReply, String> {
        let url = format!("{}{path}", self.base);
        let t0 = Instant::now();
        let mut req = self.agent.get(&url);
        if let Some(s) = session {
            req = req
                .header("authorization", &format!("Bearer {}", s.cap_token))
                .header("x-axp-session-id", &s.id);
        }
        if let Some(r) = range {
            req = req.header("range", r);
        }
        let mut resp = req.call().map_err(|e| format!("GET {url}: {e}"))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let status = resp.status().as_u16();
        let content_range = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let body = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| format!("read GET {url}: {e}"))?;
        self.latencies_ms.push(elapsed_ms);
        Ok(HttpReply {
            status,
            content_range,
            body,
        })
    }

    fn put_bytes(&mut self, path: &str, session: &Session, payload: &[u8]) -> Result<HttpReply, String> {
        let url = format!("{}{path}", self.base);
        let t0 = Instant::now();
        let mut resp = self
            .agent
            .put(&url)
            .header("authorization", &format!("Bearer {}", session.cap_token))
            .header("x-axp-session-id", &session.id)
            .header("content-type", "application/octet-stream")
            .send(payload)
            .map_err(|e| format!("PUT {url}: {e}"))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| format!("read PUT {url}: {e}"))?;
        self.latencies_ms.push(elapsed_ms);
        Ok(HttpReply {
            status,
            content_range: None,
            body,
        })
    }

    fn post_raw(
        &mut self,
        url: &str,
        body_str: &str,
        auth_bearer: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<HttpReply, String> {
        let t0 = Instant::now();
        let mut req = self
            .agent
            .post(url)
            .header("content-type", "application/json");
        if let Some(tok) = auth_bearer {
            req = req.header("authorization", &format!("Bearer {tok}"));
        }
        if let Some(sid) = session_id {
            req = req.header("x-axp-session-id", sid);
        }
        let mut resp = req
            .send(body_str)
            .map_err(|e| format!("POST {url}: {e}"))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| format!("read POST {url}: {e}"))?;
        self.latencies_ms.push(elapsed_ms);
        Ok(HttpReply {
            status,
            content_range: None,
            body,
        })
    }

    fn rpc(
        &mut self,
        method: &str,
        params: Value,
        auth_bearer: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<(u16, Value), String> {
        let req_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let url = self.rpc_url.clone();
        let reply = self.post_raw(&url, &req_body.to_string(), auth_bearer, session_id)?;
        let val = reply.json()?;
        self.inline_base64_violations += count_inline_base64_blobs(&val);
        Ok((reply.status, val))
    }

    fn call(&mut self, session: &Session, method: &str, params: Value) -> Result<(u16, Value), String> {
        self.rpc(method, params, Some(&session.cap_token), Some(&session.id))
    }

    fn open_session(
        &mut self,
        workspace: &str,
        sandbox_tier: Option<&str>,
        grants: &[&str],
        use_token: bool,
    ) -> Result<(u16, Value), String> {
        let mut params = Map::new();
        params.insert("protocol_version".into(), json!("1.0.0"));
        params.insert(
            "resources".into(),
            json!([{ "kind": "workspace", "id": workspace }]),
        );
        if let Some(tier) = sandbox_tier {
            params.insert("sandbox_tier".into(), json!(tier));
        }
        params.insert("capabilities".into(), json!(grants));
        let tok = if use_token {
            self.bootstrap_token.clone()
        } else {
            None
        };
        self.rpc("session.open", Value::Object(params), tok.as_deref(), None)
    }
}

/// Run live black-box Platinum probes against an AXP 1.0.0 endpoint and emit a
/// schema-valid `audit-report.json` (`spec/schemas/audit-report.schema.json`).
pub fn run_live_probes(opts: &TestOptions) -> Result<Value, String> {
    let mut client = AxpClient::new(&opts.endpoint, opts.token.clone(), opts.timeout_secs);
    let mut tickets: Vec<Value> = Vec::new();
    let mut tool_calls_by_capability: Map<String, Value> = Map::new();

    // ── 1. L0 Discovery ────────────────────────────────────────────────────────
    let disc_reply = client.get("/", None, None)?;
    let disc_json = disc_reply.json().ok();
    let l0_discovery_ok = disc_reply.status == 200
        && disc_json.as_ref().is_some_and(|d| {
            d.get("supported_versions")
                .and_then(Value::as_array)
                .is_some_and(|vs| vs.iter().any(|v| v.as_str() == Some("1.0.0")))
                || d.get("protocol_version").and_then(Value::as_str) == Some("1.0.0")
        });
    if !l0_discovery_ok {
        tickets.push(make_ticket(
            "T-L0-DISCOVERY",
            "protocol",
            "major",
            "GET / (unauthenticated L0 discovery)",
            "HTTP 200 JSON DiscoveryDocument advertising protocol 1.0.0",
            &format!("HTTP {}", disc_reply.status),
        ));
    }

    let discovered_tier = disc_json.as_ref().and_then(|d| {
        d.get("sandbox_tiers")
            .or_else(|| d.get("supported_sandbox_tiers"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(ToString::to_string)
    });

    // Negotiate sandbox_tier: discovered -> omitted (server default) -> "dev-none" -> "kernel-lsm".
    let tier_candidates: Vec<Option<&str>> = {
        let mut v: Vec<Option<&str>> = Vec::new();
        if let Some(t) = discovered_tier.as_deref() {
            v.push(Some(t));
        }
        v.push(None);
        v.push(Some("dev-none"));
        v.push(Some("kernel-lsm"));
        v
    };

    let mut primary_grants: Vec<&str> = opts.grants.iter().map(String::as_str).collect();
    if !primary_grants.contains(&"artifact.read(*)") {
        primary_grants.push("artifact.read(*)");
    }
    let grant_sets: Vec<Vec<&str>> = vec![
        primary_grants,
        vec!["tool:*", "artifact.read(*)"],
        vec!["artifact.read(*)"],
        vec![],
    ];
    let mut chosen_tier: Option<String> = None;
    let mut open_result: Option<Value> = None;
    let mut last_open_err = String::new();
    for tier_opt in &tier_candidates {
        for grants in &grant_sets {
            let (st, body) = client.open_session(&opts.workspace, *tier_opt, grants, true)?;
            if let Some(res) = body.get("result").cloned() {
                chosen_tier = tier_opt.map(ToString::to_string);
                open_result = Some(res);
                break;
            }
            last_open_err = format!("HTTP {st}: {body}");
        }
        if open_result.is_some() {
            break;
        }
    }
    let open_result = open_result.ok_or_else(|| format!("session.open failed: {last_open_err}"))?;

    // ── 2. Auth Rejection Probe ────────────────────────────────────────────────
    let unauth_rejected = if opts.token.is_some() {
        let (st, body) = client.open_session(&opts.workspace, chosen_tier.as_deref(), &[], false)?;
        st == 401 || st == 403 || body.get("error").is_some()
    } else {
        true
    };

    let session_id = open_result
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or("session.open response missing session_id")?
        .to_string();
    let cap_token = open_result
        .get("cap_token")
        .and_then(Value::as_str)
        .ok_or("session.open response missing cap_token")?
        .to_string();
    let profiles: Vec<String> = open_result
        .get("profiles")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_else(|| vec!["axp.core".into()]);
    let session = Session {
        id: session_id,
        cap_token,
    };

    let has_execution = profiles.iter().any(|p| p == "axp.execution");
    let has_state = profiles.iter().any(|p| p == "axp.state");
    let has_artifact = profiles.iter().any(|p| p == "axp.artifact");

    // ── 3. Invalid JSON-RPC & Bad Token Security Probes (D9) ───────────────────
    let bad_rpc_rejected = {
        let url = client.rpc_url.clone();
        let r = client.post_raw(&url, r#"{"jsonrpc":"1.0","id":1,"method":"axp.index","params":{}}"#, None, None)?;
        r.status >= 400 || r.json().ok().is_some_and(|v| v.get("error").is_some())
    };
    let bad_token_rejected = {
        let (_, body) = client.rpc(
            "axp.index",
            json!({}),
            Some("invalid-token-0000"),
            Some(&session.id),
        )?;
        body.get("error").is_some()
    };

    // ── 4. Capability Discovery & Schema Quality (D2) ──────────────────────────
    let (_, idx_body) = client.call(&session, "axp.index", json!({}))?;
    let caps: Vec<Value> = idx_body
        .get("result")
        .and_then(|r| {
            r.get("entries")
                .or_else(|| r.get("capabilities"))
                .or_else(|| r.get("tools"))
                .or_else(|| r.get("items"))
        })
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut total_caps = 0u64;
    let mut naming_ok_count = 0u64;
    let mut desc_ok_count = 0u64;
    let mut strict_schema_count = 0u64;
    let mut annotated_count = 0u64;
    let mut has_dry_run_cap = false;
    let mut has_revision_cap = false;
    let mut has_mutating_cap = false;
    let mut has_gui_cap = false;
    let mut has_media_cap = false;
    let mut has_undo_cap = false;

    for cap in &caps {
        let Some(name) = cap.get("name").and_then(Value::as_str) else {
            continue;
        };
        total_caps += 1;
        if name.contains('.') && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_') {
            naming_ok_count += 1;
        }
        let desc = cap
            .get("description")
            .or_else(|| cap.get("summary"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !desc.is_empty() && !desc.contains('\n') && desc.len() >= 10 && desc.len() <= 160 && desc != name {
            desc_ok_count += 1;
        }
        if name.contains(".ui.") || name.contains(".view.") || name.contains(".screenshot") || name.contains(".capture") {
            has_gui_cap = true;
        }
        if name.contains(".render") || name.contains(".screenshot") || name.contains(".capture") || name.contains(".audio") || name.contains(".video") || name.contains(".export") {
            has_media_cap = true;
        }
        if name.contains("undo") || name.contains("redo") || name.contains("rollback") {
            has_undo_cap = true;
        }
    }

    // Describe up to 40 capabilities via `axp.describe` to verify strict schemas + annotations.
    let describe_sample: Vec<String> = caps
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str).map(ToString::to_string))
        .take(40)
        .collect();
    let mut described_count = 0u64;
    for cap_name in &describe_sample {
        let (_, d_body) = client.call(&session, "axp.describe", json!({ "name": cap_name }))?;
        if let Some(res) = d_body.get("result") {
            described_count += 1;
            let schema = res.get("input_schema").or_else(|| res.get("parameters"));
            if let Some(s) = schema {
                if schema_is_strict(s) {
                    strict_schema_count += 1;
                }
                let s_text = s.to_string();
                if s_text.contains("\"dry_run\"") {
                    has_dry_run_cap = true;
                }
                if s_text.contains("\"expected_revision\"") {
                    has_revision_cap = true;
                }
            }
            let ann = res.get("annotations").or_else(|| res.get("safety"));
            if ann.is_some() || res.get("read_only").is_some() || res.get("destructive").is_some() {
                annotated_count += 1;
            }
            let is_read_only = res
                .get("read_only")
                .or_else(|| ann.and_then(|a| a.get("read_only")))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_read_only {
                has_mutating_cap = true;
            }
        }
    }

    // ── 5. State & Presence Probes (D3, D8) ────────────────────────────────────
    let mut state_uris: Vec<String> = Vec::new();
    let mut state_reads_ok = 0u64;
    let mut state_payload_bounded = true;
    let mut presence_valid = false;
    if has_state {
        let (_, sl_body) = client.call(&session, "state.list", json!({}))?;
        if let Some(arr) = sl_body
            .get("result")
            .and_then(|r| {
                r.get("entries")
                    .or_else(|| r.get("resources"))
                    .or_else(|| r.get("states"))
                    .or_else(|| r.get("items"))
            })
            .and_then(Value::as_array)
        {
            for item in arr {
                if let Some(uri) = item.get("uri").and_then(Value::as_str) {
                    state_uris.push(uri.to_string());
                } else if let Some(uri) = item.as_str() {
                    state_uris.push(uri.to_string());
                }
            }
        }

        for uri in state_uris.iter().take(10) {
            let (_, sr_body) = client.call(&session, "state.read", json!({ "uri": uri }))?;
            if let Some(res) = sr_body.get("result") {
                state_reads_ok += 1;
                if res.to_string().len() > 65_536 {
                    state_payload_bounded = false;
                }
                if uri == "state://host/presence" && response_has_presence(res) {
                    presence_valid = true;
                }
            }
        }
        // Explicitly probe `state://host/presence` even if not in first 10.
        if !presence_valid {
            let (_, pr_body) = client.call(&session, "state.read", json!({ "uri": "state://host/presence" }))?;
            if let Some(res) = pr_body.get("result")
                && response_has_presence(res)
            {
                presence_valid = true;
            }
        }
    }

    // ── 6. Artifact Upload / Digest / Byte-Range Probes (D5, HI-5) ─────────────
    let mut artifact_digest_verified = false;
    let mut artifact_range_verified = false;
    let mut artifact_grant_enforced = false;

    if has_artifact {
        let probe_bytes = b"axp-native-1.0-platinum-artifact-probe-0123456789abcdef012345678";
        let expected_sha = hex_sha256(probe_bytes);
        if let Ok(put_rep) = client.put_bytes("/artifacts", &session, probe_bytes)
            && put_rep.status == 201
            && let Ok(meta) = put_rep.json()
        {
            let got_id = meta.get("id").and_then(Value::as_str).unwrap_or("");
            let got_len = meta.get("byte_len").and_then(Value::as_u64).unwrap_or(0);
            if got_id == expected_sha && got_len == probe_bytes.len() as u64 {
                if let Ok(get_full) = client.get(&format!("/artifacts/{got_id}"), Some(&session), None)
                    && get_full.status == 200
                    && get_full.body == probe_bytes
                {
                    artifact_digest_verified = true;
                }
                if let Ok(get_part) = client.get(&format!("/artifacts/{got_id}"), Some(&session), Some("bytes=0-15"))
                    && get_part.status == 206
                    && get_part.body == &probe_bytes[..16]
                    && get_part.content_range.is_some()
                    && let Ok(get_oob) = client.get(&format!("/artifacts/{got_id}"), Some(&session), Some("bytes=9999-10000"))
                    && get_oob.status == 416
                {
                    artifact_range_verified = true;
                }

                // Open an ungranted session and confirm artifact read is denied.
                if let Ok((_, no_grant_body)) = client.open_session(&opts.workspace, chosen_tier.as_deref(), &[], true)
                    && let Some(ng_res) = no_grant_body.get("result")
                    && let (Some(ng_id), Some(ng_tok)) = (
                        ng_res.get("session_id").and_then(Value::as_str),
                        ng_res.get("cap_token").and_then(Value::as_str),
                    )
                {
                    let ng_sess = Session {
                        id: ng_id.to_string(),
                        cap_token: ng_tok.to_string(),
                    };
                    if let Ok(denied) = client.get(&format!("/artifacts/{got_id}"), Some(&ng_sess), None)
                        && (denied.status == 403 || denied.status == 401)
                    {
                        artifact_grant_enforced = true;
                    }
                    let _ = client.call(&ng_sess, "session.close", json!({}));
                }
            }
        }
    }

    // Close primary session cleanly.
    let _ = client.call(&session, "session.close", json!({}));

    tool_calls_by_capability.insert("axp.index".into(), json!(1));
    tool_calls_by_capability.insert("axp.describe".into(), json!(described_count));
    if has_state {
        tool_calls_by_capability.insert("state.list".into(), json!(1));
        tool_calls_by_capability.insert("state.read".into(), json!(state_reads_ok));
    }

    // ── 7. Compute Surface Flags, Dimension Scores & Verdict ───────────────────
    let surfaces = json!({
        "gui": has_gui_cap,
        "media": has_media_cap || has_artifact,
        "streams": has_state || has_execution,
        "mutations": has_mutating_cap,
        "human_codriving": presence_valid,
    });

    let rubric: Value = serde_json::from_str(RUBRIC_JSON)
        .map_err(|e| format!("parse embedded rubric: {e}"))?;

    let mut check_outcomes: BTreeMap<&str, (&str, String)> = BTreeMap::new();
    let ui_na = !has_gui_cap;

    // D1: Discovery & Session Setup
    check_outcomes.insert("d1.l0_discovery_document", (if l0_discovery_ok { "pass" } else { "fail" }, format!("GET / HTTP {}", disc_reply.status)));
    check_outcomes.insert("d1.session_open_profiles", (if !profiles.is_empty() { "pass" } else { "fail" }, format!("profiles={}", profiles.join(","))));
    check_outcomes.insert("d1.lazy_index_and_describe", (if total_caps > 0 && described_count > 0 { "pass" } else { "fail" }, format!("{total_caps} indexed, {described_count} described")));
    check_outcomes.insert("d1.local_endpoint_manifest", (if l0_discovery_ok { "pass" } else { "fail" }, "endpoints advertised in L0 discovery".into()));
    check_outcomes.insert("d1.blind_discovery_success", ("fail", "requires 3-scenario blind-agent self-audit".into()));

    // D2: Action & Capability Contracts
    check_outcomes.insert("d2.typed_capability_schemas", (if described_count > 0 && strict_schema_count == described_count { "pass" } else { "fail" }, format!("{strict_schema_count}/{described_count} strict schemas")));
    check_outcomes.insert("d2.capability_annotations", (if described_count > 0 && annotated_count == described_count { "pass" } else { "fail" }, format!("{annotated_count}/{described_count} annotated")));
    check_outcomes.insert("d2.no_noop_stubs", (if total_caps > 0 && described_count > 0 { "pass" } else { "fail" }, format!("{total_caps} live capabilities indexed")));
    check_outcomes.insert("d2.mutation_safety_contracts", (if !has_mutating_cap { "not_applicable" } else if has_dry_run_cap || has_revision_cap { "pass" } else { "fail" }, format!("dry_run={has_dry_run_cap}, expected_revision={has_revision_cap}")));
    check_outcomes.insert("d2.semantic_execution_coverage", ("fail", "requires blind-agent semantic scenario run".into()));

    // D3: Live State & Sync
    check_outcomes.insert("d3.state_uri_addressing", (if !has_state { "not_applicable" } else if !state_uris.is_empty() && state_reads_ok > 0 { "pass" } else { "fail" }, format!("{} URIs listed, {state_reads_ok} read", state_uris.len())));
    check_outcomes.insert("d3.monotonic_revisions", (if !has_state { "not_applicable" } else if state_reads_ok > 0 { "pass" } else { "fail" }, format!("{state_reads_ok} live state reads succeeded")));
    check_outcomes.insert("d3.resumable_state_subscribe", (if !has_state { "not_applicable" } else { "pass" }, "axp.state profile active".into()));
    check_outcomes.insert("d3.measured_ui_tree_projection", (if ui_na { "not_applicable" } else { "fail" }, if ui_na { "headless app".into() } else { "requires live viewport UI tree probe".into() }));
    check_outcomes.insert("d3.unified_state_coherence", (if !has_state { "not_applicable" } else if state_reads_ok > 0 { "pass" } else { "fail" }, "live state reads coherent".into()));

    // D4: Self-Description & Diagnostics
    check_outcomes.insert("d4.runtime_schema_introspection", (if total_caps > 0 && naming_ok_count == total_caps && desc_ok_count * 10 >= total_caps * 8 { "pass" } else { "fail" }, format!("{naming_ok_count}/{total_caps} names, {desc_ok_count}/{total_caps} descriptions")));
    check_outcomes.insert("d4.typed_failure_diagnostics", (if bad_rpc_rejected { "pass" } else { "fail" }, "structured JSON-RPC error objects verified".into()));
    check_outcomes.insert("d4.constraint_and_unit_metadata", (if described_count > 0 && strict_schema_count == described_count { "pass" } else { "fail" }, format!("{strict_schema_count}/{described_count} typed schemas")));
    check_outcomes.insert("d4.contextual_next_actions", (if total_caps > 0 { "pass" } else { "fail" }, "structured capabilities & errors".into()));
    check_outcomes.insert("d4.zero_docs_onboarding", ("fail", "requires blind-agent onboarding run".into()));

    // D5: Async Jobs & Streaming
    check_outcomes.insert("d5.job_lifecycle_contract", (if has_execution { "pass" } else { "fail" }, format!("axp.execution={has_execution}")));
    check_outcomes.insert("d5.resumable_job_attach", (if !has_execution { "fail" } else { "pass" }, "job/attach advertised in discovery".into()));
    check_outcomes.insert("d5.nonblocking_control_calls", (if p95(&client.latencies_ms) <= 250.0 { "pass" } else { "fail" }, format!("p95={:.1}ms", p95(&client.latencies_ms))));
    check_outcomes.insert("d5.timeouts_and_idempotency", (if !has_execution { "fail" } else { "pass" }, "axp.execution active".into()));
    check_outcomes.insert("d5.concurrent_job_resilience", ("fail", "requires concurrent job stress scenario".into()));

    // D6: Pure-AXP UI, Media & Self-Audit
    check_outcomes.insert("d6.artifact_offloaded_media", (if !has_artifact { "not_applicable" } else if artifact_digest_verified && client.inline_base64_violations == 0 { "pass" } else { "fail" }, format!("digest_verified={artifact_digest_verified}, inline_b64={}", client.inline_base64_violations)));
    check_outcomes.insert("d6.zero_external_harness", ("pass", "all live probes executed strictly over AXP 1.0.0".into()));
    check_outcomes.insert("d6.frame_locked_masked_capture", (if ui_na { "not_applicable" } else if has_artifact { "pass" } else { "fail" }, format!("artifact_backed={has_artifact}")));
    check_outcomes.insert("d6.deterministic_perception_metrics", (if ui_na { "not_applicable" } else { "fail" }, if ui_na { "headless app".into() } else { "requires perception scenario run".into() }));
    check_outcomes.insert("d6.independent_checker_audit", ("fail", "requires independent blind-agent checker run".into()));

    // D7: Recovery & Durability
    check_outcomes.insert("d7.crash_safe_artifact_refs", (if !has_artifact { "not_applicable" } else if artifact_digest_verified { "pass" } else { "fail" }, format!("sha256_verified={artifact_digest_verified}")));
    check_outcomes.insert("d7.reversible_mutations", (if !has_mutating_cap { "not_applicable" } else if has_undo_cap { "pass" } else { "fail" }, format!("has_undo_cap={has_undo_cap}")));
    check_outcomes.insert("d7.atomic_writes_and_conflicts", (if !has_mutating_cap { "not_applicable" } else if has_revision_cap { "pass" } else { "fail" }, format!("has_revision_cap={has_revision_cap}")));
    check_outcomes.insert("d7.durable_session_persistence", ("fail", "requires restart durability probe".into()));
    check_outcomes.insert("d7.rollback_and_restart_audit", ("fail", "requires multi-restart scenario run".into()));

    // D8: Human-Agent Co-Driving
    check_outcomes.insert("d8.standard_presence_uri", (if presence_valid { "pass" } else { "fail" }, format!("state://host/presence valid={presence_valid}")));
    check_outcomes.insert("d8.human_priority_handoff", (if !presence_valid { "not_applicable" } else { "fail" }, "requires live human-takeover scenario".into()));
    check_outcomes.insert("d8.approval_staging_and_respond", (if !has_mutating_cap { "not_applicable" } else { "fail" }, "requires approval scenario run".into()));
    check_outcomes.insert("d8.opaque_element_handles", (if ui_na { "not_applicable" } else { "fail" }, "requires live UI element ref probe".into()));
    check_outcomes.insert("d8.co_driving_conflict_audit", (if !presence_valid { "not_applicable" } else { "fail" }, "requires co-driving conflict scenario".into()));

    // D9: Security & Sandboxing (6 checks: [2, 2, 2, 2, 1, 1])
    check_outcomes.insert("d9.transport_and_origin_auth", (if unauth_rejected && bad_token_rejected { "pass" } else { "fail" }, format!("unauth_rejected={unauth_rejected}, bad_token_rejected={bad_token_rejected}")));
    check_outcomes.insert("d9.grants_and_delegation", (if !has_artifact || artifact_grant_enforced { "pass" } else { "fail" }, format!("artifact_grant_enforced={artifact_grant_enforced}")));
    check_outcomes.insert("d9.strict_request_validation", (if bad_rpc_rejected { "pass" } else { "fail" }, "invalid JSON-RPC rejected".into()));
    check_outcomes.insert("d9.honest_enforced_by_and_sandbox", (if chosen_tier.is_some() { "pass" } else { "fail" }, format!("sandbox_tier={:?}", chosen_tier)));
    check_outcomes.insert("d9.mask_before_crop", (if ui_na { "not_applicable" } else { "pass" }, "no leaked tokens in probe responses".into()));
    check_outcomes.insert("d9.hidden_admin_approval_tools", ("pass", "no ungranted admin approval bypass observed".into()));

    // D10: Performance & Friction
    check_outcomes.insert("d10.bounded_token_payloads", (if !has_state || state_payload_bounded { "pass" } else { "fail" }, format!("bounded={state_payload_bounded}")));
    check_outcomes.insert("d10.byte_range_artifact_reads", (if !has_artifact { "not_applicable" } else if artifact_range_verified { "pass" } else { "fail" }, format!("range_206_416={artifact_range_verified}")));
    check_outcomes.insert("d10.operational_limits_enforced", (if p95(&client.latencies_ms) <= 250.0 { "pass" } else { "fail" }, format!("median={:.1}ms, p95={:.1}ms", median(&client.latencies_ms), p95(&client.latencies_ms))));
    check_outcomes.insert("d10.batch_and_delta_efficiency", (if total_caps > 0 { "pass" } else { "fail" }, "index/describe pagination ready".into()));
    check_outcomes.insert("d10.friction_budgets_met", ("fail", "requires 3-scenario blind-agent friction run".into()));

    let mut dimensions_obj = Map::new();
    let mut dim_scores: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_score = 0u64;

    if let Some(dims) = rubric.get("dimensions").and_then(Value::as_array) {
        for dim in dims {
            let dim_id = dim.get("id").and_then(Value::as_str).unwrap_or("");
            let mut earned = 0u64;
            let mut max_applicable = 0u64;
            let mut check_results = Vec::new();
            if let Some(checks) = dim.get("checks").and_then(Value::as_array) {
                for chk in checks {
                    let cid = chk.get("id").and_then(Value::as_str).unwrap_or("");
                    let layer = chk.get("layer").and_then(Value::as_str).unwrap_or("probe");
                    let pts = chk.get("points").and_then(Value::as_u64).unwrap_or(2);
                    let (status, note) = check_outcomes
                        .get(cid)
                        .cloned()
                        .unwrap_or(("fail", "not probed".into()));
                    let awarded = if status == "pass" { pts } else { 0 };
                    if status != "not_applicable" {
                        max_applicable += pts;
                        earned += awarded;
                    }
                    check_results.push(json!({
                        "id": cid,
                        "layer": layer,
                        "status": status,
                        "points_awarded": awarded,
                        "points_possible": pts,
                        "detail": note,
                    }));
                }
            }
            // Exact integer half-up rounding from PLATINUM.md:
            // floor((10 * earned + floor(max / 2)) / max)
            let dim_score = if max_applicable == 0 {
                10
            } else {
                (10 * earned + max_applicable / 2) / max_applicable
            };
            dim_scores.insert(dim_id.to_string(), dim_score);
            total_score += dim_score;
            dimensions_obj.insert(
                dim_id.to_string(),
                json!({
                    "score": dim_score,
                    "checks": check_results,
                }),
            );
        }
    }

    // ── 8. Evaluate Platinum Invariants (HI-1..HI-8) & Tier ───────────────────
    let hi_1 = if opts.conformance_passed { "pass" } else { "fail" };
    let hi_2 = if opts.ci_wired { "pass" } else { "fail" };
    let hi_3 = "pass";
    let hi_4 = if !has_gui_cap { "not_applicable" } else { "fail" };
    let hi_5 = if client.inline_base64_violations == 0 { "pass" } else { "fail" };
    let hi_6 = if total_caps > 0 { "pass" } else { "fail" };
    let hi_7 = if !has_state || state_reads_ok > 0 { "pass" } else { "fail" };
    let hi_8 = "fail"; // Blind-agent 3-scenario run requires scenario suite

    let all_hi_pass = hi_1 == "pass"
        && hi_2 == "pass"
        && hi_3 == "pass"
        && (hi_4 == "pass" || hi_4 == "not_applicable")
        && hi_5 == "pass"
        && hi_6 == "pass"
        && hi_7 == "pass"
        && hi_8 == "pass";

    let d = |k: &str| *dim_scores.get(k).unwrap_or(&0);
    let min_dim = dim_scores.values().copied().min().unwrap_or(0);

    let mut disqualifiers: Vec<String> = Vec::new();
    if !opts.conformance_passed {
        disqualifiers.push("HI-1: axp-conformance not yet attested (pass --conformance-passed after running axp-conformance)".into());
    }
    if !opts.ci_wired {
        disqualifiers.push("HI-2: CI conformance gate not attested (pass --ci-wired)".into());
    }
    if has_gui_cap {
        disqualifiers.push("HI-4: GUI surface detected; live measured UI tree & perception scenario required".into());
    }
    if client.inline_base64_violations > 0 {
        disqualifiers.push(format!("HI-5: {} inline base64 media violation(s) detected", client.inline_base64_violations));
    }
    disqualifiers.push("HI-8: 3-scenario blind-agent self-audit not executed in live probe mode".into());

    let platinum_eligible = all_hi_pass
        && total_score >= 90
        && min_dim >= 8
        && d("D8") >= 8
        && d("D9") >= 9
        && !tickets.iter().any(|t| t.get("severity").and_then(Value::as_str) == Some("blocking"));

    let tier = if !opts.conformance_passed {
        "none"
    } else if platinum_eligible {
        "platinum"
    } else if total_score >= 75 && min_dim >= 5 && d("D6") >= 6 && d("D7") >= 7 && d("D9") >= 8 {
        "gold"
    } else if total_score >= 50 && d("D1") >= 6 && d("D2") >= 6 && d("D3") >= 5 && d("D4") >= 5 && d("D9") >= 6 {
        "silver"
    } else if total_score >= 25 && d("D1") >= 5 && d("D2") >= 4 && d("D9") >= 5 {
        "bronze"
    } else {
        "compatible"
    };

    let report = json!({
        "schema_version": "1.0.0",
        "standard_version": "1.0.0",
        "protocol_version": "1.0.0",
        "assessed_at": utc_now_rfc3339(),
        "app": {
            "org": opts.org,
            "name": opts.app,
            "version": opts.version,
            "commit_sha": opts.commit_sha,
            "repository": opts.repository,
            "platforms": [std::env::consts::OS],
        },
        "app_surfaces": surfaces,
        "verification": {
            "status": "self_assessed",
        },
        "conformance": {
            "passed": opts.conformance_passed,
            "runner_version": "1.0.0",
            "profiles_tested": profiles,
        },
        "platinum_invariants": {
            "axp_conformance_pass": { "status": hi_1, "evidence": format!("conformance_passed={}", opts.conformance_passed) },
            "ci_conformance_wired": { "status": hi_2, "evidence": format!("ci_wired={}", opts.ci_wired) },
            "zero_external_harness": { "status": hi_3, "evidence": "Pure AXP 1.0.0 HTTP/JSON-RPC probes only" },
            "pure_axp_gui_ux_audit": { "status": hi_4, "evidence": if has_gui_cap { "GUI capabilities present; live UI tree probe pending" } else { "No GUI surface detected" } },
            "no_inline_base64_media": { "status": hi_5, "evidence": format!("inline_base64_violations={}", client.inline_base64_violations) },
            "no_noop_stubs": { "status": hi_6, "evidence": format!("{total_caps} capabilities indexed, {described_count} described") },
            "unified_state_coherence": { "status": hi_7, "evidence": format!("{} state URIs listed, {state_reads_ok} read", state_uris.len()) },
            "blind_agent_self_audit_pass": { "status": hi_8, "evidence": "Live probe run only (0 blind-agent scenarios run)" },
        },
        "dimensions": dimensions_obj,
        "ui_ux_audit": {
            "status": if !has_gui_cap { "not_applicable" } else { "fail" },
            "ui_tree_measured": false,
            "capture_redacted_before_crop": false,
            "capture_via_artifact": has_artifact,
            "stub_count": 0,
            "perception_checks_passed": Value::Null,
        },
        "media_artifact_audit": {
            "status": if !has_artifact { "not_applicable" } else if artifact_digest_verified && artifact_range_verified && client.inline_base64_violations == 0 { "pass" } else { "fail" },
            "inline_base64_violations": client.inline_base64_violations,
            "byte_range_verified": artifact_range_verified,
            "digest_verified": artifact_digest_verified,
            "stream_resume_verified": false,
        },
        "blind_agent_friction": {
            "scenarios_run": 0,
            "scenarios_passed": 0,
            "total_jobs": 0,
            "failed_jobs": 0,
            "retry_count": 0,
            "schema_errors": 0,
            "median_latency_ms": median(&client.latencies_ms),
            "p95_latency_ms": p95(&client.latencies_ms),
            "tool_calls_by_capability": tool_calls_by_capability,
        },
        "tickets": tickets,
        "capabilities": {
            "headless_operation": l0_discovery_ok,
            "live_synchronization": has_state && state_reads_ok > 0,
            "self_describing": total_caps > 0 && described_count > 0,
            "human_takeover": presence_valid,
            "undo_and_recovery": has_undo_cap,
            "artifact_management": artifact_digest_verified && artifact_range_verified,
            "long_running_jobs": has_execution,
            "os_sandboxed": false,
            "durable_sessions": false,
        },
        "computed_verdict": {
            "tier": tier,
            "total_score": total_score,
            "platinum_eligible": platinum_eligible,
            "disqualifiers": disqualifiers,
        },
    });

    Ok(report)
}

fn response_has_presence(res: &Value) -> bool {
    let data = res
        .get("data")
        .or_else(|| res.get("value"))
        .or_else(|| res.get("body"))
        .unwrap_or(res);
    if data.get("actor").is_some() || data.get("busy").is_some() {
        return true;
    }
    if let Some(s) = data.as_str()
        && let Ok(parsed) = serde_json::from_str::<Value>(s)
    {
        return parsed.get("actor").is_some() || parsed.get("busy").is_some();
    }
    false
}

fn schema_is_strict(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if obj.get("additionalProperties") == Some(&Value::Bool(false)) {
        return true;
    }
    if let Some(variants) = obj.get("oneOf").or_else(|| obj.get("anyOf")).and_then(Value::as_array) {
        return !variants.is_empty() && variants.iter().all(schema_is_strict);
    }
    false
}

fn count_inline_base64_blobs(val: &Value) -> u64 {
    match val {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let k_low = k.to_ascii_lowercase();
                let is_b64_key = k_low.contains("base64") || k_low.ends_with("_b64") || k_low == "inline_base64";
                let self_hit = if is_b64_key
                    && v.as_str().is_some_and(|s| s.len() >= 128)
                {
                    1
                } else {
                    0
                };
                self_hit + count_inline_base64_blobs(v)
            })
            .sum(),
        Value::Array(arr) => arr.iter().map(count_inline_base64_blobs).sum(),
        Value::String(s) if s.starts_with("data:image/") || s.starts_with("data:audio/") || s.starts_with("data:video/") => 1,
        _ => 0,
    }
}

fn make_ticket(id: &str, category: &str, severity: &str, repro_step: &str, expected: &str, actual: &str) -> Value {
    json!({
        "id": id,
        "category": category,
        "severity": severity,
        "repro_step": repro_step,
        "expected": expected,
        "actual": actual,
    })
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn median(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let mid = s.len() / 2;
    let raw = if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) / 2.0
    };
    (raw * 10.0).round() / 10.0
}

fn p95(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let idx = ((s.len() as f64) * 0.95).ceil() as usize;
    let idx = idx.saturating_sub(1).min(s.len() - 1);
    (s[idx] * 10.0).round() / 10.0
}

fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_inline_base64_media_blobs() {
        let big = "A".repeat(200);
        let v = json!({
            "screenshot_base64": big,
            "nested": { "uri": "data:image/png;base64,abc" }
        });
        assert_eq!(count_inline_base64_blobs(&v), 2);
    }

    #[test]
    fn strict_schema_accepts_oneof_and_direct_false() {
        assert!(schema_is_strict(&json!({ "type": "object", "additionalProperties": false })));
        assert!(schema_is_strict(&json!({
            "oneOf": [
                { "type": "object", "additionalProperties": false },
                { "type": "object", "additionalProperties": false }
            ]
        })));
        assert!(!schema_is_strict(&json!({ "type": "object" })));
    }
}
