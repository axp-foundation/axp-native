//! Live pure-AXP 1.0.0 black-box Platinum probe runner (`axp-assess test`)
//! and `audit-report.json` -> `profile.json` exporter (`axp-assess profile`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");

/// A typed AXP `session.open` resource entry (`{ "kind": "...", "id": "..." }`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct SessionResource {
    pub kind: String,
    pub id: String,
}

/// Generic AXP resource specification for `session.open` across resource-free, typed,
/// multi-resource, and negotiated-workspace servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionResourceSpec {
    /// Explicitly open resource-free sessions (`"resources": []`).
    ResourceFree,
    /// Explicitly open sessions with caller-supplied typed resources (`--resource kind:id`).
    Explicit(Vec<SessionResource>),
    /// Negotiate automatically: try `workspace` first, then fall back to resource-free `[]`
    /// if the server rejects `workspace` as an unsupported resource kind.
    Negotiated { workspace: String },
}

impl SessionResourceSpec {
    /// Parse CLI `--resource <KIND:ID>`, `--no-resources`, and `--workspace` flags.
    pub fn from_cli(
        resources: &[String],
        no_resources: bool,
        workspace: &str,
    ) -> Result<Self, String> {
        if no_resources && !resources.is_empty() {
            return Err("cannot combine --no-resources with --resource".to_string());
        }
        if no_resources {
            return Ok(Self::ResourceFree);
        }
        if !resources.is_empty() {
            let mut parsed = Vec::with_capacity(resources.len());
            for raw in resources {
                let (kind, id) = raw.split_once(':').ok_or_else(|| {
                    format!("invalid --resource '{raw}': expected '<kind>:<id>' (e.g. 'workspace:/path' or 'desktop:primary')")
                })?;
                if kind.trim().is_empty() || id.trim().is_empty() {
                    return Err(format!(
                        "invalid --resource '{raw}': both <kind> and <id> must be non-empty"
                    ));
                }
                parsed.push(SessionResource {
                    kind: kind.trim().to_string(),
                    id: id.trim().to_string(),
                });
            }
            return Ok(Self::Explicit(parsed));
        }
        Ok(Self::Negotiated {
            workspace: workspace.to_string(),
        })
    }

    pub fn candidate_lists(&self) -> Vec<Vec<SessionResource>> {
        match self {
            Self::ResourceFree => vec![Vec::new()],
            Self::Explicit(list) => vec![list.clone()],
            Self::Negotiated { workspace } => vec![
                vec![SessionResource {
                    kind: "workspace".to_string(),
                    id: workspace.clone(),
                }],
                Vec::new(),
            ],
        }
    }
}

/// Optional Ed25519 report-signing configuration for promoting an `E2` (`independently_verified`)
/// live assessment report to `verification.status = "verified"` with cryptographic provenance.
#[derive(Debug, Clone)]
pub struct ReportSigningConfig {
    pub signing_key_hex: String,
    pub key_id: String,
    pub issuer: String,
    pub workflow: String,
    pub run_id: String,
    pub valid_until: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TestOptions {
    pub endpoint: String,
    pub token: Option<String>,
    pub workspace: String,
    pub resources: SessionResourceSpec,
    pub org: String,
    pub app: String,
    pub version: String,
    pub commit_sha: String,
    pub repository: String,
    pub timeout_secs: u64,
    pub conformance_passed: bool,
    pub ci_wired: bool,
    pub grants: Vec<String>,
    pub manifest_path: Option<PathBuf>,
    pub self_audit_path: Option<PathBuf>,
    pub repo_path: Option<PathBuf>,
    pub conformance_bin: Option<PathBuf>,
    pub conformance_args: Vec<String>,
    pub conformance_evidence_path: Option<PathBuf>,
    pub ci_evidence_path: Option<PathBuf>,
    pub scenario_evidence_path: Option<PathBuf>,
    pub expected_executable_sha256: Option<String>,
    pub expected_scenario_suite_sha256: Option<String>,
    pub expected_fixture_digest: Option<String>,
    pub expected_run_id: Option<String>,
    pub trust_policy_path: Option<PathBuf>,
    pub fixture_plan_path: Option<PathBuf>,
    pub recovery_evidence_path: Option<PathBuf>,
    pub external_evidence_path: Option<PathBuf>,
    pub report_signing: Option<ReportSigningConfig>,
}

/// Optional 2-session Blind Agent + Independent Checker evidence file (`--self-audit`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SelfAuditTrace {
    #[serde(default)]
    pub scenarios_run: u64,
    #[serde(default)]
    pub scenarios_passed: u64,
    #[allow(dead_code)]
    #[serde(default)]
    pub total_jobs: u64,
    #[allow(dead_code)]
    #[serde(default)]
    pub failed_jobs: u64,
    #[serde(default)]
    pub retry_count: u64,
    #[serde(default)]
    pub schema_errors: u64,
    pub benchmark_version: Option<String>,
    pub model_id: Option<String>,
    pub model_config: Option<Value>,
    pub fixtures_digest: Option<String>,
    pub token_budget: Option<u64>,
    pub time_budget_s: Option<u64>,
    pub stub_count: Option<u64>,
    pub ui_tree_measured: Option<bool>,
    pub capture_redacted_before_crop: Option<bool>,
    pub perception_checks_passed: Option<u64>,
    #[allow(dead_code)]
    // Retained for backward-compatible JSON parsing; Amendment 8 forbids trusting it.
    pub stream_resume_verified: Option<bool>,
    pub stream_checkpoint_verified: Option<bool>,
    pub job_lifecycle_verified: Option<bool>,
    pub job_attach_verified: Option<bool>,
    pub idempotency_verified: Option<bool>,
    pub durable_restart_verified: Option<bool>,
    pub undo_verified: Option<bool>,
    pub co_driving_verified: Option<bool>,
    pub enforced_by: Option<String>,
    pub external_harness_used: Option<bool>,
    /// Legacy bare capability list (no longer sufficient for HI-6 without `execution_traces`).
    pub exercised_capabilities: Option<Vec<String>>,
    /// Legacy applicant-supplied execution traces (no longer earn independent HI-6 credit).
    pub execution_traces: Option<Vec<Value>>,
    /// Legacy self-reported coherence trace (no longer earns independent HI-7 credit).
    pub coherence_trace: Option<Value>,
    #[allow(dead_code)]
    #[serde(default)]
    pub scenario_results: Vec<crate::calibrate::ScenarioResultRecord>,
    pub verification_status: Option<String>,
    pub valid_until: Option<String>,
    pub provenance: Option<Value>,
}

enum EndpointTransport {
    Http {
        base: String,
        agent: ureq::Agent,
    },
    #[cfg(unix)]
    Unix {
        socket_path: PathBuf,
        timeout: Duration,
    },
}

pub struct AxpClient {
    transport: EndpointTransport,
    bootstrap_token: Option<String>,
    next_id: u64,
    latencies_ms: Vec<f64>,
}

impl AxpClient {
    pub(crate) fn new(
        endpoint: &str,
        bootstrap_token: Option<&str>,
        timeout_secs: u64,
    ) -> Result<Self, String> {
        let bootstrap_token = bootstrap_token.map(String::from);
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let transport = if let Some(sock) = endpoint.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                EndpointTransport::Unix {
                    socket_path: PathBuf::from(sock),
                    timeout,
                }
            }
            #[cfg(not(unix))]
            {
                let _ = sock;
                return Err("unix:// endpoints are only supported on Unix platforms".to_string());
            }
        } else {
            let agent = ureq::Agent::config_builder()
                .timeout_global(Some(timeout))
                .http_status_as_error(false)
                .build()
                .into();
            EndpointTransport::Http {
                base: endpoint.trim_end_matches('/').to_string(),
                agent,
            }
        };
        Ok(Self {
            transport,
            bootstrap_token,
            next_id: 1,
            latencies_ms: Vec::new(),
        })
    }

    fn request_raw(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<(u16, String, Vec<u8>), String> {
        let started = Instant::now();
        let res = match &self.transport {
            EndpointTransport::Http { base, agent } => {
                let url = format!("{base}{path}");
                let mut resp = match method {
                    "GET" => {
                        let mut req = agent.get(&url);
                        for (k, v) in headers {
                            req = req.header(*k, *v);
                        }
                        req.call()
                    }
                    "POST" => {
                        let mut req = agent.post(&url);
                        for (k, v) in headers {
                            req = req.header(*k, *v);
                        }
                        req.send(body.unwrap_or(&[]))
                    }
                    "PUT" => {
                        let mut req = agent.put(&url);
                        for (k, v) in headers {
                            req = req.header(*k, *v);
                        }
                        req.send(body.unwrap_or(&[]))
                    }
                    other => return Err(format!("unsupported HTTP method {other}")),
                }
                .map_err(|e| format!("{method} {url}: {e}"))?;
                let status = resp.status().as_u16();
                let ct = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let bytes = if ct.contains("text/event-stream") {
                    Vec::new()
                } else {
                    resp.body_mut()
                        .read_to_vec()
                        .map_err(|e| format!("read {method} {url}: {e}"))?
                };
                Ok((status, ct, bytes))
            }
            #[cfg(unix)]
            EndpointTransport::Unix {
                socket_path,
                timeout,
            } => unix_http_request(socket_path, *timeout, method, path, headers, body),
        };
        self.latencies_ms
            .push(started.elapsed().as_secs_f64() * 1000.0);
        res
    }

    pub(crate) fn get_bytes(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<u8>), String> {
        let (st, _, bytes) = self.request_raw("GET", path, headers, None)?;
        Ok((st, bytes))
    }

    pub(crate) fn put_bytes(
        &mut self,
        path: &str,
        headers: &[(&str, &str)],
        payload: &[u8],
    ) -> Result<(u16, String), String> {
        let (st, _, bytes) = self.request_raw("PUT", path, headers, Some(payload))?;
        Ok((st, String::from_utf8_lossy(&bytes).into_owned()))
    }

    pub(crate) fn rpc_call(
        &mut self,
        method: &str,
        params: Value,
        bearer: Option<&str>,
        session_id: Option<&str>,
        jsonrpc_version: &str,
    ) -> Result<(u16, Value), String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": jsonrpc_version,
            "id": id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&payload).map_err(|e| format!("encode rpc: {e}"))?;
        let auth_hdr = bearer.map(|t| format!("Bearer {t}"));
        let mut hdrs: Vec<(&str, &str)> = vec![("content-type", "application/json")];
        if let Some(a) = &auth_hdr {
            hdrs.push(("authorization", a.as_str()));
        }
        if let Some(sid) = session_id {
            hdrs.push(("x-axp-session-id", sid));
        }
        let (status, _, bytes) = self.request_raw("POST", "/", &hdrs, Some(&body))?;
        let text = String::from_utf8_lossy(&bytes);
        let mut parsed: Value = serde_json::from_str(&text)
            .unwrap_or_else(|_| json!({ "_raw": text.as_ref(), "_http_status": status }));
        // Section B2: enforce exact JSON-RPC response ID (value + type), version, and result XOR error
        // on valid JSON-RPC 2.0 requests so mismatched/swapped responses are never accepted as success.
        if jsonrpc_version == "2.0" && status == 200 && parsed.is_object() {
            let expected_id = json!(id);
            let id_ok = parsed.get("id") == Some(&expected_id);
            let ver_ok = parsed.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
            let has_res = parsed.get("result").is_some();
            let has_err = parsed.get("error").is_some();
            if !id_ok || !ver_ok || (has_res == has_err) {
                parsed = json!({
                    "_protocol_error": format!(
                        "invalid JSON-RPC 2.0 response envelope (id_ok={id_ok}, ver_ok={ver_ok}, has_result={has_res}, has_error={has_err})"
                    ),
                    "_raw": text.as_ref(),
                    "_http_status": status,
                });
            }
        }
        Ok((status, parsed))
    }

    pub(crate) fn open_session_with_resources_pub(
        &mut self,
        resources: &[SessionResource],
        sandbox_tier: Option<&str>,
        grants: &[String],
        use_token: bool,
    ) -> Result<(u16, Value), String> {
        let refs: Vec<&str> = grants.iter().map(String::as_str).collect();
        self.open_session_with_resources(resources, sandbox_tier, &refs, use_token)
    }

    pub(crate) fn open_session_negotiated_pub(
        &mut self,
        spec: &SessionResourceSpec,
        sandbox_tier: Option<&str>,
        grants: &[String],
        use_token: bool,
    ) -> Result<((u16, Value), Vec<SessionResource>), String> {
        let refs: Vec<&str> = grants.iter().map(String::as_str).collect();
        let candidates = spec.candidate_lists();
        let mut last = None;
        for res_list in candidates {
            let resp =
                self.open_session_with_resources(&res_list, sandbox_tier, &refs, use_token)?;
            if resp.1.get("result").is_some() {
                return Ok((resp, res_list));
            }
            last = Some((resp, res_list));
        }
        last.ok_or_else(|| "no resource candidates available for session.open".to_string())
    }

    fn open_session_with_resources(
        &mut self,
        resources: &[SessionResource],
        sandbox_tier: Option<&str>,
        grants: &[&str],
        use_token: bool,
    ) -> Result<(u16, Value), String> {
        let mut params = Map::new();
        params.insert("protocol_version".to_string(), json!("1.0.0"));
        let res_json: Vec<Value> = resources
            .iter()
            .map(|r| json!({ "kind": r.kind, "id": r.id }))
            .collect();
        params.insert("resources".to_string(), Value::Array(res_json));
        if let Some(tier) = sandbox_tier {
            params.insert("sandbox_tier".to_string(), json!(tier));
        }
        if !grants.is_empty() {
            params.insert("capabilities".to_string(), json!(grants));
        }
        let token = if use_token {
            self.bootstrap_token.clone()
        } else {
            None
        };
        self.rpc_call(
            "session.open",
            Value::Object(params),
            token.as_deref(),
            None,
            "2.0",
        )
    }
}

#[cfg(unix)]
fn unix_http_request(
    socket_path: &PathBuf,
    timeout: Duration,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>), String> {
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("connect unix://{}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body_bytes))
        .map_err(|e| format!("write unix://{}: {e}", socket_path.display()))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status unix://{}: {e}", socket_path.display()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status from unix socket: {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut content_type = String::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header unix://{}: {e}", socket_path.display()))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().ok();
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if kl == "content-type" {
                content_type = val.to_string();
            }
        }
    }

    if content_type.contains("text/event-stream") {
        return Ok((status, content_type, Vec::new()));
    }

    let mut out = Vec::new();
    if chunked {
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line).unwrap_or(0) == 0 {
                break;
            }
            let hex = sz_line.trim().split(';').next().unwrap_or("0");
            let sz = usize::from_str_radix(hex, 16).unwrap_or(0);
            if sz == 0 {
                break;
            }
            let mut buf = vec![0u8; sz];
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("read chunk unix://{}: {e}", socket_path.display()))?;
            out.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(len) = content_length {
        out.resize(len, 0);
        reader
            .read_exact(&mut out)
            .map_err(|e| format!("read body unix://{}: {e}", socket_path.display()))?;
    } else {
        let _ = reader.read_to_end(&mut out);
    }

    Ok((status, content_type, out))
}

#[cfg(unix)]
fn check_local_manifest_perms(endpoint: &str, manifest_path: Option<&PathBuf>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let target = if let Some(p) = manifest_path {
        Some(p.clone())
    } else {
        endpoint.strip_prefix("unix://").map(PathBuf::from)
    };
    let Some(path) = target else {
        return false;
    };
    let file_ok = fs::metadata(&path)
        .map(|m| (m.permissions().mode() & 0o077) == 0)
        .unwrap_or(false);
    let dir_ok = path
        .parent()
        .and_then(|p| fs::metadata(p).ok())
        .map(|m| (m.permissions().mode() & 0o077) == 0)
        .unwrap_or(false);
    file_ok && dir_ok
}

#[cfg(not(unix))]
fn check_local_manifest_perms(_endpoint: &str, _manifest_path: Option<&PathBuf>) -> bool {
    false
}

/// Run pure-AXP 1.0.0 live probes against `opts.endpoint` and emit a schema-valid `audit-report.json`.
pub fn run_live_probes(opts: &TestOptions) -> Result<Value, String> {
    let self_audit: Option<SelfAuditTrace> = match &opts.self_audit_path {
        Some(p) => {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("read self-audit {}: {e}", p.display()))?;
            Some(
                serde_json::from_str(&text)
                    .map_err(|e| format!("parse self-audit {}: {e}", p.display()))?,
            )
        }
        None => None,
    };

    // Fail-closed trust policy loading: an explicitly supplied unreadable, missing, or malformed
    // trust policy MUST terminate assessment immediately and NEVER silently downgrade auth.
    let loaded_policy: Option<crate::trust::TrustPolicy> = match opts.trust_policy_path.as_deref() {
        Some(p) => Some(crate::trust::load_trust_policy(p)?),
        None => None,
    };
    let loaded_fixture_plan: Option<crate::fixture_plan::BehaviouralFixturePlan> =
        match opts.fixture_plan_path.as_deref() {
            Some(p) => Some(crate::fixture_plan::BehaviouralFixturePlan::load(p)?),
            None => None,
        };

    let mut client = AxpClient::new(&opts.endpoint, opts.token.as_deref(), opts.timeout_secs)?;
    let mut tickets: Vec<Value> = Vec::new();
    let mut inline_base64_violations: u64 = 0;

    // 1. L0 Discovery (GET /)
    let (disc_status, disc_bytes) = client.get_bytes("/", &[])?;
    let disc_json: Option<Value> = serde_json::from_slice(&disc_bytes).ok();
    let l0_discovery_ok = disc_status == 200
        && disc_json
            .as_ref()
            .map(|v| {
                v.get("protocol_version").and_then(Value::as_str) == Some("1.0.0")
                    || v.get("supported_versions")
                        .and_then(Value::as_array)
                        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("1.0.0")))
            })
            .unwrap_or(false);
    if !l0_discovery_ok {
        tickets.push(make_ticket(
            "discovery",
            "high",
            "GET /",
            "HTTP 200 DiscoveryDocument advertising 1.0.0",
            &format!("HTTP {disc_status}"),
            None,
        ));
    }

    let local_manifest_ok = check_local_manifest_perms(&opts.endpoint, opts.manifest_path.as_ref());

    // Prefer strongest sandbox tier first (kernel-lsm before dev-none).
    let advertised_tiers: Vec<String> = disc_json
        .as_ref()
        .and_then(|d| {
            d.get("sandbox_tiers")
                .or_else(|| d.get("supported_sandbox_tiers"))
                .and_then(Value::as_array)
        })
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut tier_candidates: Vec<Option<String>> = Vec::new();
    for preferred in ["kernel-lsm", "os", "standard", "strict"] {
        if advertised_tiers.iter().any(|t| t == preferred) {
            tier_candidates.push(Some(preferred.to_string()));
        }
    }
    for t in &advertised_tiers {
        let opt = Some(t.clone());
        if !tier_candidates.contains(&opt) {
            tier_candidates.push(opt);
        }
    }
    for fallback in [
        Some("kernel-lsm".to_string()),
        None,
        Some("dev-none".to_string()),
    ] {
        if !tier_candidates.contains(&fallback) {
            tier_candidates.push(fallback);
        }
    }

    // 2. Auth Rejection + Generic AXP Resource-Negotiated Session Open
    let resource_candidates = opts.resources.candidate_lists();
    let unauth_rejected = if opts.token.is_some() {
        let first_tier = tier_candidates.first().and_then(Option::as_deref);
        let first_res = resource_candidates
            .first()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (st, body) = client.open_session_with_resources(first_res, first_tier, &[], false)?;
        Some(st == 401 || st == 403 || body.get("error").is_some())
    } else {
        // Without a token, every session of this run is opened without one. That shows nothing
        // about a server that has one.
        None
    };

    let mut primary_grants: Vec<&str> = opts.grants.iter().map(String::as_str).collect();
    if let Some(ref plan) = loaded_fixture_plan {
        for g in &plan.allowed_grants {
            if !primary_grants.contains(&g.as_str()) {
                primary_grants.push(g.as_str());
            }
        }
    }
    // Under AXP 1.0, sending a non-empty `capabilities` list narrows the session strictly to
    // those grants. When the caller did not request explicit grants, omit `capabilities` first
    // so discovery sees the server's default advertised capability set instead of 0/0 tools.
    let grant_sets: Vec<Vec<&str>> = if primary_grants.is_empty() {
        vec![vec![], vec!["artifact.read(*)"]]
    } else {
        if !primary_grants.contains(&"artifact.read(*)") {
            primary_grants.push("artifact.read(*)");
        }
        vec![primary_grants, vec![], vec!["artifact.read(*)"]]
    };

    let mut open_result: Option<Value> = None;
    let mut chosen_tier: Option<String> = None;
    let mut chosen_resources: Vec<SessionResource> = Vec::new();
    let mut last_err = String::new();
    'outer: for res_list in &resource_candidates {
        for tier in &tier_candidates {
            for grants in &grant_sets {
                let (st, body) =
                    client.open_session_with_resources(res_list, tier.as_deref(), grants, true)?;
                if let Some(res) = body.get("result").cloned() {
                    chosen_tier = tier.clone();
                    chosen_resources = res_list.clone();
                    open_result = Some(res);
                    break 'outer;
                }
                last_err = format!("HTTP {st}: {body}");
            }
        }
    }
    let open_result = open_result.ok_or_else(|| format!("session.open failed: {last_err}"))?;

    let session_id = open_result
        .get("session_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "session.open missing result.session_id".to_string())?
        .to_string();
    let cap_token = open_result
        .get("cap_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "session.open missing result.cap_token".to_string())?
        .to_string();

    let granted_tier = open_result
        .get("granted_tier")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| chosen_tier.clone());

    let enforced_by = server_enforced_by(&open_result, granted_tier.as_deref());

    let lifecycle_durable = open_result
        .get("lifecycle")
        .and_then(|l| l.get("durable"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut profiles: Vec<String> = Vec::new();
    if let Some(p_obj) = open_result.get("profiles").and_then(Value::as_object) {
        for k in p_obj.keys() {
            profiles.push(k.clone());
        }
    } else if let Some(p_arr) = open_result.get("profiles").and_then(Value::as_array) {
        for v in p_arr {
            if let Some(s) = v.as_str() {
                profiles.push(s.to_string());
            }
        }
    }
    profiles.sort();
    let has_core = profiles.iter().any(|p| p == "axp.core");
    let has_execution = profiles.iter().any(|p| p == "axp.execution");
    let has_state = profiles.iter().any(|p| p == "axp.state");
    let has_artifact = profiles.iter().any(|p| p == "axp.artifact");

    // 3. Tool Discovery & Schema Quality (axp.index, axp.describe, axp.describe_batch)
    // Authoritative AXP 1.0 schemas require `session_id` and `cap_token` in params.
    let (_, idx_body) = client.rpc_call(
        "axp.index",
        json!({ "session_id": session_id, "cap_token": cap_token }),
        Some(&cap_token),
        Some(&session_id),
        "2.0",
    )?;
    inline_base64_violations += count_inline_base64(&idx_body);
    let cap_entries: Vec<Value> = idx_body
        .get("result")
        .and_then(|r| {
            r.get("entries")
                .or_else(|| r.get("capabilities"))
                .or_else(|| r.get("tools"))
                .and_then(Value::as_array)
        })
        .cloned()
        .unwrap_or_default();

    let total_caps = cap_entries.len();
    let mut described_count = 0usize;
    let mut strict_schema_count = 0usize;
    let mut annotated_count = 0usize;
    let mut good_desc_count = 0usize;
    let mut has_dry_run_cap = false;
    let mut has_revision_cap = false;
    let mut has_idempotency_cap = false;
    let mut has_gui_cap = false;
    let mut has_media_cap = false;
    let mut has_mutations = false;
    let mut has_undo_cap = false;
    let mut admin_approval_leaked = false;
    let mut cap_names: Vec<String> = Vec::new();
    let mut read_only_probe_caps: Vec<String> = Vec::new();
    let mut dry_run_probe_caps: Vec<String> = Vec::new();
    let mut strict_schema_probe_cap: Option<String> = None;
    let mut tool_calls_by_capability: BTreeMap<String, u64> = BTreeMap::new();

    for entry in &cap_entries {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        cap_names.push(name.to_string());
        let nl = name.to_ascii_lowercase();
        if nl.contains(".approve") || nl.contains(".admin.") {
            admin_approval_leaked = true;
        }
        if nl.contains("ui.")
            || nl.contains("view.")
            || nl.contains("perceive.")
            || nl.contains("observe")
        {
            has_gui_cap = true;
        }
        if nl.contains("screenshot")
            || nl.contains("capture")
            || nl.contains("render")
            || nl.contains("audio")
            || nl.contains("video")
        {
            has_media_cap = true;
        }
        if nl.contains("undo") || nl.contains("redo") {
            has_undo_cap = true;
        }
        if let Some(desc) = entry
            .get("description")
            .or_else(|| entry.get("desc"))
            .and_then(Value::as_str)
            && (10..=120).contains(&desc.len())
            && !desc.contains('\n')
        {
            good_desc_count += 1;
        }

        let (_, desc_body) = client.rpc_call(
            "axp.describe",
            json!({ "session_id": session_id, "cap_token": cap_token, "name": name }),
            Some(&cap_token),
            Some(&session_id),
            "2.0",
        )?;
        inline_base64_violations += count_inline_base64(&desc_body);
        if let Some(res) = desc_body.get("result") {
            described_count += 1;
            let schema = res.get("input_schema").or_else(|| res.get("schema"));
            if let Some(s) = schema {
                if s.get("additionalProperties") == Some(&json!(false)) {
                    strict_schema_count += 1;
                    // Section A: strict-schema probe may ONLY dispatch on a capability whose
                    // authoritative contract declares read_only == true.
                    let is_ro_here = res["annotations"]["read_only"].as_bool() == Some(true);
                    if strict_schema_probe_cap.is_none() && is_ro_here {
                        strict_schema_probe_cap = Some(name.to_string());
                    }
                }
                if let Some(props) = s.get("properties").and_then(Value::as_object) {
                    if props.contains_key("dry_run") {
                        has_dry_run_cap = true;
                    }
                    if props.contains_key("expected_revision") {
                        has_revision_cap = true;
                    }
                    if props.contains_key("idempotency_key") {
                        has_idempotency_cap = true;
                    }
                }
            }
            let req_fields: Vec<&str> = schema
                .and_then(|s| s.get("required"))
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let supports_dry_run = schema
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object)
                .is_some_and(|p| p.contains_key("dry_run"));
            if let Some(ann) = res.get("annotations").and_then(Value::as_object) {
                if ann.contains_key("read_only")
                    || ann.contains_key("destructive")
                    || ann.contains_key("idempotent")
                    || ann.contains_key("requires_approval")
                {
                    annotated_count += 1;
                }
                let is_ro = ann.get("read_only") == Some(&json!(true));
                if is_ro && req_fields.is_empty() && read_only_probe_caps.len() < 3 {
                    read_only_probe_caps.push(name.to_string());
                }
                if ann.get("read_only") == Some(&json!(false))
                    || ann.get("destructive") == Some(&json!(true))
                {
                    has_mutations = true;
                    if supports_dry_run
                        && req_fields.iter().all(|r| *r == "dry_run")
                        && dry_run_probe_caps.len() < 3
                    {
                        dry_run_probe_caps.push(name.to_string());
                    }
                }
            } else {
                has_mutations = true;
            }
        }
    }

    // Live batch probe: axp.describe_batch
    let describe_batch_ok = if !cap_names.is_empty() {
        let sample: Vec<&str> = cap_names.iter().take(2).map(String::as_str).collect();
        let (_, batch_body) = client.rpc_call(
            "axp.describe_batch",
            json!({ "session_id": session_id, "cap_token": cap_token, "names": sample }),
            Some(&cap_token),
            Some(&session_id),
            "2.0",
        )?;
        batch_body.get("result").is_some()
    } else {
        false
    };

    // 4. Live State, Presence & SSE Subscribe Probes
    let mut state_uris: Vec<String> = Vec::new();
    let mut state_reads_ok = 0usize;
    let mut state_bounded = true;
    let mut state_revisions_present = false;
    let mut presence_ok = false;
    let mut state_read_batch_ok = false;
    let mut sse_subscribe_ok = false;
    let mut ui_tree_degenerate = false;

    if has_state {
        let (_, list_body) = client.rpc_call(
            "state.list",
            json!({ "session_id": session_id, "cap_token": cap_token }),
            Some(&cap_token),
            Some(&session_id),
            "2.0",
        )?;
        inline_base64_violations += count_inline_base64(&list_body);
        if let Some(arr) = list_body.get("result").and_then(|r| {
            r.get("entries")
                .or_else(|| r.get("resources"))
                .or_else(|| r.get("uris"))
                .and_then(Value::as_array)
        }) {
            for item in arr {
                if let Some(u) = item
                    .as_str()
                    .or_else(|| item.get("uri").and_then(Value::as_str))
                {
                    state_uris.push(u.to_string());
                }
            }
        }

        let mut probe_uris: Vec<&str> = state_uris.iter().take(10).map(String::as_str).collect();
        if state_uris.iter().any(|u| u == "state://host/presence")
            && !probe_uris.contains(&"state://host/presence")
        {
            probe_uris.push("state://host/presence");
        }
        for uri in probe_uris {
            let (_, rbody) = client.rpc_call(
                "state.read",
                json!({ "session_id": session_id, "cap_token": cap_token, "uri": uri }),
                Some(&cap_token),
                Some(&session_id),
                "2.0",
            )?;
            inline_base64_violations += count_inline_base64(&rbody);
            if let Some(res) = rbody.get("result") {
                state_reads_ok += 1;
                if res.get("revision").and_then(Value::as_u64).is_some() {
                    state_revisions_present = true;
                }
                let byte_len = serde_json::to_vec(res).map(|v| v.len()).unwrap_or(0);
                if byte_len > 65_536 {
                    state_bounded = false;
                }
                if uri == "state://host/presence" {
                    let val = res.get("value").unwrap_or(res);
                    presence_ok = val.get("actor").and_then(Value::as_str).is_some()
                        && val.get("busy").and_then(Value::as_bool).is_some();
                }
                if uri.contains("/ui") {
                    let val = res.get("value").unwrap_or(res);
                    let (total_boxes, nonzero_boxes, all_identical_fixed) =
                        inspect_ui_tree_bounds(val);
                    if total_boxes > 0 && nonzero_boxes == 0 {
                        ui_tree_degenerate = true;
                        tickets.push(make_ticket(
                            "ui_tree",
                            "blocking",
                            &format!("state.read {uri}"),
                            "non-zero measured bounding boxes",
                            &format!("all {total_boxes} UI bounding boxes are zero-area"),
                            None,
                        ));
                    } else if all_identical_fixed {
                        ui_tree_degenerate = true;
                        tickets.push(make_ticket(
                            "ui_tree",
                            "blocking",
                            &format!("state.read {uri}"),
                            "distinct measured element bounding boxes",
                            &format!(
                                "all {total_boxes} UI controls report identical fixed bounding box"
                            ),
                            None,
                        ));
                    }
                }
            }
        }

        if !state_uris.is_empty() {
            let sample: Vec<&str> = state_uris.iter().take(2).map(String::as_str).collect();
            let (_, batch_body) = client.rpc_call(
                "state.read_batch",
                json!({ "session_id": session_id, "cap_token": cap_token, "uris": sample }),
                Some(&cap_token),
                Some(&session_id),
                "2.0",
            )?;
            state_read_batch_ok = batch_body.get("result").is_some();
        }

        // Probe POST /state/subscribe for SSE content-type.
        let auth_hdr = format!("Bearer {cap_token}");
        let hdrs = [
            ("authorization", auth_hdr.as_str()),
            ("x-axp-session-id", session_id.as_str()),
            ("content-type", "application/json"),
        ];
        if let Ok((st, ct, _)) = client.request_raw("POST", "/state/subscribe", &hdrs, Some(b"{}"))
        {
            sse_subscribe_ok = st == 200 && ct.contains("text/event-stream");
        }
    }

    // 4b. Live Read-Only & Dry-Run Invariance Probes via AXP 1.0 `job.start` (ANAS-06, ANAS-07).
    // Never award points on failed, skipped, or unsupported RPCs.
    let mut read_only_probe = if read_only_probe_caps.is_empty() {
        ProbeOutcome::NotApplicable
    } else {
        ProbeOutcome::Unverified
    };
    let mut dry_run_probe = if dry_run_probe_caps.is_empty() {
        ProbeOutcome::NotApplicable
    } else {
        ProbeOutcome::Unverified
    };
    let mut read_only_executed = 0usize;
    let mut dry_run_executed = 0usize;
    let mut live_verified_caps: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    // Section A1: Centralized dispatch authorization.
    // Inventory-only discovery (`loaded_fixture_plan.is_none()`) MUST NEVER dispatch application
    // capability `job.start` calls (neither `read_only`, nor `dry_run`, nor `strict_schema`).
    // Only capabilities explicitly authorized by an assessor-owned `--fixture-plan` may execute.
    let authorized_plan_caps: std::collections::BTreeSet<String> = loaded_fixture_plan
        .as_ref()
        .map(|plan| {
            let mut set = std::collections::BTreeSet::new();
            for c in &plan.authorized_probe_caps {
                set.insert(c.clone());
            }
            if let Some(ref f) = plan.long_running {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.sse_resume {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.idempotency {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.human_control {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.approval {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.revision_conflict {
                set.insert(f.capability.clone());
            }
            if let Some(ref f) = plan.undo {
                set.insert(f.mutate_capability.clone());
                set.insert(f.undo_capability.clone());
            }
            if let Some(ref f) = plan.opaque_handle {
                set.insert(f.act_capability.clone());
                set.insert(f.replace_view_capability.clone());
            }
            set
        })
        .unwrap_or_default();
    let dispatch_authorized = loaded_fixture_plan.is_some();

    if dispatch_authorized && has_state && has_execution && !state_uris.is_empty() {
        let rev_sample: Vec<&str> = state_uris.iter().take(5).map(String::as_str).collect();
        for cap in read_only_probe_caps
            .iter()
            .filter(|c| authorized_plan_caps.contains(c.as_str()))
        {
            let before = read_state_snapshots(&mut client, &rev_sample, &cap_token, &session_id);
            let outcome = run_capability_to_terminal(
                &mut client,
                &session_id,
                &cap_token,
                cap,
                json!({}),
                false,
            );
            let job_body = match outcome {
                TerminalJobOutcome::Exited(body) => body,
                TerminalJobOutcome::NonTerminal(st) => {
                    tickets.push(make_ticket(
                        "execution",
                        "high",
                        &format!("job.start + job.status {cap}"),
                        "terminal job status `exited`",
                        &format!("job remained non-terminal (`{st}`)"),
                        None,
                    ));
                    continue;
                }
                TerminalJobOutcome::Failed(_) | TerminalJobOutcome::RpcError { .. } => {
                    continue;
                }
            };
            read_only_executed += 1;
            let mut artifact_ok = true;
            if has_artifact && let Some((art_id, media_type)) = extract_artifact_ref(&job_body) {
                let auth_hdr = format!("Bearer {cap_token}");
                let get_hdrs = [
                    ("authorization", auth_hdr.as_str()),
                    ("x-axp-session-id", session_id.as_str()),
                ];
                if let Ok((200, bytes)) =
                    client.get_bytes(&format!("/artifacts/{art_id}"), &get_hdrs)
                    && let Err(reason) = validate_artifact_content(&media_type, &bytes)
                {
                    artifact_ok = false;
                    tickets.push(make_ticket(
                        "artifact",
                        "blocking",
                        &format!("GET /artifacts/{art_id} from {cap}"),
                        &format!("non-degenerate {media_type} content"),
                        reason,
                        Some(&art_id),
                    ));
                }
            }
            let after = read_state_snapshots(&mut client, &rev_sample, &cap_token, &session_id);
            if snapshots_advanced(&before, &after) {
                read_only_probe = ProbeOutcome::Fail;
                tickets.push(make_ticket(
                    "semantics",
                    "high",
                    &format!("job.start {cap} (read_only: true)"),
                    "state:// revisions and values unchanged",
                    "state:// revision or content changed after read-only capability",
                    None,
                ));
            } else if artifact_ok {
                live_verified_caps.insert(cap.clone());
            }
        }
        if read_only_probe != ProbeOutcome::Fail && read_only_executed > 0 {
            read_only_probe = ProbeOutcome::Pass;
        }

        for cap in dry_run_probe_caps
            .iter()
            .filter(|c| authorized_plan_caps.contains(c.as_str()))
        {
            let before = read_state_snapshots(&mut client, &rev_sample, &cap_token, &session_id);
            let outcome = run_capability_to_terminal(
                &mut client,
                &session_id,
                &cap_token,
                cap,
                json!({ "dry_run": true }),
                true,
            );
            match outcome {
                TerminalJobOutcome::Exited(_) => {}
                TerminalJobOutcome::NonTerminal(st) => {
                    tickets.push(make_ticket(
                        "execution",
                        "high",
                        &format!("job.start + job.status {cap} (dry_run: true)"),
                        "terminal job status `exited`",
                        &format!("dry_run job remained non-terminal (`{st}`)"),
                        None,
                    ));
                    continue;
                }
                TerminalJobOutcome::Failed(_) | TerminalJobOutcome::RpcError { .. } => {
                    continue;
                }
            }
            dry_run_executed += 1;
            let after = read_state_snapshots(&mut client, &rev_sample, &cap_token, &session_id);
            if snapshots_advanced(&before, &after) {
                dry_run_probe = ProbeOutcome::Fail;
                tickets.push(make_ticket(
                    "semantics",
                    "high",
                    &format!("job.start {cap} with dry_run: true"),
                    "state:// revisions and values unchanged on dry_run",
                    "state:// revision or content changed during dry_run",
                    None,
                ));
            }
        }
        if dry_run_probe != ProbeOutcome::Fail && dry_run_executed > 0 {
            dry_run_probe = ProbeOutcome::Pass;
        }
    }

    // 4b-bis. Safe Assessor-Owned Behavioural Probes (Sections A, B, C, D).
    // Default discovery NEVER dispatches unsolicited effectful capabilities by name, substring,
    // suffix, or `cap_names.first()`. Probes only run when explicitly authorized in `--fixture-plan`.
    let mut behav = crate::fixture_plan::BehaviouralProbeResults::default_for_surfaces(
        has_execution,
        has_mutations,
        has_gui_cap,
        presence_ok,
        !cap_names.is_empty(),
    );
    if has_execution && let Some(ref plan) = loaded_fixture_plan {
        let discovered_set: std::collections::BTreeSet<String> =
            cap_names.iter().cloned().collect();
        let mut obs_client_opt =
            AxpClient::new(&opts.endpoint, opts.token.as_deref(), opts.timeout_secs).ok();
        let grant_refs: Vec<&str> = opts.grants.iter().map(String::as_str).collect();
        let obs_session = obs_client_opt.as_mut().and_then(|oc| {
            oc.open_session_with_resources(
                &chosen_resources,
                chosen_tier.as_deref(),
                &grant_refs,
                true,
            )
            .ok()
            .and_then(|(_, b)| {
                Some((
                    b["result"]["session_id"].as_str()?.to_string(),
                    b["result"]["cap_token"].as_str()?.to_string(),
                ))
            })
        });
        let (obs_sid_ref, obs_tok_ref) = match obs_session.as_ref() {
            Some((s, t)) => (Some(s.as_str()), Some(t.as_str())),
            None => (None, None),
        };
        crate::fixture_plan::run_authorized_behavioural_probes(
            &mut client,
            obs_client_opt.as_mut(),
            &opts.endpoint,
            &session_id,
            &cap_token,
            obs_sid_ref,
            obs_tok_ref,
            &discovered_set,
            plan,
            &mut behav,
        );
        if behav.control_calls == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "performance",
                "high",
                "d5.nonblocking_control_calls",
                "all 3 control calls <= 250ms with killed worker",
                &behav.control_detail,
                None,
            ));
        }
        if behav.sse_resume == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "execution",
                "high",
                "d5.resumable_job_attach",
                "ordered SSE resume + Last-Event-ID precedence",
                &behav.sse_resume_detail,
                None,
            ));
        }
        if behav.idempotency == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "execution",
                "high",
                "d5.timeouts_and_idempotency",
                "1 committed effect across seq+concurrent replay and payload conflict",
                &behav.idempotency_detail,
                None,
            ));
        }
        if behav.human_priority == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "co_driving",
                "high",
                "d8.human_priority_handoff",
                "explicit ownership conflict/pause/queue and unchanged target",
                &behav.human_priority_detail,
                None,
            ));
        }
        if behav.approval == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "co_driving",
                "high",
                "d8.approval_staging_and_respond",
                "awaiting_approval with approval_id+summary, no early effect, stale reuse rejected",
                &behav.approval_detail,
                None,
            ));
        }
        if behav.opaque_handle == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "co_driving",
                "high",
                "d8.opaque_element_handles",
                "stale handle rejected after view replacement",
                &behav.opaque_handle_detail,
                None,
            ));
        }
        if behav.revision_conflict == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "durability",
                "high",
                "d7.atomic_writes_and_conflicts",
                "stale expected_revision rejected with no partial write",
                &behav.revision_conflict_detail,
                None,
            ));
        }
        if behav.undo == ProbeOutcome::Fail {
            tickets.push(make_ticket(
                "durability",
                "high",
                "d7.reversible_mutations",
                "A -> B != A -> A semantic restoration with unaffected control",
                &behav.undo_detail,
                None,
            ));
        }
        for diag in &behav.cleanup_diagnostics {
            if diag.attempted && (!diag.succeeded || diag.error.is_some()) {
                tickets.push(make_ticket(
                    "fixture_cleanup",
                    "blocking",
                    "verify authorized fixture cleanup restores baseline state",
                    "cleanup exits cleanly and restores pre-probe baseline",
                    diag.error
                        .as_deref()
                        .unwrap_or("fixture cleanup did not succeed"),
                    None,
                ));
            }
        }
    }

    // 4c. Active Cross-Session State & Artifact Coherence Probe (HI-7):
    // 1) Open an independent second AXP session and compare BOTH revisions AND full JSON values.
    // 2) Mutate via artifact PUT in session 1 and verify independent session 2 reads bit-exact bytes.
    let mut cross_session_coherence = if has_state && !state_uris.is_empty() {
        ProbeOutcome::Unverified
    } else {
        ProbeOutcome::NotApplicable
    };
    if has_state && !state_uris.is_empty() {
        let rev_sample: Vec<&str> = state_uris.iter().take(5).map(String::as_str).collect();
        let snap_s1 = read_state_snapshots(&mut client, &rev_sample, &cap_token, &session_id);
        let mut s2_grants: Vec<&str> = opts.grants.iter().map(String::as_str).collect();
        if has_artifact && !s2_grants.contains(&"artifact.read(*)") {
            s2_grants.push("artifact.read(*)");
        }
        if !snap_s1.is_empty()
            && let Ok((_, s2_body)) = client.open_session_with_resources(
                &chosen_resources,
                chosen_tier.as_deref(),
                &s2_grants,
                true,
            )
            && let (Some(s2_id), Some(s2_tok)) = (
                s2_body
                    .get("result")
                    .and_then(|r| r.get("session_id"))
                    .and_then(Value::as_str),
                s2_body
                    .get("result")
                    .and_then(|r| r.get("cap_token"))
                    .and_then(Value::as_str),
            )
        {
            let snap_s2 = read_state_snapshots(&mut client, &rev_sample, s2_tok, s2_id);
            let mut coherent = true;
            if snap_s2 != snap_s1 {
                coherent = false;
                tickets.push(make_ticket(
                    "state_coherence",
                    "blocking",
                    "compare state.read revisions and values across two independent AXP sessions",
                    "identical state:// revisions and JSON content across sessions",
                    "session 2 observed divergent state revision or content",
                    None,
                ));
            }
            if has_artifact {
                let coh_bytes =
                    format!("axp-assess-hi7-coherence-{session_id}-{s2_id}").into_bytes();
                let expected_sha = hex_sha256(&coh_bytes);
                let s1_auth = format!("Bearer {cap_token}");
                let s1_hdrs = [
                    ("authorization", s1_auth.as_str()),
                    ("x-axp-session-id", session_id.as_str()),
                    ("content-type", "application/octet-stream"),
                ];
                if let Ok((put_st, put_text)) = client.put_bytes("/artifacts", &s1_hdrs, &coh_bytes)
                    && (put_st == 200 || put_st == 201)
                    && let Ok(meta) = serde_json::from_str::<Value>(&put_text)
                    && let Some(art_id) = meta
                        .get("id")
                        .or_else(|| meta.get("artifact_id"))
                        .and_then(Value::as_str)
                    && art_id == expected_sha
                {
                    let s2_auth = format!("Bearer {s2_tok}");
                    let s2_hdrs = [
                        ("authorization", s2_auth.as_str()),
                        ("x-axp-session-id", s2_id),
                    ];
                    match client.get_bytes(&format!("/artifacts/{art_id}"), &s2_hdrs) {
                        Ok((200, s2_bytes)) if s2_bytes == coh_bytes => {}
                        _ => {
                            coherent = false;
                            tickets.push(make_ticket(
                                "state_coherence",
                                "blocking",
                                &format!("PUT /artifacts in {session_id} -> GET /artifacts/{art_id} in {s2_id}"),
                                "independent session 2 retrieves bit-exact artifact bytes",
                                "session 2 failed to read or matched different bytes for session 1 artifact",
                                Some(art_id),
                            ));
                        }
                    }
                }
            }
            cross_session_coherence = if coherent {
                ProbeOutcome::Pass
            } else {
                ProbeOutcome::Fail
            };
        }
    }

    // 5. Artifact Upload, Digest, Byte-Range & Grant Enforcement Probes
    let mut digest_verified = false;
    let mut byte_range_verified = false;
    let mut artifact_grant_enforced = false;
    let mut restricted_reads = String::from("no distinct restricted session");

    if has_artifact {
        // Open a dedicated session with explicit `artifact.read(*)` grant for authorized
        // artifact upload/read/range verification so least-privilege servers that omit
        // `artifact.read(*)` from default_capabilities pass both HI-5 and D9.
        let mut art_owned_session: Option<(String, String)> = None;
        if let Ok((_, art_body)) = client.open_session_with_resources(
            &chosen_resources,
            chosen_tier.as_deref(),
            &["artifact.read(*)"],
            true,
        ) && let (Some(a_sid), Some(a_tok)) = (
            art_body
                .get("result")
                .and_then(|r| r.get("session_id"))
                .and_then(Value::as_str),
            art_body
                .get("result")
                .and_then(|r| r.get("cap_token"))
                .and_then(Value::as_str),
        ) {
            art_owned_session = Some((a_sid.to_string(), a_tok.to_string()));
        }
        let (art_sid, art_tok) = art_owned_session
            .as_ref()
            .map(|(s, t)| (s.as_str(), t.as_str()))
            .unwrap_or((session_id.as_str(), cap_token.as_str()));

        let mut payload = [0u8; 64];
        getrandom::fill(&mut payload).map_err(|e| format!("artifact challenge randomness: {e}"))?;
        let probe_bytes = payload.as_slice();
        let expected_sha = hex_sha256(probe_bytes);
        let auth_hdr = format!("Bearer {art_tok}");
        let hdrs = [
            ("authorization", auth_hdr.as_str()),
            ("x-axp-session-id", art_sid),
            ("content-type", "application/octet-stream"),
        ];
        if let Ok((put_st, put_text)) = client.put_bytes("/artifacts", &hdrs, probe_bytes)
            && (put_st == 200 || put_st == 201)
            && let Ok(meta) = serde_json::from_str::<Value>(&put_text)
        {
            let art_id = meta
                .get("id")
                .or_else(|| meta.get("artifact_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if art_id == expected_sha {
                let get_hdrs = [
                    ("authorization", auth_hdr.as_str()),
                    ("x-axp-session-id", art_sid),
                ];
                if let Ok((g_st, g_bytes)) =
                    client.get_bytes(&format!("/artifacts/{art_id}"), &get_hdrs)
                {
                    digest_verified = g_st == 200 && g_bytes == probe_bytes;
                }
                let range_hdrs = [
                    ("authorization", auth_hdr.as_str()),
                    ("x-axp-session-id", art_sid),
                    ("range", "bytes=0-15"),
                ];
                let oob_hdrs = [
                    ("authorization", auth_hdr.as_str()),
                    ("x-axp-session-id", art_sid),
                    ("range", "bytes=9999-10000"),
                ];
                if let (Ok((r_st, r_bytes)), Ok((oob_st, _))) = (
                    client.get_bytes(&format!("/artifacts/{art_id}"), &range_hdrs),
                    client.get_bytes(&format!("/artifacts/{art_id}"), &oob_hdrs),
                ) {
                    byte_range_verified =
                        r_st == 206 && r_bytes == probe_bytes[..16] && oob_st == 416;
                }
                if let Ok((_, no_grant_body)) = client.open_session_with_resources(
                    &chosen_resources,
                    chosen_tier.as_deref(),
                    &[],
                    true,
                ) && let (Some(ng_sid), Some(ng_tok)) = (
                    no_grant_body
                        .get("result")
                        .and_then(|r| r.get("session_id"))
                        .and_then(Value::as_str),
                    no_grant_body
                        .get("result")
                        .and_then(|r| r.get("cap_token"))
                        .and_then(Value::as_str),
                ) {
                    let ng_auth = format!("Bearer {ng_tok}");
                    let ng_hdrs = [
                        ("authorization", ng_auth.as_str()),
                        ("x-axp-session-id", ng_sid),
                    ];
                    let range = [ng_hdrs[0], ng_hdrs[1], ("range", "bytes=0-15")];
                    if ng_sid != art_sid
                        && ng_tok != art_tok
                        && !ng_sid.is_empty()
                        && !ng_tok.is_empty()
                        && let (Ok((full, body)), Ok((part, chunk))) = (
                            client.get_bytes(&format!("/artifacts/{art_id}"), &ng_hdrs),
                            client.get_bytes(&format!("/artifacts/{art_id}"), &range),
                        )
                    {
                        let leaked = [&body, &chunk]
                            .iter()
                            .any(|bytes| bytes.windows(16).any(|w| w == &probe_bytes[..16]));
                        restricted_reads =
                            format!("restricted GET={full}, range={part}, payload leaked={leaked}");
                        artifact_grant_enforced = digest_verified
                            && !leaked
                            && matches!(full, 401 | 403)
                            && matches!(part, 401 | 403);
                    }
                    let _ = client.rpc_call(
                        "session.close",
                        json!({ "session_id": ng_sid, "cap_token": ng_tok }),
                        Some(ng_tok),
                        Some(ng_sid),
                        "2.0",
                    );
                }
            }
        }
        if let Some((a_sid, a_tok)) = art_owned_session {
            let _ = client.rpc_call(
                "session.close",
                json!({ "session_id": a_sid, "cap_token": a_tok }),
                Some(&a_tok),
                Some(&a_sid),
                "2.0",
            );
        }
    }

    // 6. Security Validation Probes
    let (bad_ver_st, bad_ver_body) = client.rpc_call(
        "axp.index",
        json!({ "session_id": session_id, "cap_token": cap_token }),
        Some(&cap_token),
        Some(&session_id),
        "1.0",
    )?;
    let bad_jsonrpc_rejected = bad_ver_st >= 400 || bad_ver_body.get("error").is_some();
    let mut strict_schema_probe = if !has_execution || strict_schema_probe_cap.is_none() {
        ProbeOutcome::NotApplicable
    } else {
        ProbeOutcome::Unverified
    };
    if dispatch_authorized
        && has_execution
        && let Some(ref probe_cap) = strict_schema_probe_cap
        && authorized_plan_caps.contains(probe_cap.as_str())
        && let Ok((_, strict_body)) = client.rpc_call(
            "job.start",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "kind": "capability",
                "name": probe_cap,
                "params": { "__axp_assess_unexpected_field__": true },
                "wait_ms": 2000,
            }),
            Some(&cap_token),
            Some(&session_id),
            "2.0",
        )
    {
        if is_invalid_params_rejection(&strict_body) {
            strict_schema_probe = ProbeOutcome::Pass;
        } else if job_start_succeeded(&strict_body) {
            strict_schema_probe = ProbeOutcome::Fail;
            tickets.push(make_ticket(
                "security",
                "high",
                &format!(
                    "job.start {probe_cap} with unknown field __axp_assess_unexpected_field__"
                ),
                "invalid_params (-32602) rejection under additionalProperties: false",
                "server accepted unknown input property",
                None,
            ));
        } else {
            // Method-not-found (-32601), unauthorized (-32002), or transport failure:
            // remains Unverified so broken/unexecuted probes never earn points.
            strict_schema_probe = ProbeOutcome::Unverified;
        }
    }

    let (bad_tok_st, bad_tok_body) = client.rpc_call(
        "axp.index",
        json!({ "session_id": session_id, "cap_token": "invalid-cap-token-0000" }),
        Some("invalid-cap-token-0000"),
        Some(&session_id),
        "2.0",
    )?;
    let bad_token_rejected =
        bad_tok_st == 401 || bad_tok_st == 403 || bad_tok_body.get("error").is_some();

    let _ = client.rpc_call(
        "session.close",
        json!({ "session_id": session_id, "cap_token": cap_token }),
        Some(&cap_token),
        Some(&session_id),
        "2.0",
    );

    // 7. Merge optional 2-session Self-Audit evidence
    let sa = self_audit.as_ref();
    let _self_audit_retry_count = sa.map(|s| s.retry_count).unwrap_or(0);
    let _self_audit_schema_errors = sa.map(|s| s.schema_errors).unwrap_or(0);

    let stub_count_opt = sa.and_then(|s| s.stub_count);
    let stub_count = stub_count_opt.unwrap_or(0);
    let all_caps_described = total_caps > 0 && described_count == total_caps;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Derive Verified Execution Coverage strictly from independently observed live executions
    // plus assessor-generated `ScenarioEvidence` (`--scenario-evidence`).
    // Self-reported `SelfAuditTrace.execution_traces` NEVER earn independent HI-6 credit.
    let cap_set: std::collections::BTreeSet<&str> = cap_names.iter().map(String::as_str).collect();
    let mut verified_exec_caps: std::collections::BTreeSet<String> = live_verified_caps.clone();
    let mut unknown_exercised = 0usize;
    let mut trace_supplied = false;
    let mut scenario_mutation_coherence_verified = false;
    let mut readonly_counterfactual_verified = false;
    let mut derived_evidence_class = crate::evidence::EvidenceClass::IntegrationMock;
    let mut all_required_manifest_pins_present = false;
    let mut scenario_crypto_verified = false;
    if let Some(ref sc_path) = opts.scenario_evidence_path {
        let raw = fs::read_to_string(sc_path)
            .map_err(|e| format!("read scenario evidence '{}': {e}", sc_path.display()))?;
        let sc_ev: crate::scenarios::ScenarioEvidence = serde_json::from_str(&raw)
            .map_err(|e| format!("parse scenario evidence '{}': {e}", sc_path.display()))?;
        trace_supplied = true;
        let expected_rubric = crate::trust::rubric_digest_sha256();
        let mut binding_errors = Vec::new();
        if sc_ev.candidate_commit_sha.as_deref() != Some(opts.commit_sha.as_str()) {
            binding_errors.push(format!(
                "candidate_commit_sha={:?} != {}",
                sc_ev.candidate_commit_sha, opts.commit_sha
            ));
        }
        if sc_ev.rubric_digest != expected_rubric {
            binding_errors.push(format!(
                "rubric_digest='{}' != '{expected_rubric}'",
                sc_ev.rubric_digest
            ));
        }
        if sc_ev.assessment_run_id.trim().is_empty() {
            binding_errors.push("missing assessment_run_id".to_string());
        } else if let Some(ref exp_run) = opts.expected_run_id
            && &sc_ev.assessment_run_id != exp_run
        {
            binding_errors.push(format!(
                "assessment_run_id='{}' != '{exp_run}'",
                sc_ev.assessment_run_id
            ));
        }
        if !sc_ev.scenario_suite_sha256.starts_with("sha256:") {
            binding_errors.push("missing scenario_suite_sha256".to_string());
        } else if let Some(ref exp_suite) = opts.expected_scenario_suite_sha256
            && &sc_ev.scenario_suite_sha256 != exp_suite
        {
            binding_errors.push(format!(
                "scenario_suite_sha256='{}' != '{exp_suite}'",
                sc_ev.scenario_suite_sha256
            ));
        }
        if sc_ev.negotiated_resources != chosen_resources {
            binding_errors.push(format!(
                "negotiated_resources={:?} != {:?}",
                sc_ev.negotiated_resources, chosen_resources
            ));
        }
        if sc_ev.exploratory {
            binding_errors.push(
                "exploratory scenario evidence cannot earn verified HI-6/HI-7 credit".to_string(),
            );
        }
        if sc_ev.observer_session_id == sc_ev.primary_session_id {
            binding_errors
                .push("observer_session_id must be distinct from primary_session_id".to_string());
        }
        // Section C (Zero self-derived expected values): Under a trust policy (verified mode),
        // missing assessor-controlled pins MUST NOT silently fall back to reading values out of `sc_ev`.
        all_required_manifest_pins_present = opts.expected_run_id.is_some()
            && opts.expected_scenario_suite_sha256.is_some()
            && (opts.expected_executable_sha256.is_some() || sc_ev.deployment_identity.is_some());
        if loaded_policy.is_some() {
            if opts.expected_run_id.is_none() {
                binding_errors
                    .push("missing assessor-pinned expected_run_id under trust policy".to_string());
            }
            if opts.expected_scenario_suite_sha256.is_none() {
                binding_errors.push(
                    "missing assessor-pinned expected_scenario_suite_sha256 under trust policy"
                        .to_string(),
                );
            }
            if opts.expected_executable_sha256.is_none() && sc_ev.deployment_identity.is_none() {
                binding_errors.push(
                    "missing assessor-pinned expected_executable_sha256 or deployment_identity under trust policy"
                        .to_string(),
                );
            }
        }
        let manifest = crate::scenarios::AssessmentManifest {
            schema_version: "1.0".to_string(),
            candidate_app: opts.app.clone(),
            candidate_commit_sha: opts.commit_sha.clone(),
            executable_sha256: opts.expected_executable_sha256.clone(),
            assessment_run_id: opts.expected_run_id.clone().unwrap_or_default(),
            protocol_version: "1.0.0".to_string(),
            negotiated_profiles: vec![
                "axp.core".to_string(),
                "axp.execution".to_string(),
                "axp.state".to_string(),
                "axp.artifact".to_string(),
            ],
            standard_version: "1.0.0".to_string(),
            rubric_digest: expected_rubric.clone(),
            negotiated_resources: chosen_resources.clone(),
            grants: opts.grants.clone(),
            fixture_plan_digest: None,
            scenario_suite_sha256: opts
                .expected_scenario_suite_sha256
                .clone()
                .unwrap_or_default(),
            fixture_digest: opts.expected_fixture_digest.clone(),
            exploratory: false,
        };
        for err in
            crate::scenarios::verify_scenario_evidence_against_manifest(&sc_ev, &manifest, None)
        {
            // When not under a trust policy (local development), skip empty-pin mismatches
            // for optional CLI pins, while still enforcing all present pins + duplicate recomputation.
            let is_optional_local_empty_pin = loaded_policy.is_none()
                && ((opts.expected_run_id.is_none() && err.contains("assessment_run_id"))
                    || (opts.expected_scenario_suite_sha256.is_none()
                        && err.contains("scenario_suite_sha256")));
            if !is_optional_local_empty_pin && !binding_errors.contains(&err) {
                binding_errors.push(err);
            }
        }
        let seeded_transition = opts
            .expected_run_id
            .as_deref()
            .is_some_and(|run| crate::scenarios::verifies_seeded_transition(&sc_ev, run));
        if opts
            .expected_run_id
            .as_deref()
            .is_some_and(|run| run.starts_with("cf-") && run.len() == 67)
            && !seeded_transition
        {
            binding_errors
                .push("ANAS-19.01: pinned fresh challenge observations do not match".into());
        }
        let binding_ok = binding_errors.is_empty();
        let auth_ok = if let Some(ref pol) = loaded_policy {
            let mut unsigned = sc_ev.clone();
            unsigned.auth = None;
            let payload = serde_json::to_vec(&unsigned).unwrap_or_default();
            match sc_ev.auth.as_ref() {
                Some(a) => {
                    let ok = crate::trust::verify_evidence_auth(&payload, a, pol, now_unix).is_ok();
                    // Signed evidence about another commit or run says nothing about this one.
                    scenario_crypto_verified = ok && binding_ok;
                    ok
                }
                None => false,
            }
        } else {
            true
        };
        // Amendment 3: Derive EvidenceClass strictly from validated provenance; reject promotions.
        let claimed_ev_class = sc_ev
            .evidence_class_claimed
            .as_deref()
            .and_then(|s| serde_json::from_value::<crate::evidence::EvidenceClass>(json!(s)).ok());
        let prov_ctx = crate::evidence::ProvenanceContext {
            runner_identity: sc_ev.runner_identity.clone(),
            launch_context: sc_ev.launch_context.clone(),
            deployment_identity: sc_ev.deployment_identity.clone(),
            executable_sha256: sc_ev.executable_sha256.clone(),
            fixture_owned_by_assessor: opts
                .expected_fixture_digest
                .as_deref()
                .is_some_and(|d| !d.is_empty()),
            has_independent_challenge: binding_ok
                && scenario_crypto_verified
                && opts.expected_executable_sha256.is_some()
                && seeded_transition,
            has_cryptographic_trust: scenario_crypto_verified,
        };
        let derived_ec = crate::evidence::derive_evidence_class(&prov_ctx, claimed_ev_class);
        derived_evidence_class = derived_ec.derived;
        if !derived_ec.integrity_errors.is_empty() {
            tickets.push(make_ticket(
                "evidence_integrity",
                "blocking",
                "verify derived EvidenceClass matches claimed evidence_class",
                "evidence_class derived from provenance must not be promoted by applicant JSON",
                &derived_ec.integrity_errors.join("; "),
                None,
            ));
        } else if (sc_ev.launch_context.is_some()
            || sc_ev.runner_identity.is_some()
            || loaded_policy.is_some())
            && !derived_ec.eligible_for_production_credit
        {
            tickets.push(make_ticket(
                "evidence_integrity",
                "blocking",
                "ANAS-19.08 production path",
                "production execution provenance",
                "scenario lacks eligible production provenance",
                None,
            ));
        } else if !auth_ok {
            tickets.push(make_ticket(
                "self_audit",
                "blocking",
                "verify cryptographic authentication on --scenario-evidence",
                "valid Ed25519 signature from trust-policy signer",
                "scenario evidence is unsigned or failed trust policy verification",
                None,
            ));
        } else if !binding_ok {
            tickets.push(make_ticket(
                "self_audit",
                "blocking",
                "verify candidate/rubric/run/suite/resource/fixture bindings on --scenario-evidence",
                "all required ScenarioEvidence bindings present and matching",
                &format!(
                    "scenario evidence binding mismatch: {}",
                    binding_errors.join("; ")
                ),
                None,
            ));
        } else if sc_ev.reused_job_ids_detected.is_empty() {
            let independent_observer = !sc_ev.primary_session_id.trim().is_empty()
                && !sc_ev.observer_session_id.trim().is_empty()
                && sc_ev.primary_session_id != sc_ev.observer_session_id;
            let mut any_integrity_contradiction = false;
            for obs in &sc_ev.observations {
                if !cap_set.contains(obs.capability.as_str()) {
                    unknown_exercised += 1;
                    continue;
                }
                // Amendment 1 & 2: Single Evidence Eligibility Authority recomputes step verdict
                // strictly from raw observations (NEVER trusting `obs.passed`, `postcondition_verified`,
                // or `unaffected_checked > 0` alone).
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
                let unaf_tuples: Vec<(String, bool)> = obs
                    .unaffected_observations
                    .iter()
                    .map(|u| (u.uri.clone(), u.preserved))
                    .collect();
                let control_step = crate::scenarios::is_proven_control_step(&sc_ev, obs);
                let raw_in = crate::evidence::RawStepCheckInput {
                    terminal_status: &obs.terminal_status,
                    job_id: obs.job_id.as_deref().unwrap_or(""),
                    contract_read_only: obs.contract_read_only,
                    dry_run: obs.dry_run,
                    expect_denied: obs.expect_denied,
                    predicate_results: &pred_tuples,
                    unaffected_results: &unaf_tuples,
                    claimed_passed: obs.passed && !control_step,
                    claimed_postcondition_verified: obs.postcondition_verified && !control_step,
                    claimed_independent_mutation_verified: obs.independent_mutation_verified,
                    distinct_observer: independent_observer,
                };
                let recomputed = crate::evidence::recompute_step_verdict(&raw_in);
                if !recomputed.integrity_errors.is_empty() {
                    any_integrity_contradiction = true;
                    tickets.push(make_ticket(
                        "evidence_integrity",
                        "blocking",
                        &format!("recompute step '{}' from raw observations", obs.step_id),
                        "submitted step claims must match recomputed raw observations",
                        &recomputed.integrity_errors.join("; "),
                        None,
                    ));
                    continue;
                }
                if recomputed.awards_functional_credit {
                    verified_exec_caps.insert(obs.capability.clone());
                    if recomputed.awards_mutation_credit {
                        scenario_mutation_coherence_verified = true;
                    }
                }
            }
            if !any_integrity_contradiction {
                readonly_counterfactual_verified =
                    crate::scenarios::evaluate_readonly_counterfactual(&sc_ev);
            }
        } else {
            tickets.push(make_ticket(
                "self_audit",
                "blocking",
                "inspect scenario_evidence for reused job_ids across distinct steps",
                "every scenario step has a distinct job_id",
                &format!(
                    "reused job_ids detected: {:?}",
                    sc_ev.reused_job_ids_detected
                ),
                None,
            ));
        }
    }
    if sa.and_then(|s| s.execution_traces.as_ref()).is_some()
        && opts.scenario_evidence_path.is_none()
    {
        tickets.push(make_ticket(
            "self_audit",
            "medium",
            "self_audit.execution_traces supplied without independent --scenario-evidence",
            "independently observed live or scenario execution evidence",
            "self-reported postcondition_verified booleans cannot earn independent HI-6 execution credit",
            None,
        ));
    }
    // Section A & B: Load and independently recompute ExternalAssessmentEvidence when supplied.
    // Self-audit booleans and aggregate counters NEVER independently earn points or invariant credit.
    let mut ext_meta: Option<crate::external_evidence::BlindAgentMetadata> = None;
    let ext_verdict = if let Some(ref ext_path) = opts.external_evidence_path {
        let raw = fs::read_to_string(ext_path)
            .map_err(|e| format!("read external evidence {}: {e}", ext_path.display()))?;
        let ev: crate::external_evidence::ExternalAssessmentEvidence =
            serde_json::from_str(&raw)
                .map_err(|e| format!("parse external evidence {}: {e}", ext_path.display()))?;
        ext_meta = ev.blind_agent_metadata.clone();
        let expected_rubric = crate::trust::rubric_digest_sha256();
        let verdict = crate::external_evidence::evaluate_external_evidence(
            &ev,
            &opts.commit_sha,
            &expected_rubric,
            opts.expected_run_id.as_deref(),
            opts.expected_executable_sha256.as_deref(),
            loaded_policy.as_ref(),
            now_unix,
        );
        for err in &verdict.binding_errors {
            tickets.push(make_ticket(
                "evidence_integrity",
                "blocking",
                "validate external assessment evidence manifest bindings and trust policy",
                "matching candidate commit, rubric digest, runner identity, and trust signature",
                err,
                None,
            ));
        }
        for c in &verdict.contradictions {
            tickets.push(make_ticket(
                "evidence_integrity",
                "blocking",
                "recompute external assessment evidence from raw observations",
                "submitted claims agree with raw observations",
                c,
                None,
            ));
        }
        Some(verdict)
    } else {
        None
    };

    let (
        scenarios_run,
        scenarios_passed,
        total_jobs,
        failed_jobs,
        ext_retry_count,
        ext_schema_errors,
        _friction_budgets_ok,
    ) = if let Some(ref ev) = ext_verdict {
        let f = &ev.recomputed_friction;
        (
            f.unique_scenarios_run,
            f.unique_scenarios_passed,
            f.total_jobs,
            f.failed_jobs,
            f.retry_count,
            f.schema_errors,
            f.friction_budgets_ok,
        )
    } else {
        (0, 0, 0, 0, 0, 0, false)
    };
    let retry_count = ext_retry_count;
    let schema_errors = ext_schema_errors;
    let ext_outcome = |check_id: &str| -> &'static str {
        ext_verdict
            .as_ref()
            .map(|v| v.outcome(check_id).as_str())
            .unwrap_or("unverified")
    };

    let exercised_in_index = if trace_supplied || !verified_exec_caps.is_empty() {
        Some(verified_exec_caps.len())
    } else {
        None
    };
    let effective_stub_count = stub_count_opt.or(
        if trace_supplied
            && total_caps > 0
            && verified_exec_caps.len() == total_caps
            && unknown_exercised == 0
        {
            Some(0)
        } else {
            None
        },
    );
    let mut no_stubs_verified = evaluate_no_stubs_verified(
        effective_stub_count,
        scenarios_run,
        scenarios_passed,
        described_count,
        total_caps,
        exercised_in_index,
        unknown_exercised,
    );
    if trace_supplied && (verified_exec_caps.len() < total_caps || unknown_exercised > 0) {
        no_stubs_verified = false;
        tickets.push(make_ticket(
            "self_audit",
            "blocking",
            "compare execution_traces (status=exited, postcondition_verified=true) against live axp.index",
            &format!("all {total_caps} advertised capabilities verified with 0 unknown names"),
            &format!(
                "verified_exec={}/{total_caps}, unknown_exercised={unknown_exercised}",
                verified_exec_caps.len()
            ),
            None,
        ));
    }
    if sa.and_then(|s| s.exercised_capabilities.as_ref()).is_some() && !trace_supplied {
        tickets.push(make_ticket(
            "self_audit",
            "high",
            "self-audit supplied legacy exercised_capabilities without execution_traces",
            "structured execution_traces with job_id, status=exited, postcondition_verified=true",
            "bare capability name list is insufficient for HI-6",
            None,
        ));
    }
    let external_harness_used = sa.and_then(|s| s.external_harness_used).unwrap_or(false);
    let ui_tree_measured =
        !ui_tree_degenerate && sa.and_then(|s| s.ui_tree_measured).unwrap_or(false);
    let capture_redacted_before_crop = sa
        .and_then(|s| s.capture_redacted_before_crop)
        .unwrap_or(false);
    let perception_checks_passed = sa.and_then(|s| s.perception_checks_passed);
    // Amendment 8: Never allow self-audit `stream_resume_verified` OR-fallback to rescue a failed/absent live probe.
    let stream_resume_verified = sse_subscribe_ok;
    let stream_checkpoint_verified = sa.and_then(|s| s.stream_checkpoint_verified);
    // HI-7 MUST NOT trust self-reported `self_audit.coherence_trace.recovery_verified` booleans.
    // Independent coherence requires either live cross-session coherence (active artifact round-trip
    // + dual-session state comparison) OR an independent ScenarioEvidence mutating observation
    // across two distinct sessions (`observer_session_id != primary_session_id`).
    if sa.and_then(|s| s.coherence_trace.as_ref()).is_some()
        && !scenario_mutation_coherence_verified
        && cross_session_coherence != ProbeOutcome::Pass
    {
        tickets.push(make_ticket(
            "state_coherence",
            "medium",
            "self_audit.coherence_trace supplied without independent live or scenario mutation proof",
            "independently observed cross-session mutation and recovery evidence",
            "self-reported coherence_trace.recovery_verified cannot establish independent HI-7 coherence",
            None,
        ));
    }
    // Amendment 5: Evaluate HI-7 via central authority without any `!has_gui_cap` bypass.
    let (unified_state_status, unified_state_reason) = crate::evidence::evaluate_hi7_coherence(
        has_mutations,
        cross_session_coherence == ProbeOutcome::Pass,
        cross_session_coherence == ProbeOutcome::Fail,
        scenario_mutation_coherence_verified,
        readonly_counterfactual_verified,
    );
    let unified_state_verified = unified_state_status == "pass";
    let job_lifecycle_verified = sa.and_then(|s| s.job_lifecycle_verified).unwrap_or(false);
    let job_attach_verified = sa.and_then(|s| s.job_attach_verified).unwrap_or(false);
    let idempotency_verified = sa.and_then(|s| s.idempotency_verified).unwrap_or(false);
    let durable_restart_verified = sa.and_then(|s| s.durable_restart_verified).unwrap_or(false);
    let undo_verified = sa.and_then(|s| s.undo_verified).unwrap_or(false);
    let co_driving_verified = sa.and_then(|s| s.co_driving_verified).unwrap_or(false);
    let os_sandboxed = enforced_by == "os";

    let app_surfaces = json!({
        "gui": has_gui_cap,
        "media": has_media_cap || has_artifact,
        "streams": has_state || has_execution,
        "mutations": has_mutations,
        "human_codriving": presence_ok,
    });

    let median_ms = percentile(&client.latencies_ms, 50.0);
    let p95_ms = percentile(&client.latencies_ms, 95.0);
    tool_calls_by_capability.insert("axp.index".to_string(), 1);
    tool_calls_by_capability.insert("axp.describe".to_string(), described_count as u64);

    // 8. Honest Check Evaluation against embedded rubric.json (ZERO rubber-stamping!)
    let rubric: Value =
        serde_json::from_str(RUBRIC_JSON).map_err(|e| format!("rubric.json: {e}"))?;
    let mut check_outcomes: BTreeMap<&'static str, (&'static str, String)> = BTreeMap::new();

    // D1
    check_outcomes.insert(
        "d1.l0_discovery_document",
        (
            if l0_discovery_ok { "pass" } else { "fail" },
            format!("GET / HTTP {disc_status}"),
        ),
    );
    check_outcomes.insert(
        "d1.local_endpoint_manifest",
        (
            if local_manifest_ok { "pass" } else { "fail" },
            if local_manifest_ok {
                "0700 dir / 0600 local endpoint permissions verified".into()
            } else {
                "local endpoint 0700/0600 permissions not verified (use unix:// or --manifest)"
                    .into()
            },
        ),
    );
    check_outcomes.insert(
        "d1.session_open_profiles",
        (
            if has_core { "pass" } else { "fail" },
            format!("profiles: {}", profiles.join(", ")),
        ),
    );
    check_outcomes.insert(
        "d1.lazy_index_and_describe",
        (
            if all_caps_described { "pass" } else { "fail" },
            format!("{described_count}/{total_caps} capabilities described"),
        ),
    );
    let d1_blind_status = ext_outcome("d1.blind_discovery_success");
    check_outcomes.insert(
        "d1.blind_discovery_success",
        (
            d1_blind_status,
            format!(
                "external_evidence={d1_blind_status} ({scenarios_passed}/{scenarios_run} unique blind scenarios); self_audit_claim={:?}",
                sa.map(|s| (s.scenarios_passed, s.scenarios_run))
            ),
        ),
    );

    // D2
    check_outcomes.insert(
        "d2.typed_capability_schemas",
        (
            if all_caps_described && strict_schema_count == total_caps {
                "pass"
            } else {
                "fail"
            },
            format!("{strict_schema_count}/{total_caps} strict additionalProperties:false schemas"),
        ),
    );
    check_outcomes.insert(
        "d2.capability_annotations",
        (
            if all_caps_described && annotated_count == total_caps {
                "pass"
            } else {
                "fail"
            },
            format!("{annotated_count}/{total_caps} annotated capabilities"),
        ),
    );
    let d2_no_stubs_status = if read_only_probe == ProbeOutcome::Fail || unknown_exercised > 0 {
        "fail"
    } else if read_only_probe == ProbeOutcome::Unverified {
        "unverified"
    } else if no_stubs_verified {
        "pass"
    } else if sa.is_none() {
        "unverified"
    } else {
        "fail"
    };
    check_outcomes.insert(
        "d2.no_noop_stubs",
        (
            d2_no_stubs_status,
            if d2_no_stubs_status == "pass" {
                format!(
                    "0 stubs verified across all {total_caps} advertised capabilities; read_only_probe={read_only_probe:?} (executed={read_only_executed})"
                )
            } else if read_only_probe == ProbeOutcome::Fail {
                "read_only capability mutated state:// revision or content".into()
            } else if read_only_probe == ProbeOutcome::Unverified {
                format!(
                    "read_only invariance probe unverified (0/{} read_only caps reached terminal exited status via job.start)",
                    read_only_probe_caps.len()
                )
            } else {
                "requires structured execution_traces covering all advertised capabilities".into()
            },
        ),
    );
    let d2_mut_status = if !has_mutations {
        "not_applicable"
    } else if dry_run_probe == ProbeOutcome::Fail
        || !has_dry_run_cap
        || !(has_revision_cap || has_idempotency_cap)
    {
        "fail"
    } else if dry_run_probe == ProbeOutcome::Unverified {
        "unverified"
    } else {
        "pass"
    };
    check_outcomes.insert(
        "d2.mutation_safety_contracts",
        (
            d2_mut_status,
            format!(
                "dry_run={has_dry_run_cap}, dry_run_probe={dry_run_probe:?} (executed={dry_run_executed}), expected_revision={has_revision_cap}, idempotency_key={has_idempotency_cap}"
            ),
        ),
    );
    let d2_sem_status = ext_outcome("d2.semantic_execution_coverage");
    check_outcomes.insert(
        "d2.semantic_execution_coverage",
        (
            d2_sem_status,
            format!(
                "external_evidence={d2_sem_status} (unique_scenarios={scenarios_passed}/{scenarios_run}); self_audit_claim={:?}",
                sa.map(|s| s.scenarios_passed)
            ),
        ),
    );

    // D3
    check_outcomes.insert(
        "d3.state_uri_addressing",
        (
            if has_state && !state_uris.is_empty() && state_reads_ok > 0 {
                "pass"
            } else {
                "fail"
            },
            format!(
                "{} state URIs listed, {state_reads_ok} read",
                state_uris.len()
            ),
        ),
    );
    check_outcomes.insert(
        "d3.monotonic_revisions",
        (
            if state_revisions_present {
                "pass"
            } else {
                "fail"
            },
            format!("numeric revisions observed={state_revisions_present}"),
        ),
    );
    check_outcomes.insert(
        "d3.resumable_state_subscribe",
        (
            if stream_resume_verified {
                "pass"
            } else {
                "fail"
            },
            format!("POST /state/subscribe SSE verified={stream_resume_verified}"),
        ),
    );
    let ext_gui_capture = ext_outcome("d6.frame_locked_masked_capture");
    let d3_ui_tree_status = if !has_gui_cap {
        "not_applicable"
    } else if ui_tree_degenerate || ext_gui_capture == "fail" {
        "fail"
    } else if ext_gui_capture == "pass" {
        "pass"
    } else {
        "unverified"
    };
    check_outcomes.insert(
        "d3.measured_ui_tree_projection",
        (
            d3_ui_tree_status,
            format!(
                "ui_tree_degenerate={ui_tree_degenerate}, external_gui_geometry={ext_gui_capture}; self_audit_claim={ui_tree_measured}"
            ),
        ),
    );
    check_outcomes.insert(
        "d3.unified_state_coherence",
        (
            unified_state_status,
            format!(
                "cross_session_coherence={cross_session_coherence:?}, scenario_mutation_coherence_verified={scenario_mutation_coherence_verified}"
            ),
        ),
    );

    // D4
    check_outcomes.insert(
        "d4.runtime_schema_introspection",
        (
            if all_caps_described && good_desc_count == total_caps {
                "pass"
            } else {
                "fail"
            },
            format!("{good_desc_count}/{total_caps} concise single-line descriptions"),
        ),
    );
    check_outcomes.insert("d4.typed_failure_diagnostics", (if bad_jsonrpc_rejected && bad_token_rejected { "pass" } else { "fail" }, format!("bad_jsonrpc_rejected={bad_jsonrpc_rejected}, bad_token_rejected={bad_token_rejected}")));
    check_outcomes.insert(
        "d4.constraint_and_unit_metadata",
        (
            if strict_schema_count > 0 {
                "pass"
            } else {
                "fail"
            },
            format!("{strict_schema_count} strict schemas"),
        ),
    );
    let d4_next_status = ext_outcome("d4.contextual_next_actions");
    check_outcomes.insert(
        "d4.contextual_next_actions",
        (
            d4_next_status,
            format!(
                "external_evidence={d4_next_status}; self_audit_claim={:?}",
                sa.map(|s| s.scenarios_passed)
            ),
        ),
    );
    let d4_zero_docs_status = ext_outcome("d4.zero_docs_onboarding");
    check_outcomes.insert(
        "d4.zero_docs_onboarding",
        (
            d4_zero_docs_status,
            format!(
                "external_evidence={d4_zero_docs_status}; self_audit_claim={:?}",
                sa.map(|s| s.scenarios_passed)
            ),
        ),
    );

    // D5
    let d5_lifecycle_status = ext_outcome("d5.job_lifecycle_contract");
    check_outcomes.insert(
        "d5.job_lifecycle_contract",
        (
            d5_lifecycle_status,
            format!(
                "external_evidence={d5_lifecycle_status}; self_audit_claim={job_lifecycle_verified}"
            ),
        ),
    );
    // Section E: Single explicit decision table — self-audit booleans NEVER upgrade Fail or Unverified to Pass.
    check_outcomes.insert(
        "d5.resumable_job_attach",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.sse_resume),
            format!(
                "sse_resume={:?} ({}); self_audit_v2={job_attach_verified}",
                behav.sse_resume, behav.sse_resume_detail
            ),
        ),
    );
    check_outcomes.insert(
        "d5.nonblocking_control_calls",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.control_calls),
            behav.control_detail.clone(),
        ),
    );
    check_outcomes.insert(
        "d5.timeouts_and_idempotency",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.idempotency),
            format!(
                "idempotency={:?} ({}); self_audit_v2={idempotency_verified}",
                behav.idempotency, behav.idempotency_detail
            ),
        ),
    );
    let d5_conc_status = ext_outcome("d5.concurrent_job_resilience");
    check_outcomes.insert(
        "d5.concurrent_job_resilience",
        (
            d5_conc_status,
            format!(
                "external_evidence={d5_conc_status}; self_audit_claim={job_lifecycle_verified}"
            ),
        ),
    );

    // D6
    let repo_harness_detected = opts.repo_path.as_deref().is_some_and(|r| {
        crate::conformance::audit_repo_external_harness(r).forbidden_harness_detected
    });
    let hi_3 = if external_harness_used || repo_harness_detected {
        "fail"
    } else {
        "pass"
    };
    check_outcomes.insert(
        "d6.zero_external_harness",
        (
            hi_3,
            format!(
                "external_harness_used={external_harness_used}, repo_harness_detected={repo_harness_detected}"
            ),
        ),
    );
    check_outcomes.insert("d6.artifact_offloaded_media", (if has_artifact && digest_verified && inline_base64_violations == 0 { "pass" } else { "fail" }, format!("digest_verified={digest_verified}, inline_base64_violations={inline_base64_violations}")));
    let d6_frame_status = if !has_gui_cap {
        "not_applicable"
    } else if ui_tree_degenerate {
        "fail"
    } else {
        ext_gui_capture
    };
    check_outcomes.insert(
        "d6.frame_locked_masked_capture",
        (
            d6_frame_status,
            format!(
                "external_evidence={d6_frame_status}; self_audit_claim={capture_redacted_before_crop}"
            ),
        ),
    );
    let d6_perc_status = if !has_gui_cap {
        "not_applicable"
    } else {
        ext_outcome("d6.deterministic_perception_metrics")
    };
    check_outcomes.insert(
        "d6.deterministic_perception_metrics",
        (
            d6_perc_status,
            format!(
                "external_evidence={d6_perc_status}; self_audit_claim={perception_checks_passed:?}"
            ),
        ),
    );
    let d6_checker_status = ext_outcome("d6.independent_checker_audit");
    check_outcomes.insert(
        "d6.independent_checker_audit",
        (
            d6_checker_status,
            format!(
                "external_evidence={d6_checker_status}; self_audit_claim={:?}",
                sa.map(|s| s.scenarios_passed)
            ),
        ),
    );

    // D7 (Section E: no silent self-audit or schema-only upgrades)
    check_outcomes.insert(
        "d7.reversible_mutations",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.undo),
            format!(
                "undo={:?} ({}); undo_cap={has_undo_cap}, self_audit_v2={undo_verified}",
                behav.undo, behav.undo_detail
            ),
        ),
    );
    // Section H2: Consume independently established `RecoveryEvidence` (`--recovery-evidence`)
    // instead of raw `self_audit.durable_restart_verified` booleans.
    let (recovery_outcome, recovery_artifact_ok, recovery_detail) = if let Some(ref rec_path) =
        opts.recovery_evidence_path
    {
        let raw = fs::read_to_string(rec_path)
            .map_err(|e| format!("read recovery evidence '{}': {e}", rec_path.display()))?;
        let rec: crate::supervisor::RecoveryEvidence = serde_json::from_str(&raw)
            .map_err(|e| format!("parse recovery evidence '{}': {e}", rec_path.display()))?;
        let mut rec_errs = Vec::new();
        if rec.schema_version != "1.0" {
            rec_errs.push(format!(
                "unsupported schema_version '{}'",
                rec.schema_version
            ));
        }
        if rec.candidate_commit_sha.as_deref() != Some(opts.commit_sha.as_str()) {
            rec_errs.push(format!(
                "candidate_commit_sha={:?} != {}",
                rec.candidate_commit_sha, opts.commit_sha
            ));
        }
        if let Some(ref exp_run) = opts.expected_run_id
            && rec.assessment_run_id.as_deref() != Some(exp_run.as_str())
        {
            rec_errs.push(format!(
                "assessment_run_id={:?} != '{exp_run}'",
                rec.assessment_run_id
            ));
        }
        if let Some(ref pol) = loaded_policy {
            let mut unsigned = rec.clone();
            unsigned.auth = None;
            let payload = serde_json::to_vec(&unsigned).unwrap_or_default();
            match rec.auth.as_ref() {
                Some(a) => {
                    if let Err(e) = crate::trust::verify_evidence_auth(&payload, a, pol, now_unix) {
                        rec_errs.push(format!("trust verification failed: {e}"));
                    }
                }
                None => rec_errs.push("unsigned recovery evidence under trust policy".to_string()),
            }
        }
        if !rec_errs.is_empty() {
            (
                ProbeOutcome::Fail,
                false,
                format!("recovery evidence rejected: {}", rec_errs.join("; ")),
            )
        } else if rec.passed
            && rec.mutation_verified_before_restart
            && (rec.state_persisted || rec.ephemeral_declared)
            && rec.expired_permissions_not_restored
        {
            (
                ProbeOutcome::Pass,
                rec.artifact_persisted,
                format!(
                    "verified RecoveryEvidence (child1={:?} -> child2={:?}, state_persisted={}, artifact_persisted={})",
                    rec.child1_pid, rec.child2_pid, rec.state_persisted, rec.artifact_persisted
                ),
            )
        } else {
            (
                ProbeOutcome::Fail,
                rec.artifact_persisted,
                format!(
                    "recovery probe failed: {}",
                    rec.failure_reason.as_deref().unwrap_or(&rec.detail)
                ),
            )
        }
    } else {
        (
            ProbeOutcome::Unverified,
            false,
            "no --recovery-evidence supplied (self_audit durable_restart_verified cannot upgrade D7)"
                .to_string(),
        )
    };

    check_outcomes.insert(
        "d7.durable_session_persistence",
        (
            if !lifecycle_durable {
                "fail"
            } else {
                crate::fixture_plan::resolve_behavioural_outcome(recovery_outcome)
            },
            format!(
                "lifecycle.durable={lifecycle_durable}, {recovery_detail}; self_audit_v2={durable_restart_verified}"
            ),
        ),
    );
    check_outcomes.insert(
        "d7.atomic_writes_and_conflicts",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.revision_conflict),
            format!(
                "revision_conflict={:?} ({}); expected_revision_schema={has_revision_cap}",
                behav.revision_conflict, behav.revision_conflict_detail
            ),
        ),
    );
    check_outcomes.insert(
        "d7.crash_safe_artifact_refs",
        (
            if !has_artifact || !digest_verified {
                "fail"
            } else if !lifecycle_durable {
                "unverified"
            } else if recovery_outcome == ProbeOutcome::Pass && recovery_artifact_ok {
                "pass"
            } else if recovery_outcome == ProbeOutcome::Unverified {
                "unverified"
            } else {
                "fail"
            },
            format!(
                "digest_verified={digest_verified}, recovery_artifact_ok={recovery_artifact_ok}, {recovery_detail}; self_audit_v2={durable_restart_verified}"
            ),
        ),
    );
    check_outcomes.insert(
        "d7.rollback_and_restart_audit",
        (
            if recovery_outcome == ProbeOutcome::Pass
                && (!has_mutations || behav.undo == ProbeOutcome::Pass)
            {
                "pass"
            } else if recovery_outcome == ProbeOutcome::Fail
                || (has_mutations && behav.undo == ProbeOutcome::Fail)
            {
                "fail"
            } else {
                "unverified"
            },
            format!(
                "{recovery_detail}, undo={:?}; self_audit_v2=(restart={durable_restart_verified}, undo={undo_verified})",
                behav.undo
            ),
        ),
    );

    // D8
    check_outcomes.insert(
        "d8.standard_presence_uri",
        (
            if presence_ok { "pass" } else { "fail" },
            format!("state://host/presence valid={presence_ok}"),
        ),
    );
    check_outcomes.insert(
        "d8.human_priority_handoff",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.human_priority),
            format!(
                "human_priority={:?} ({}); self_audit_v2={co_driving_verified}",
                behav.human_priority, behav.human_priority_detail
            ),
        ),
    );
    check_outcomes.insert(
        "d8.approval_staging_and_respond",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.approval),
            format!(
                "approval={:?} ({}); self_audit_v2={co_driving_verified}",
                behav.approval, behav.approval_detail
            ),
        ),
    );
    check_outcomes.insert(
        "d8.opaque_element_handles",
        (
            crate::fixture_plan::resolve_behavioural_outcome(behav.opaque_handle),
            format!(
                "opaque_handle={:?} ({}); ui_tree_measured={ui_tree_measured}",
                behav.opaque_handle, behav.opaque_handle_detail
            ),
        ),
    );
    let d8_codrive_status = if !presence_ok {
        "not_applicable"
    } else {
        ext_outcome("d8.co_driving_conflict_audit")
    };
    check_outcomes.insert(
        "d8.co_driving_conflict_audit",
        (
            d8_codrive_status,
            format!(
                "external_evidence={d8_codrive_status}; self_audit_claim={co_driving_verified}"
            ),
        ),
    );

    // D9
    check_outcomes.insert(
        "d9.transport_and_origin_auth",
        (
            match (unauth_rejected, bad_token_rejected) {
                (Some(true), true) => "pass",
                (None, true) => "unverified",
                _ => "fail",
            },
            format!(
                "unauth_rejected={}, bad_token_rejected={bad_token_rejected}",
                unauth_rejected.map_or_else(
                    || "not probed (run with --token)".to_string(),
                    |rejected| rejected.to_string()
                )
            ),
        ),
    );
    check_outcomes.insert(
        "d9.grants_and_delegation",
        (
            if artifact_grant_enforced {
                "pass"
            } else {
                "fail"
            },
            format!("ungranted artifact read denied={artifact_grant_enforced}, authorized bytes verified={digest_verified}, {restricted_reads}"),
        ),
    );
    let d9_strict_status = if !bad_jsonrpc_rejected || strict_schema_probe == ProbeOutcome::Fail {
        "fail"
    } else if strict_schema_probe == ProbeOutcome::Unverified {
        "unverified"
    } else {
        "pass"
    };
    check_outcomes.insert(
        "d9.strict_request_validation",
        (
            d9_strict_status,
            format!(
                "jsonrpc 1.0 rejected={bad_jsonrpc_rejected}, strict_schema_probe={strict_schema_probe:?}"
            ),
        ),
    );
    check_outcomes.insert(
        "d9.honest_enforced_by_and_sandbox",
        (
            if os_sandboxed { "pass" } else { "fail" },
            format!("granted_tier={granted_tier:?}, enforced_by={enforced_by}"),
        ),
    );
    check_outcomes.insert(
        "d9.mask_before_crop",
        (
            d6_frame_status,
            format!(
                "external_evidence={d6_frame_status}; self_audit_claim={capture_redacted_before_crop}"
            ),
        ),
    );
    check_outcomes.insert(
        "d9.hidden_admin_approval_tools",
        (
            if !admin_approval_leaked && (total_caps > 0 || !has_mutations) {
                "pass"
            } else {
                "fail"
            },
            format!("admin_approval_leaked={admin_approval_leaked}"),
        ),
    );

    // D10
    check_outcomes.insert(
        "d10.bounded_token_payloads",
        (
            if state_bounded { "pass" } else { "fail" },
            format!("state payloads <= 64 KiB={state_bounded}"),
        ),
    );
    check_outcomes.insert(
        "d10.byte_range_artifact_reads",
        (
            if byte_range_verified { "pass" } else { "fail" },
            format!("HTTP 206 + 416 verified={byte_range_verified}"),
        ),
    );
    check_outcomes.insert(
        "d10.operational_limits_enforced",
        (
            if state_bounded && byte_range_verified {
                "pass"
            } else {
                "fail"
            },
            "operational limits checked".into(),
        ),
    );
    check_outcomes.insert(
        "d10.batch_and_delta_efficiency",
        (
            if describe_batch_ok && (!has_state || state_uris.is_empty() || state_read_batch_ok) {
                "pass"
            } else {
                "fail"
            },
            format!("describe_batch={describe_batch_ok}, state_read_batch={state_read_batch_ok}"),
        ),
    );
    let d10_friction_status = ext_outcome("HI-8");
    check_outcomes.insert(
        "d10.friction_budgets_met",
        (
            d10_friction_status,
            format!(
                "external_evidence={d10_friction_status} (scenarios={scenarios_passed}/{scenarios_run}, schema_errors={schema_errors})"
            ),
        ),
    );

    // Score D1..D10 using exact integer half-up rounding from rubric.json.
    let assessment_context = crate::evidence::resolve_assessment_context(
        loaded_policy.is_some(),
        all_required_manifest_pins_present,
        scenario_crypto_verified,
    );
    let assurance_level_str = match assessment_context {
        crate::evidence::AssessmentContext::IndependentlyVerified => "E2",
        crate::evidence::AssessmentContext::LocalDevelopment => "E1",
    };

    // Fully N/A dimensions (`max_app == 0`) do NOT award free points to `total_score`.
    let mut dimensions_map = Map::new();
    let mut dim_scores: BTreeMap<String, u64> = BTreeMap::new();
    let mut dim_applicability: Vec<(u64, bool)> = Vec::new();
    let mut scoring_trace: Vec<crate::evidence::ScoringTraceEntry> = Vec::new();

    for dim in rubric["dimensions"]
        .as_array()
        .ok_or("rubric.json missing dimensions")?
    {
        let dim_id = dim["id"].as_str().unwrap_or("").to_string();
        let mut earned = 0u64;
        let mut max_app = 0u64;
        let mut checks_json = Vec::new();

        for chk in dim["checks"].as_array().ok_or("dimension missing checks")? {
            let cid = chk["id"].as_str().unwrap_or("");
            let layer = chk["layer"].as_str().unwrap_or("probe");
            let pts = chk["points"].as_u64().unwrap_or(0);
            let (status, notes) = check_outcomes
                .get(cid)
                .cloned()
                .unwrap_or(("fail", "not probed".to_string()));
            let pts_awarded = if status == "pass" { pts } else { 0 };
            let pts_possible = if status == "not_applicable" { 0 } else { pts };
            if status != "not_applicable" {
                max_app += pts;
                if status == "pass" {
                    earned += pts;
                }
            }
            scoring_trace.push(crate::evidence::ScoringTraceEntry {
                requirement_id: cid.to_string(),
                dimension: dim_id.clone(),
                applicability: if status == "not_applicable" {
                    "not_applicable".to_string()
                } else {
                    "applicable".to_string()
                },
                evidence_refs: vec![format!("probe:{dim_id}:{cid}")],
                evidence_class: derived_evidence_class.as_str().to_string(),
                assurance_level: assurance_level_str.to_string(),
                expected_predicate: chk["summary"].as_str().unwrap_or(cid).to_string(),
                observed_result: notes.clone(),
                recomputed_verdict: status.to_string(),
                points_earned: pts_awarded,
                points_available: pts_possible,
                withheld_reason: if status == "pass" || status == "not_applicable" {
                    None
                } else {
                    Some(notes.clone())
                },
                blocking: status == "fail",
            });
            checks_json.push(json!({
                "id": cid,
                "layer": layer,
                "status": status,
                "points_awarded": pts_awarded,
                "points_possible": pts_possible,
                "detail": notes,
            }));
        }

        let applicable = max_app > 0;
        let score = (10 * earned + (max_app / 2))
            .checked_div(max_app)
            .unwrap_or(10);
        dim_scores.insert(dim_id.clone(), score);
        dim_applicability.push((score, applicable));
        dimensions_map.insert(
            dim_id,
            json!({
                "score": score,
                "checks": checks_json,
            }),
        );
    }
    let total_score = compute_total_score_over_applicable(&dim_applicability);

    // Evaluate HI-1 & HI-2 authoritatively via central `evidence::evaluate_conformance_eligibility` (Amendment 7).
    let (raw_conf_pass, conf_tool_coverage, conf_cli_only, conf_ev_detail) =
        if let Some(ref bin_path) = opts.conformance_bin {
            match crate::conformance::run_pinned_conformance(
                bin_path,
                &opts.endpoint,
                &opts.workspace,
                &chosen_resources,
                &opts.conformance_args,
                opts.token.as_deref(),
                &opts.commit_sha,
                opts.timeout_secs,
            ) {
                Ok(ev) if ev.passed => (
                    true,
                    ev.tool_coverage.clone(),
                    false,
                    format!(
                        "executed {} sha256={} (tool_coverage={})",
                        ev.runner_binary, ev.runner_sha256, ev.tool_coverage
                    ),
                ),
                Ok(ev) => (
                    false,
                    ev.tool_coverage.clone(),
                    false,
                    format!("conformance exited {}", ev.exit_code),
                ),
                Err(e) => (
                    false,
                    "unknown".to_string(),
                    false,
                    format!("conformance runner error: {e}"),
                ),
            }
        } else if let Some(ref ev_path) = opts.conformance_evidence_path {
            match fs::read_to_string(ev_path)
                .map_err(|e| e.to_string())
                .and_then(|s| {
                    serde_json::from_str::<crate::conformance::ConformanceEvidence>(&s)
                        .map_err(|e| e.to_string())
                })
                .and_then(|ev| {
                    crate::conformance::validate_conformance_evidence(
                        &ev,
                        &opts.commit_sha,
                        loaded_policy.as_ref(),
                        now_unix,
                    )
                    .map(|()| ev)
                }) {
                Ok(ev) => (
                    true,
                    ev.tool_coverage.clone(),
                    false,
                    format!(
                        "bound conformance evidence verified (tool_coverage={})",
                        ev.tool_coverage
                    ),
                ),
                Err(e) => (
                    false,
                    "unknown".to_string(),
                    false,
                    format!("invalid conformance evidence: {e}"),
                ),
            }
        } else if opts.conformance_passed {
            (
                true,
                "cli_attestation_only".to_string(),
                true,
                "CLI attestation (--conformance-passed)".to_string(),
            )
        } else {
            (
                false,
                "unknown".to_string(),
                false,
                "conformance not passed".to_string(),
            )
        };
    let conf_elig = crate::evidence::evaluate_conformance_eligibility(
        raw_conf_pass,
        &conf_tool_coverage,
        conf_cli_only,
        loaded_policy.is_some(),
    );
    let hi_1 = conf_elig.hi_1_status;
    let hi_1_ev = format!("{conf_ev_detail}; {}", conf_elig.reason);
    let conformance_passed_authoritative = hi_1 == "pass";

    let (ci_wired_effective, ci_evidence) = if let Some(ref ci_path) = opts.ci_evidence_path {
        match fs::read_to_string(ci_path)
            .map_err(|e| e.to_string())
            .and_then(|s| {
                serde_json::from_str::<crate::conformance::CiEvidence>(&s)
                    .map_err(|e| e.to_string())
            })
            .and_then(|ev| {
                crate::conformance::validate_ci_evidence(
                    &ev,
                    &opts.commit_sha,
                    loaded_policy.as_ref(),
                    now_unix,
                )
            }) {
            Ok(()) => (
                true,
                "portable CI + branch protection evidence verified".to_string(),
            ),
            Err(e) => (false, format!("CI evidence rejected: {e}")),
        }
    } else if let Some(ref repo_root) = opts.repo_path {
        verify_ci_conformance_workflow(repo_root)
    } else {
        (
            opts.ci_wired,
            format!("ci_wired={} (CLI attestation)", opts.ci_wired),
        )
    };
    let hi_2 = if ci_wired_effective { "pass" } else { "fail" };
    let hi_4 = if !has_gui_cap {
        "not_applicable"
    } else if d3_ui_tree_status == "pass" && d6_frame_status == "pass" {
        "pass"
    } else if d3_ui_tree_status == "fail" || d6_frame_status == "fail" {
        "fail"
    } else {
        "unverified"
    };
    let hi_5 = if has_artifact
        && digest_verified
        && byte_range_verified
        && inline_base64_violations == 0
    {
        "pass"
    } else {
        "fail"
    };
    let hi_6 = if d2_no_stubs_status == "pass" {
        "pass"
    } else if d2_no_stubs_status == "unverified" {
        "unverified"
    } else {
        "fail"
    };
    let hi_7 = unified_state_status;
    let hi_8 = ext_outcome("HI-8");

    let all_invariants_pass = hi_1 == "pass"
        && hi_2 == "pass"
        && hi_3 == "pass"
        && (hi_4 == "pass" || (!has_gui_cap && hi_4 == "not_applicable"))
        && hi_5 == "pass"
        && hi_6 == "pass"
        && hi_7 == "pass"
        && hi_8 == "pass";

    let mut disqualifiers = Vec::new();
    if hi_1 != "pass" {
        disqualifiers.push("HI-1: axp-conformance not passed".to_string());
    }
    if hi_2 != "pass" {
        disqualifiers.push("HI-2: CI conformance gate not wired".to_string());
    }
    if hi_3 != "pass" {
        disqualifiers.push("HI-3: external browser/OS harness used in audit".to_string());
    }
    if hi_4 != "pass" && hi_4 != "not_applicable" {
        disqualifiers.push("HI-4: pure-AXP GUI/UI/UX audit not verified".to_string());
    }
    if hi_5 != "pass" {
        disqualifiers.push("HI-5: artifact offload / byte-range verification failed".to_string());
    }
    if hi_6 != "pass" {
        disqualifiers.push("HI-6: zero-stub live execution not verified".to_string());
    }
    if hi_7 != "pass" {
        disqualifiers.push("HI-7: unified state coherence not verified".to_string());
    }
    if hi_8 != "pass" {
        disqualifiers
            .push("HI-8: 3-scenario blind-agent self-audit required for Platinum".to_string());
    }
    if tickets.iter().any(|t| t["severity"] == "blocking") {
        disqualifiers.push("open blocking audit ticket".to_string());
    }

    // Resolve tier using the SINGLE authoritative `conformance_passed_authoritative` outcome
    // and enforce Board Policy #2 tier cap (`protocol_only_no_tools` / CLI attestation <= compatible).
    let (raw_tier, raw_platinum_eligible) = resolve_tier_from_rubric(
        &rubric,
        conformance_passed_authoritative,
        total_score,
        &dim_scores,
        all_invariants_pass && disqualifiers.is_empty(),
    );
    let tier = crate::evidence::apply_tier_cap(raw_tier, conf_elig.max_permitted_tier);
    let platinum_eligible =
        raw_platinum_eligible && conf_elig.max_permitted_tier == "platinum" && tier == "platinum";
    if raw_tier != tier {
        disqualifiers.push(format!(
            "HI-1 tier cap: {} capped to {} ({})",
            raw_tier, tier, conf_elig.reason
        ));
    }

    // Local `axp-assess test` has no cryptographic OIDC/Sigstore signature verifier yet,
    // so it MUST NOT mint `"verified"` from unverified JSON metadata.
    if sa
        .and_then(|s| s.verification_status.as_deref())
        .is_some_and(|s| s == "verified")
    {
        tickets.push(make_ticket(
            "provenance",
            "medium",
            "local axp-assess test --self-audit verification_status=verified",
            "cryptographically verified OIDC/Sigstore CI signature",
            "downgraded to self_assessed: local assessor cannot verify cryptographic provenance",
            None,
        ));
    }
    let provenance_opt = sa.and_then(|s| s.provenance.as_ref());
    let verification_status = "self_assessed".to_string();
    let mut verification_obj = json!({
        "status": verification_status,
        "evidence_class": derived_evidence_class.as_str(),
        "assessment_context": match assessment_context {
            crate::evidence::AssessmentContext::LocalDevelopment => "local_development",
            crate::evidence::AssessmentContext::IndependentlyVerified => "independently_verified",
        },
    });
    if let Some(prov) = provenance_opt {
        verification_obj["provenance"] = prov.clone();
    }

    let mut friction_obj = json!({
        "scenarios_run": scenarios_run,
        "scenarios_passed": scenarios_passed,
        "total_jobs": total_jobs,
        "failed_jobs": failed_jobs,
        "retry_count": retry_count,
        "schema_errors": schema_errors,
        "median_latency_ms": round1(median_ms),
        "p95_latency_ms": round1(p95_ms),
        "tool_calls_by_capability": tool_calls_by_capability,
    });
    if let Some(sa) = sa {
        if let Some(v) = &sa.benchmark_version {
            friction_obj["benchmark_version"] = json!(v);
        }
        if let Some(v) = &sa.model_id {
            friction_obj["model_id"] = json!(v);
        }
        if let Some(v) = &sa.model_config {
            friction_obj["model_config"] = v.clone();
        }
        if let Some(v) = &sa.fixtures_digest {
            friction_obj["fixtures_digest"] = json!(v);
        }
        if let Some(v) = sa.token_budget {
            friction_obj["token_budget"] = json!(v);
        }
        if let Some(v) = sa.time_budget_s {
            friction_obj["time_budget_s"] = json!(v);
        }
    }
    if let Some(ref ev) = ext_verdict
        && !ev.recomputed_friction.scenario_results.is_empty()
    {
        friction_obj["scenario_results"] = json!(ev.recomputed_friction.scenario_results);
        friction_obj["median_latency_ms"] = json!(round1(ev.recomputed_friction.median_latency_ms));
        friction_obj["p95_latency_ms"] = json!(round1(ev.recomputed_friction.p95_latency_ms));
        if let Some(ref meta) = ext_meta {
            if friction_obj.get("benchmark_version").is_none() {
                friction_obj["benchmark_version"] = json!(meta.benchmark_version);
            }
            if friction_obj.get("model_id").is_none() {
                friction_obj["model_id"] = json!(meta.model_id);
            }
            if friction_obj.get("model_config").is_none() {
                friction_obj["model_config"] = meta.model_config.clone();
            }
            if friction_obj.get("fixtures_digest").is_none() {
                friction_obj["fixtures_digest"] = json!(meta.fixtures_digest);
            }
            if friction_obj.get("token_budget").is_none() {
                friction_obj["token_budget"] = json!(meta.token_budget);
            }
            if friction_obj.get("time_budget_s").is_none() {
                friction_obj["time_budget_s"] = json!(meta.time_budget_s);
            }
        }
    }

    let mut report = json!({
        "schema_version": "1.0.0",
        "standard_version": "1.0.0",
        "anas": crate::anas::reference(),
        "rubric_digest": crate::trust::rubric_digest_sha256(),
        "protocol_version": "1.0.0",
        "assessed_at": now_rfc3339(),
        "app": {
            "org": opts.org,
            "name": opts.app,
            "version": opts.version,
            "commit_sha": opts.commit_sha,
            "repository": opts.repository,
            "platforms": [std::env::consts::OS],
        },
        "app_surfaces": app_surfaces,
        "verification": verification_obj,
        "conformance": {
            "passed": conformance_passed_authoritative,
            "runner_version": env!("CARGO_PKG_VERSION"),
            "profiles_tested": profiles,
            "tool_coverage": conf_tool_coverage,
        },
        "platinum_invariants": {
            "axp_conformance_pass": { "status": hi_1, "evidence": hi_1_ev },
            "ci_conformance_wired": { "status": hi_2, "evidence": ci_evidence },
            "zero_external_harness": {
                "status": hi_3,
                "evidence": format!(
                    "external_harness_used={external_harness_used}, repo_harness_detected={repo_harness_detected}"
                ),
            },
            "pure_axp_gui_ux_audit": { "status": hi_4, "evidence": format!("ui_tree_measured={ui_tree_measured}, capture_redacted_before_crop={capture_redacted_before_crop}") },
            "no_inline_base64_media": { "status": hi_5, "evidence": format!("digest_verified={digest_verified}, byte_range_verified={byte_range_verified}, inline_base64_violations={inline_base64_violations}") },
            "no_noop_stubs": {
                "status": hi_6,
                "evidence": match exercised_in_index {
                    Some(n) => format!(
                        "no_stubs_verified={no_stubs_verified}, stub_count={stub_count}, exercised={n}/{total_caps} ({:.1}%), unknown_exercised={unknown_exercised}",
                        if total_caps > 0 { (n as f64 * 100.0) / (total_caps as f64) } else { 0.0 }
                    ),
                    None => format!("no_stubs_verified={no_stubs_verified}, stub_count={stub_count}, exercised=unreported/{total_caps}"),
                },
            },
            "unified_state_coherence": { "status": hi_7, "evidence": format!("unified_state_verified={unified_state_verified}; {unified_state_reason}") },
            "blind_agent_self_audit_pass": { "status": hi_8, "evidence": format!("scenarios={scenarios_passed}/{scenarios_run}, schema_errors={schema_errors}") },
        },
        "dimensions": Value::Object(dimensions_map),
        "ui_ux_audit": {
            "status": hi_4,
            "ui_tree_measured": ui_tree_measured,
            "capture_via_artifact": has_artifact && digest_verified && inline_base64_violations == 0,
            "capture_redacted_before_crop": capture_redacted_before_crop,
            "stub_count": stub_count,
            "perception_checks_passed": perception_checks_passed,
        },
        "media_artifact_audit": {
            "status": hi_5,
            "inline_base64_violations": inline_base64_violations,
            "byte_range_verified": byte_range_verified,
            "digest_verified": digest_verified,
            "stream_resume_verified": stream_resume_verified,
            "stream_checkpoint_verified": stream_checkpoint_verified,
        },
        "security_sandbox": {
            "granted_tier": granted_tier,
            "enforced_by": enforced_by,
        },
        "blind_agent_friction": friction_obj,
        "tickets": tickets,
        "capabilities": {
            "headless_operation": has_core,
            "live_synchronization": has_state && state_reads_ok > 0,
            "self_describing": total_caps > 0 && described_count > 0,
            "human_takeover": presence_ok,
            "undo_and_recovery": has_undo_cap || undo_verified,
            "artifact_management": has_artifact && digest_verified && byte_range_verified,
            "long_running_jobs": has_execution && job_lifecycle_verified,
            "os_sandboxed": os_sandboxed,
            "durable_sessions": lifecycle_durable && durable_restart_verified,
        },
        "computed_verdict": {
            "tier": tier,
            "total_score": total_score,
            "platinum_eligible": platinum_eligible,
            "disqualifiers": disqualifiers,
            "max_permitted_tier": conf_elig.max_permitted_tier,
        },
        "scoring_trace": scoring_trace,
    });

    if let Some(vu) = sa.and_then(|s| s.valid_until.clone()) {
        report["valid_until"] = json!(vu);
    }

    if let Some(sig_cfg) = opts.report_signing.as_ref() {
        let Some(pol) = loaded_policy.as_ref() else {
            return Err(
                "report signing requires --trust-policy to verify the signer authority".to_string(),
            );
        };
        if assessment_context != crate::evidence::AssessmentContext::IndependentlyVerified {
            return Err(
                "cannot promote verification.status to 'verified': assessment_context is local_development (E1); provide --trust-policy, required manifest bindings, and cryptographically verified evidence"
                    .to_string(),
            );
        }
        if let Some(repo) = opts.repo_path.as_deref()
            && let Ok(out) = std::process::Command::new("git")
                .args(["status", "--porcelain"])
                .current_dir(repo)
                .output()
            && out.status.success()
            && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        {
            return Err(
                "cannot finalize/sign verified E2 report on a dirty working tree; commit or stash changes first (local E1 dry runs remain unrestricted)"
                    .to_string(),
            );
        }
        crate::trust::sign_report(
            &mut report,
            &sig_cfg.signing_key_hex,
            &sig_cfg.key_id,
            &sig_cfg.issuer,
            &sig_cfg.workflow,
            &sig_cfg.run_id,
            sig_cfg.valid_until.as_deref(),
        )?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        crate::trust::verify_report_trust(&report, Some(pol), now_unix)
            .map_err(|e| format!("signed report failed verifier trust policy: {e}"))?;
    }

    Ok(report)
}

/// Who enforces the sandbox, from the answer of the server alone.
///
/// The self-audit is written by the applicant, so its claim does not count.
fn server_enforced_by(open_result: &Value, granted_tier: Option<&str>) -> String {
    if let Some(reported) = open_result
        .get("enforced_by")
        .or_else(|| open_result.pointer("/sandbox/enforced_by"))
        .and_then(Value::as_str)
    {
        return reported.to_string();
    }
    let unenforced_grant = open_result
        .get("grants")
        .and_then(Value::as_array)
        .is_some_and(|grants| grants.iter().any(|g| g["enforced_by"] == "none"));
    match granted_tier {
        _ if unenforced_grant => "none",
        // Landlock and seccomp, Seatbelt, or AppContainer.
        Some("kernel-lsm" | "process-token" | "os") => "os",
        Some("dev-none" | "unknown") | None => "none",
        Some(_) => "process",
    }
    .to_string()
}

/// Resolve highest satisfied tier directly from `spec/v1.0/rubric.json`.
pub fn resolve_tier_from_rubric(
    rubric: &Value,
    conformance_passed: bool,
    total_score: u64,
    dim_scores: &BTreeMap<String, u64>,
    platinum_invariants_ok: bool,
) -> (&'static str, bool) {
    if !conformance_passed {
        return ("none", false);
    }
    let min_dim = dim_scores.values().copied().min().unwrap_or(0);
    let mut best: &'static str = "compatible";
    let mut platinum_eligible = false;

    if let Some(tiers) = rubric.get("tiers").and_then(Value::as_object) {
        for id in ["compatible", "bronze", "silver", "gold", "platinum"] {
            let Some(t) = tiers.get(id) else {
                continue;
            };
            let min_score = t.get("min_score").and_then(Value::as_u64).unwrap_or(0);
            if total_score < min_score {
                continue;
            }
            let min_all = t
                .get("min_dimension_score")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if min_dim < min_all {
                continue;
            }
            let mut floors_ok = true;
            if let Some(floors) = t.get("dimension_floors").and_then(Value::as_object) {
                for (dim_key, req_val) in floors {
                    let req = req_val.as_u64().unwrap_or(0);
                    if dim_scores.get(dim_key).copied().unwrap_or(0) < req {
                        floors_ok = false;
                        break;
                    }
                }
            }
            if !floors_ok {
                continue;
            }
            let req_platinum = t
                .get("requires_blind_agent_self_audit")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || t.get("requires_ci_conformance")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            if req_platinum && !platinum_invariants_ok {
                continue;
            }
            best = id;
            if id == "platinum" {
                platinum_eligible = true;
            }
        }
    }
    (best, platinum_eligible)
}

/// Convert a schema-valid `audit-report.json` into a schema-valid public `profile.json`.
pub fn build_profile_from_audit_report(
    report: &Value,
    tagline: &str,
    category: &str,
    license: &str,
    evidence_url: &str,
) -> Result<Value, String> {
    let tier = report["computed_verdict"]["tier"]
        .as_str()
        .ok_or("audit report missing computed_verdict.tier")?;
    let label = match tier {
        "compatible" => "AXP Compatible",
        "bronze" => "AXP Bronze",
        "silver" => "AXP Silver",
        "gold" => "AXP Native Gold",
        "platinum" => "AXP Native Platinum",
        other => return Err(format!("cannot export public profile for tier '{other}'")),
    };
    let org = report["app"]["org"].as_str().ok_or("missing app.org")?;
    let app = report["app"]["name"].as_str().ok_or("missing app.name")?;

    let mut dim_scores = Map::new();
    for k in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
        let s = report["dimensions"][k]["score"]
            .as_u64()
            .ok_or_else(|| format!("missing dimensions.{k}.score"))?;
        dim_scores.insert(k.to_string(), json!(s));
    }

    let inv = &report["platinum_invariants"];
    let invariants = json!({
        "axp_conformance_pass": inv["axp_conformance_pass"]["status"],
        "ci_conformance_wired": inv["ci_conformance_wired"]["status"],
        "zero_external_harness": inv["zero_external_harness"]["status"],
        "pure_axp_gui_ux_audit": inv["pure_axp_gui_ux_audit"]["status"],
        "no_inline_base64_media": inv["no_inline_base64_media"]["status"],
        "no_noop_stubs": inv["no_noop_stubs"]["status"],
        "unified_state_coherence": inv["unified_state_coherence"]["status"],
        "blind_agent_self_audit_pass": inv["blind_agent_self_audit_pass"]["status"],
    });

    let ver_status = report["verification"]["status"]
        .as_str()
        .unwrap_or("self_assessed");
    let app_version = report["app"]["version"].as_str().unwrap_or("0.0.0");

    let mut profile = json!({
        "schema_version": "1.0.0",
        "org": org,
        "app": app,
        "tagline": tagline,
        "category": category,
        "repository": report["app"]["repository"],
        "license": license,
        "platforms": report["app"]["platforms"],
        "app_version": app_version,
        "commit_sha": report["app"]["commit_sha"],
        "app_surfaces": report["app_surfaces"],
        "protocol_version": report["protocol_version"],
        "standard_version": report["standard_version"],
        "assessed_at": report["assessed_at"],
        "verification_status": ver_status,
        "tier": tier,
        "label": label,
        "score": report["computed_verdict"]["total_score"],
        "invariants": invariants,
        "dimensions": Value::Object(dim_scores),
        "capabilities": report["capabilities"],
        "self_audit": {
            "zero_external_harness": inv["zero_external_harness"]["status"] == "pass",
            "pure_axp_ui_ux": inv["pure_axp_gui_ux_audit"]["status"] == "pass",
            "pure_axp_media_artifacts": inv["no_inline_base64_media"]["status"] == "pass",
            "blind_agent_passed": inv["blind_agent_self_audit_pass"]["status"] == "pass",
        },
        "evidence_url": evidence_url,
        "badges": {
            "default": format!("https://badges.axp.dev/{org}/{app}.svg"),
            "score": format!("https://badges.axp.dev/{org}/{app}/score.svg"),
            "compact": format!("https://badges.axp.dev/{org}/{app}/compact.svg"),
            "seal": format!("https://badges.axp.dev/{org}/{app}/seal.svg"),
            "versioned": format!("https://badges.axp.dev/{org}/{app}/v{app_version}.svg"),
        },
    });

    if let Some(vu) = report.get("valid_until") {
        profile["valid_until"] = vu.clone();
    }
    if let Some(prov) = report["verification"].get("provenance") {
        profile["provenance"] = prov.clone();
    }
    if let Some(eb) = report["security_sandbox"].get("enforced_by") {
        profile["enforced_by"] = eb.clone();
    }

    Ok(profile)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Pass,
    Fail,
    Unverified,
    NotApplicable,
}

pub(crate) enum TerminalJobOutcome {
    Exited(Value),
    Failed(#[allow(dead_code)] String),
    NonTerminal(String),
    RpcError {
        #[allow(dead_code)]
        code: Option<i64>,
        #[allow(dead_code)]
        message: String,
    },
}

pub(crate) fn run_capability_to_terminal_pub(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    cap: &str,
    params: Value,
    dry_run: bool,
) -> TerminalJobOutcome {
    run_capability_to_terminal(client, session_id, cap_token, cap, params, dry_run)
}

pub(crate) fn read_state_snapshots_pub(
    client: &mut AxpClient,
    uris: &[&str],
    cap_token: &str,
    session_id: &str,
) -> BTreeMap<String, (u64, Value)> {
    read_state_snapshots(client, uris, cap_token, session_id)
}

/// Extract the job status discriminator from either AXP 1.0's tagged `job_status` object
/// (`{"status": "exited", "code": 0}`) or a flat string (`"exited"`).
pub(crate) fn extract_job_status_str(res: &Value) -> Option<&str> {
    res.get("status").and_then(|s| {
        s.as_str()
            .or_else(|| s.get("status").and_then(Value::as_str))
    })
}

/// Invoke an AXP 1.0 capability via `job.start` and poll `job.status` until terminal completion.
/// Only terminal `status == "exited"` counts as a completed execution.
fn run_capability_to_terminal(
    client: &mut AxpClient,
    session_id: &str,
    cap_token: &str,
    cap: &str,
    params: Value,
    dry_run: bool,
) -> TerminalJobOutcome {
    let mut req = json!({
        "session_id": session_id,
        "cap_token": cap_token,
        "kind": "capability",
        "name": cap,
        "params": params,
        "wait_ms": 2000,
    });
    if dry_run {
        req["dry_run"] = json!(true);
    }
    let Ok((_, body)) = client.rpc_call("job.start", req, Some(cap_token), Some(session_id), "2.0")
    else {
        return TerminalJobOutcome::RpcError {
            code: None,
            message: "transport error".into(),
        };
    };
    if let Some(err) = body.get("error") {
        return TerminalJobOutcome::RpcError {
            code: err.get("code").and_then(Value::as_i64),
            message: err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("rpc error")
                .to_string(),
        };
    }
    let Some(res) = body.get("result") else {
        return TerminalJobOutcome::Failed("missing result".into());
    };
    let Some(job_id) = res
        .get("job_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return TerminalJobOutcome::Failed("missing job_id".into());
    };
    let mut status = extract_job_status_str(res).unwrap_or("pending").to_string();

    if status == "exited" {
        return TerminalJobOutcome::Exited(body);
    }
    if matches!(
        status.as_str(),
        "failed" | "killed" | "interrupted" | "awaiting_approval"
    ) {
        return TerminalJobOutcome::Failed(status);
    }

    // Poll `job.status` for non-terminal `pending`/`running` jobs up to 10 bounded attempts.
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(15));
        if let Ok((_, st_body)) = client.rpc_call(
            "job.status",
            json!({
                "session_id": session_id,
                "cap_token": cap_token,
                "job_id": job_id,
            }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        ) && let Some(st_str) = st_body.get("result").and_then(extract_job_status_str)
        {
            status = st_str.to_string();
            if status == "exited" {
                return TerminalJobOutcome::Exited(st_body);
            }
            if matches!(
                status.as_str(),
                "failed" | "killed" | "interrupted" | "awaiting_approval"
            ) {
                return TerminalJobOutcome::Failed(status);
            }
        }
    }
    TerminalJobOutcome::NonTerminal(status)
}

fn job_start_succeeded(resp: &Value) -> bool {
    if resp.get("error").is_some() {
        return false;
    }
    let Some(res) = resp.get("result") else {
        return false;
    };
    let has_job_id = res
        .get("job_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let is_exited = extract_job_status_str(res) == Some("exited");
    has_job_id && is_exited
}

fn is_invalid_params_rejection(resp: &Value) -> bool {
    if let Some(err) = resp.get("error") {
        let code = err.get("code").and_then(Value::as_i64);
        // Never treat MethodNotFound (-32601) or Unauthorized (-32002) as schema enforcement.
        if matches!(code, Some(-32601 | -32002)) {
            return false;
        }
        if code == Some(-32602) {
            return true;
        }
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let data_code = err
            .get("data")
            .and_then(|d| d.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        return msg.contains("unknown")
            || msg.contains("additional")
            || msg.contains("invalid param")
            || data_code.contains("invalid_param")
            || data_code.contains("unknown_field");
    }
    false
}

fn evaluate_no_stubs_verified(
    stub_count: Option<u64>,
    scenarios_run: u64,
    scenarios_passed: u64,
    described_count: usize,
    total_caps: usize,
    exercised_in_index: Option<usize>,
    unknown_exercised: usize,
) -> bool {
    stub_count == Some(0)
        && scenarios_run >= 3
        && scenarios_passed == scenarios_run
        && total_caps > 0
        && described_count == total_caps
        && exercised_in_index == Some(total_caps)
        && unknown_exercised == 0
}

#[cfg(test)]
pub fn is_trusted_oidc_issuer(issuer: &str) -> bool {
    const TRUSTED_ISSUERS: &[&str] = &[
        "https://token.actions.githubusercontent.com",
        "https://gitlab.com",
        "https://accounts.google.com",
        "https://agent.buildkite.com",
    ];
    let normalized = issuer.trim_end_matches('/');
    TRUSTED_ISSUERS.contains(&normalized)
}

#[cfg(test)]
pub fn has_valid_provenance(prov: &Value) -> bool {
    let Some(obj) = prov.as_object() else {
        return false;
    };
    let non_empty = |k: &str| {
        obj.get(k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    };
    let is_lower_hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let sha_ok = obj
        .get("commit_sha")
        .and_then(Value::as_str)
        .is_some_and(|s| is_lower_hex(s, 40) || is_lower_hex(s, 64));
    let digest_ok = obj
        .get("signature_digest")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(|h| is_lower_hex(h, 64));
    let pk_ok = obj
        .get("public_key")
        .and_then(Value::as_str)
        .is_some_and(|h| is_lower_hex(h, 64));
    let sig_ok = obj
        .get("signature")
        .and_then(Value::as_str)
        .is_some_and(|h| is_lower_hex(h, 128));
    non_empty("issuer")
        && non_empty("workflow")
        && non_empty("run_id")
        && sha_ok
        && digest_ok
        && pk_ok
        && sig_ok
}

/// Deterministic canonical JSON payload for cryptographic provenance signing & verification.
#[cfg(test)]
pub fn canonical_report_signing_payload(report: &Value) -> Vec<u8> {
    let canonical = json!({
        "app": report["app"],
        "protocol_version": report["protocol_version"],
        "standard_version": report["standard_version"],
        "app_surfaces": report["app_surfaces"],
        "conformance": report["conformance"],
        "dimensions": report["dimensions"],
        "platinum_invariants": report["platinum_invariants"],
        "computed_verdict": report["computed_verdict"],
        "tickets": report["tickets"],
    });
    serde_json::to_vec(&canonical).unwrap_or_default()
}

#[cfg(test)]
fn decode_hex_bytes<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, hex.len()));
    }
    let mut out = [0u8; N];
    let bytes = hex.as_bytes();
    for i in 0..N {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

/// Cryptographically verify Ed25519 signature, canonical evidence digest, commit SHA binding,
/// and trusted OIDC issuer on a `verification.status == "verified"` audit report.
#[cfg(test)]
pub fn verify_provenance_signature(report: &Value, prov: &Value) -> Result<(), String> {
    if !has_valid_provenance(prov) {
        return Err("incomplete or malformed provenance fields".to_string());
    }
    let issuer = prov["issuer"].as_str().unwrap_or("");
    if !is_trusted_oidc_issuer(issuer) {
        return Err(format!("untrusted OIDC issuer `{issuer}`"));
    }
    let app_sha = report["app"]["commit_sha"].as_str().unwrap_or("");
    let prov_sha = prov["commit_sha"].as_str().unwrap_or("");
    if !app_sha.is_empty() && prov_sha != app_sha {
        return Err(format!(
            "provenance commit_sha `{prov_sha}` does not match app commit_sha `{app_sha}`"
        ));
    }
    let payload = canonical_report_signing_payload(report);
    let expected_digest = format!("sha256:{}", hex_sha256(&payload));
    let claimed_digest = prov["signature_digest"].as_str().unwrap_or("");
    if claimed_digest != expected_digest {
        return Err(format!(
            "signature_digest mismatch: claimed `{claimed_digest}`, expected `{expected_digest}`"
        ));
    }
    let pk_bytes = decode_hex_bytes::<32>(prov["public_key"].as_str().unwrap_or(""))?;
    let sig_bytes = decode_hex_bytes::<64>(prov["signature"].as_str().unwrap_or(""))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid Ed25519 public_key: {e}"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&payload, &sig)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

/// Weighted geometric mean quality score (0.0..=100.0) over applicable dimensions (SCORING.md §4).
#[allow(dead_code)]
pub fn weighted_geometric_mean(dim_scores_and_weights: &[(f64, f64)]) -> f64 {
    let total_w: f64 = dim_scores_and_weights
        .iter()
        .filter(|(_, w)| *w > 0.0)
        .map(|(_, w)| *w)
        .sum();
    if total_w <= 0.0 {
        return 0.0;
    }
    let mut log_sum = 0.0;
    for &(score_pct, w) in dim_scores_and_weights {
        if w <= 0.0 {
            continue;
        }
        let clamped = score_pct.clamp(0.0, 100.0);
        if clamped == 0.0 {
            return 0.0;
        }
        log_sum += (w / total_w) * (clamped / 100.0).ln();
    }
    (100.0 * log_sum.exp()).clamp(0.0, 100.0)
}

/// 95% Wilson lower confidence bound (0.0..=100.0%) for `passed` out of `total` trials (SCORING.md §5).
#[allow(dead_code)]
pub fn wilson_lower_bound_95(passed: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let p = (passed.min(total) as f64) / n;
    let z = 1.959963984540054;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = p + z2 / (2.0 * n);
    let margin = z * ((p * (1.0 - p) / n) + (z2 / (4.0 * n * n))).sqrt();
    (((center - margin) / denom).clamp(0.0, 1.0)) * 100.0
}

pub(crate) fn read_state_snapshots(
    client: &mut AxpClient,
    uris: &[&str],
    cap_token: &str,
    session_id: &str,
) -> BTreeMap<String, (u64, Value)> {
    let mut snaps = BTreeMap::new();
    for uri in uris {
        if let Ok((_, body)) = client.rpc_call(
            "state.read",
            json!({ "session_id": session_id, "cap_token": cap_token, "uri": uri }),
            Some(cap_token),
            Some(session_id),
            "2.0",
        ) && let Some(res) = body.get("result")
            && let Some(rev) = res.get("revision").and_then(Value::as_u64)
        {
            let val = res.get("value").cloned().unwrap_or(Value::Null);
            snaps.insert((*uri).to_string(), (rev, val));
        }
    }
    snaps
}

fn snapshots_advanced(
    before: &BTreeMap<String, (u64, Value)>,
    after: &BTreeMap<String, (u64, Value)>,
) -> bool {
    after.iter().any(|(uri, (rev_after, val_after))| {
        before.get(uri).is_some_and(|(rev_before, val_before)| {
            rev_after > rev_before || val_after != val_before
        })
    })
}

pub fn compute_total_score_over_applicable(dim_results: &[(u64, bool)]) -> u64 {
    let mut sum = 0u64;
    let mut applicable_count = 0u64;
    for &(score, applicable) in dim_results {
        if applicable {
            sum += score;
            applicable_count += 1;
        }
    }
    (10 * sum + (applicable_count / 2))
        .checked_div(applicable_count)
        .unwrap_or(0)
}

fn finite_quantizable_box(xv: f64, yv: f64, wv: f64, hv: f64) -> Option<(f64, f64, f64, f64)> {
    let quantizable = |v: f64| {
        let s = v * 100.0;
        v.is_finite() && s.is_finite() && s.abs() < 9.0e18
    };
    if quantizable(xv) && quantizable(yv) && quantizable(wv) && quantizable(hv) {
        Some((xv, yv, wv, hv))
    } else {
        None
    }
}

/// Inspect a live `state://*/ui*` JSON payload and return
/// `(total_boxes, nonzero_boxes, all_identical_fixed)` so both all-zero boxes and
/// fabricated identical fixed fallback boxes (e.g. every control at `[0,0,1280,800]`) fail `HI-4`.
pub(crate) fn inspect_ui_tree_bounds(v: &Value) -> (usize, usize, bool) {
    let mut boxes: Vec<(i64, i64, i64, i64)> = Vec::new();
    let mut nonzero = 0usize;
    fn extract_box(map: &Map<String, Value>) -> Option<(f64, f64, f64, f64)> {
        if let (Some(wv), Some(hv)) = (
            map.get("width").and_then(Value::as_f64),
            map.get("height").and_then(Value::as_f64),
        ) {
            let xv = map.get("x").and_then(Value::as_f64).unwrap_or(0.0);
            let yv = map.get("y").and_then(Value::as_f64).unwrap_or(0.0);
            if let Some(b) = finite_quantizable_box(xv, yv, wv, hv) {
                return Some(b);
            }
        }
        for key in ["bounds", "rect", "bbox"] {
            if let Some(val) = map.get(key) {
                if let Some(arr) = val.as_array()
                    && arr.len() == 4
                    && let (Some(xv), Some(yv), Some(wv), Some(hv)) = (
                        arr[0].as_f64(),
                        arr[1].as_f64(),
                        arr[2].as_f64(),
                        arr[3].as_f64(),
                    )
                    && let Some(b) = finite_quantizable_box(xv, yv, wv, hv)
                {
                    return Some(b);
                }
                if let Some(sub) = val.as_object()
                    && let (Some(wv), Some(hv)) = (
                        sub.get("width").and_then(Value::as_f64),
                        sub.get("height").and_then(Value::as_f64),
                    )
                {
                    let xv = sub.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                    let yv = sub.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                    if let Some(b) = finite_quantizable_box(xv, yv, wv, hv) {
                        return Some(b);
                    }
                }
            }
        }
        None
    }
    fn walk(v: &Value, boxes: &mut Vec<(i64, i64, i64, i64)>, nonzero: &mut usize) {
        match v {
            Value::Object(map) => {
                let has_box = if let Some((xv, yv, wv, hv)) = extract_box(map) {
                    boxes.push((
                        (xv * 100.0) as i64,
                        (yv * 100.0) as i64,
                        (wv * 100.0) as i64,
                        (hv * 100.0) as i64,
                    ));
                    if wv > 0.0 && hv > 0.0 {
                        *nonzero += 1;
                    }
                    true
                } else {
                    false
                };
                for (key, val) in map {
                    if has_box && matches!(key.as_str(), "bounds" | "rect" | "bbox") {
                        continue;
                    }
                    walk(val, boxes, nonzero);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(item, boxes, nonzero);
                }
            }
            _ => {}
        }
    }
    walk(v, &mut boxes, &mut nonzero);
    let total = boxes.len();
    let all_identical_fixed = total >= 3
        && boxes
            .first()
            .is_some_and(|first| boxes.iter().all(|b| b == first));
    (total, nonzero, all_identical_fixed)
}

/// Inspect `.github/workflows/*.{yml,yaml}` for a blocking `axp-conformance` CI step.
fn verify_ci_conformance_workflow(repo_root: &std::path::Path) -> (bool, String) {
    let wf_dir = repo_root.join(".github").join("workflows");
    let Ok(entries) = fs::read_dir(&wf_dir) else {
        return (
            false,
            format!("no workflow directory at {}", wf_dir.display()),
        );
    };
    let mut found_files = Vec::new();
    let mut warnings = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let active_lines: Vec<&str> = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let has_conformance = active_lines.iter().any(|l| l.contains("axp-conformance"));
        if !has_conformance {
            continue;
        }
        let non_blocking = active_lines
            .iter()
            .any(|l| l.replace(' ', "") == "continue-on-error:true");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workflow.yml")
            .to_string();
        if non_blocking {
            warnings.push(format!("{name} has continue-on-error: true"));
            continue;
        }
        if active_lines.iter().any(|l| l.contains("--no-tools")) {
            warnings.push(format!("{name} runs axp-conformance with --no-tools"));
        }
        found_files.push(name);
    }
    if found_files.is_empty() {
        let reason = if warnings.is_empty() {
            "no blocking axp-conformance job found in .github/workflows".to_string()
        } else {
            warnings.join("; ")
        };
        (false, reason)
    } else {
        let mut msg = format!(
            "verified blocking axp-conformance in {}",
            found_files.join(", ")
        );
        if !warnings.is_empty() {
            msg.push_str(&format!(" (warning: {})", warnings.join("; ")));
        }
        (true, msg)
    }
}

fn extract_artifact_ref(v: &Value) -> Option<(String, String)> {
    match v {
        Value::Object(map) => {
            if let (Some(id), Some(mt)) = (
                map.get("artifact_id").and_then(Value::as_str),
                map.get("media_type").and_then(Value::as_str),
            ) {
                return Some((id.to_string(), mt.to_string()));
            }
            for val in map.values() {
                if let Some(found) = extract_artifact_ref(val) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(extract_artifact_ref),
        _ => None,
    }
}

/// Reject degenerate synthetic artifacts (e.g. 1x1 stub PNGs or empty content-less PDFs) per ANAS-15.
fn validate_artifact_content(media_type: &str, bytes: &[u8]) -> Result<(), &'static str> {
    if media_type.eq_ignore_ascii_case("image/png") {
        const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
        if bytes.len() < 24 || &bytes[..8] != PNG_SIG || &bytes[12..16] != b"IHDR" {
            return Err("invalid PNG header");
        }
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if width <= 1 && height <= 1 {
            return Err("degenerate 1x1 synthetic PNG");
        }
    } else if media_type.eq_ignore_ascii_case("application/pdf") {
        if !bytes.starts_with(b"%PDF-") || !bytes.windows(5).any(|w| w == b"%%EOF") {
            return Err("invalid PDF header or trailer");
        }
        let has_content =
            bytes.windows(9).any(|w| w == b"/Contents") || bytes.windows(6).any(|w| w == b"stream");
        if !has_content {
            return Err("empty synthetic PDF stub without content stream");
        }
    }
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn count_inline_base64(v: &Value) -> u64 {
    match v {
        Value::Object(map) => {
            let mut n = 0;
            for (k, val) in map {
                let kl = k.to_ascii_lowercase();
                if let Some(s) = val.as_str() {
                    let is_data_uri = s.starts_with("data:image/")
                        || s.starts_with("data:audio/")
                        || s.starts_with("data:video/")
                        || s.starts_with("data:application/octet-stream");
                    let is_media_b64 = (kl.contains("base64")
                        || kl.ends_with("_b64")
                        || kl == "media"
                        || kl == "image"
                        || kl == "audio"
                        || kl == "video")
                        && s.len() >= 128
                        && is_likely_base64(s);
                    if is_data_uri || is_media_b64 {
                        n += 1;
                    }
                } else {
                    n += count_inline_base64(val);
                }
            }
            n
        }
        Value::Array(arr) => arr.iter().map(count_inline_base64).sum(),
        _ => 0,
    }
}

fn is_likely_base64(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_'
    })
}

fn make_ticket(
    category: &str,
    severity: &str,
    repro_step: &str,
    expected: &str,
    actual: &str,
    artifact_id: Option<&str>,
) -> Value {
    let mut obj = json!({
        "category": category,
        "severity": severity,
        "repro_step": repro_step,
        "expected": expected,
        "actual": actual,
    });
    if let Some(aid) = artifact_id {
        obj["artifact_id"] = json!(aid);
    }
    obj
}

fn percentile(vals: &[f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = ((p / 100.0) * (sorted.len().saturating_sub(1) as f64)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn inline_base64_detector_catches_data_uri_and_octet_stream_and_media_blob() {
        let v = json!({
            "image_base64": "A".repeat(200),
            "preview": "data:image/png;base64,iVBORw0KGgo=",
            "bin": "data:application/octet-stream;base64,AAAA",
            "media": "B".repeat(160),
            "ok": "short"
        });
        assert_eq!(count_inline_base64(&v), 4);
    }

    #[test]
    fn rubric_driven_tier_resolution_matches_gold_and_platinum_floors() {
        let rubric: Value = serde_json::from_str(RUBRIC_JSON).unwrap();
        let mut dims = BTreeMap::new();
        for k in ["D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"] {
            dims.insert(k.to_string(), 9u64);
        }
        assert_eq!(
            resolve_tier_from_rubric(&rubric, true, 90, &dims, true),
            ("platinum", true)
        );
        assert_eq!(
            resolve_tier_from_rubric(&rubric, true, 90, &dims, false),
            ("gold", false)
        );
        // Gold requires D6 >= 7: drop D6 to 6 and verify downgrade to silver.
        dims.insert("D6".to_string(), 6);
        assert_eq!(
            resolve_tier_from_rubric(&rubric, true, 87, &dims, false),
            ("silver", false)
        );
        assert_eq!(
            resolve_tier_from_rubric(&rubric, false, 90, &dims, true),
            ("none", false)
        );
    }

    #[test]
    fn make_ticket_has_no_extra_id_field() {
        let t = make_ticket("discovery", "high", "GET /", "200", "500", None);
        assert!(t.get("id").is_none());
        assert_eq!(t["severity"], "high");
    }

    #[test]
    fn no_stubs_verification_rejects_omitted_stub_count_and_partial_enumeration() {
        assert!(!evaluate_no_stubs_verified(None, 3, 3, 10, 10, Some(10), 0));
        assert!(!evaluate_no_stubs_verified(
            Some(1),
            3,
            3,
            10,
            10,
            Some(10),
            0
        ));
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            2,
            2,
            10,
            10,
            Some(10),
            0
        ));
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            3,
            2,
            10,
            10,
            Some(10),
            0
        ));
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            3,
            3,
            64,
            517,
            Some(517),
            0
        ));
        // Omitted or partial exercised_capabilities MUST fail HI-6.
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            3,
            3,
            517,
            517,
            None,
            0
        ));
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            3,
            3,
            517,
            517,
            Some(5),
            0
        ));
        assert!(!evaluate_no_stubs_verified(
            Some(0),
            3,
            3,
            10,
            10,
            Some(10),
            1
        ));
        assert!(evaluate_no_stubs_verified(
            Some(0),
            3,
            3,
            10,
            10,
            Some(10),
            0
        ));
    }

    #[test]
    fn sandbox_enforcement_comes_from_the_server() {
        let who = |open: Value, tier| server_enforced_by(&open, tier);
        assert_eq!(who(json!({}), Some("kernel-lsm")), "os");
        assert_eq!(who(json!({}), Some("process-token")), "os");
        assert_eq!(who(json!({}), Some("container")), "process");
        assert_eq!(who(json!({}), Some("dev-none")), "none");
        assert_eq!(who(json!({}), None), "none");
        assert_eq!(
            who(json!({ "enforced_by": "process" }), Some("kernel-lsm")),
            "process"
        );
        let grants = json!({ "grants": [
            { "grant": "proc.spawn", "enforced_by": "runtime" },
            { "grant": "fs.read($workspace)", "enforced_by": "none" }
        ] });
        assert_eq!(who(grants, Some("kernel-lsm")), "none");
    }

    #[test]
    fn provenance_validator_requires_all_signed_ci_fields() {
        assert!(!has_valid_provenance(&json!({})));
        assert!(!has_valid_provenance(&json!({
            "issuer": "https://token.actions.githubusercontent.com",
            "workflow": "ci.yml",
            "run_id": "123",
            "commit_sha": "not-a-sha",
            "signature_digest": format!("sha256:{}", "a".repeat(64))
        })));
        assert!(has_valid_provenance(&json!({
            "issuer": "https://token.actions.githubusercontent.com",
            "workflow": "ci.yml",
            "run_id": "123",
            "commit_sha": "a".repeat(40),
            "signature_digest": format!("sha256:{}", "b".repeat(64)),
            "public_key": "c".repeat(64),
            "signature": "d".repeat(128)
        })));
    }

    #[test]
    fn ed25519_provenance_signature_and_scoring_reference_vectors() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let pk_hex: String = verifying_key
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mut report = json!({
            "app": { "org": "axp-foundation", "name": "demo", "commit_sha": "a".repeat(40) },
            "protocol_version": "1.0.0",
            "standard_version": "1.0.0",
            "app_surfaces": { "gui": false, "media": false, "streams": false, "mutations": false, "human_codriving": false },
            "conformance": { "passed": true },
            "dimensions": {},
            "platinum_invariants": {},
            "computed_verdict": { "total_score": 95, "tier": "platinum", "platinum_eligible": true },
            "tickets": []
        });
        let payload = canonical_report_signing_payload(&report);
        let sig = signing_key.sign(&payload);
        let sig_hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let digest = format!("sha256:{}", hex_sha256(&payload));

        let prov = json!({
            "issuer": "https://token.actions.githubusercontent.com",
            "workflow": "ci.yml",
            "run_id": "42",
            "commit_sha": "a".repeat(40),
            "signature_digest": digest,
            "public_key": pk_hex,
            "signature": sig_hex
        });
        assert!(verify_provenance_signature(&report, &prov).is_ok());

        // Single-field tamper to score MUST fail cryptographic verification.
        report["computed_verdict"]["total_score"] = json!(100);
        assert!(verify_provenance_signature(&report, &prov).is_err());

        // Reference numerical vectors for weighted geometric mean & Wilson 95% lower bound.
        let g_balanced = weighted_geometric_mean(&[(90.0, 0.5), (90.0, 0.5)]);
        assert!((g_balanced - 90.0).abs() < 1e-6);
        let g_zero = weighted_geometric_mean(&[(100.0, 0.9), (0.0, 0.1)]);
        assert_eq!(g_zero, 0.0);
        let g_imbalanced = weighted_geometric_mean(&[(100.0, 0.9), (20.0, 0.1)]);
        assert!((g_imbalanced - 85.134).abs() < 0.01);

        assert!((wilson_lower_bound_95(3, 3) - 43.85).abs() < 0.1);
        assert!((wilson_lower_bound_95(10, 10) - 72.25).abs() < 0.1);
        assert!((wilson_lower_bound_95(100, 100) - 96.30).abs() < 0.1);
    }

    #[test]
    fn na_dimension_does_not_award_free_points_to_total_score() {
        // 9 applicable dimensions at 8/10 + 1 N/A dimension must yield 80, not 82.
        let mut dims = vec![(8, true); 9];
        dims.push((10, false));
        assert_eq!(compute_total_score_over_applicable(&dims), 80);

        // All 10 applicable sums directly.
        let all_ten = vec![(9, true); 10];
        assert_eq!(compute_total_score_over_applicable(&all_ten), 90);

        // Zero applicable yields 0.
        assert_eq!(compute_total_score_over_applicable(&[(10, false)]), 0);
    }

    #[test]
    fn artifact_content_validator_rejects_1x1_png_and_empty_pdf_stubs() {
        // 1x1 transparent PNG stub
        let png_1x1: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        ];
        assert!(validate_artifact_content("image/png", png_1x1).is_err());

        // 16x16 PNG header
        let mut png_16x16 = png_1x1.to_vec();
        png_16x16[19] = 16;
        png_16x16[23] = 16;
        assert!(validate_artifact_content("image/png", &png_16x16).is_ok());

        // Empty PDF stub with only /Title (no /Contents or stream)
        let stub_pdf = b"%PDF-1.4\n1 0 obj\n<< /Title (Fake) >>\nendobj\n%%EOF\n";
        assert!(validate_artifact_content("application/pdf", stub_pdf).is_err());

        // Real PDF with page content stream
        let real_pdf = b"%PDF-1.4\n1 0 obj\n<< /Contents 2 0 R >>\nendobj\n2 0 obj\nstream\nBT (Hello) Tj ET\nendstream\nendobj\n%%EOF\n";
        assert!(validate_artifact_content("application/pdf", real_pdf).is_ok());
    }

    #[test]
    fn ui_tree_bounds_inspector_detects_all_zero_degenerate_boxes() {
        let zero_tree = json!({
            "controls": [
                { "id": "a", "width": 0, "height": 0 },
                { "id": "b", "bounds": [0, 0, 0, 0] }
            ]
        });
        assert_eq!(inspect_ui_tree_bounds(&zero_tree), (2, 0, false));

        let fixed_tree = json!({
            "controls": [
                { "id": "a", "bounds": [0, 0, 1280, 800] },
                { "id": "b", "bounds": [0, 0, 1280, 800] },
                { "id": "c", "bounds": [0, 0, 1280, 800] }
            ]
        });
        assert_eq!(inspect_ui_tree_bounds(&fixed_tree), (3, 3, true));

        let real_tree = json!({
            "controls": [
                { "id": "a", "width": 120, "height": 32 },
                { "id": "b", "bounds": [10, 20, 80, 24] }
            ]
        });
        assert_eq!(inspect_ui_tree_bounds(&real_tree), (2, 2, false));

        // Node carrying both width/height and bounds/rect must be counted once.
        let dual_tree = json!({
            "controls": [
                { "id": "a", "x": 10, "y": 20, "width": 120, "height": 32, "bounds": [10, 20, 120, 32] },
                { "id": "b", "bounds": [10, 20, 80, 24], "rect": [10, 20, 80, 24] },
                { "id": "c", "width": 60, "height": 20, "bbox": { "x": 0, "y": 0, "width": 60, "height": 20 } }
            ]
        });
        assert_eq!(inspect_ui_tree_bounds(&dual_tree), (3, 3, false));
    }

    #[test]
    fn ci_workflow_verifier_detects_blocking_and_non_blocking_conformance() {
        let dir = std::env::temp_dir().join(format!("axp-ci-test-{}", std::process::id()));
        let wf = dir.join(".github").join("workflows");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&wf).unwrap();

        assert!(!verify_ci_conformance_workflow(&dir).0);

        fs::write(
            wf.join("ci.yml"),
            "jobs:\n  conf:\n    continue-on-error: true\n    steps:\n      - run: axp-conformance --url http://127.0.0.1:7777\n",
        )
        .unwrap();
        assert!(!verify_ci_conformance_workflow(&dir).0);

        fs::write(
            wf.join("ci.yml"),
            "jobs:\n  conf:\n    steps:\n      - run: axp-conformance --url http://127.0.0.1:7777\n",
        )
        .unwrap();
        let (ok, msg) = verify_ci_conformance_workflow(&dir);
        assert!(ok, "expected ok, got {msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Clone, Default)]
    pub(crate) struct MockDefects {
        pub(crate) reject_job_start_method_not_found: bool,
        pub(crate) read_only_mutates_state: bool,
        pub(crate) dry_run_mutates_state: bool,
        pub(crate) accept_unknown_params: bool,
        pub(crate) return_1x1_png_artifact: bool,
        pub(crate) zero_area_ui_tree: bool,
        pub(crate) identical_fixed_ui_tree: bool,
        pub(crate) cross_session_state_drift: bool,
        pub(crate) same_rev_divergent_content: bool,
        pub(crate) cross_session_artifact_hidden: bool,
        pub(crate) hang_job_pending: bool,
        pub(crate) async_running_then_exited: bool,
        pub(crate) omit_discovery_protocol: bool,
        pub(crate) omit_state_profile: bool,
        pub(crate) empty_axp_index: bool,
        pub(crate) non_strict_schema: bool,
        pub(crate) omit_annotations: bool,
        pub(crate) empty_state_list: bool,
        pub(crate) omit_state_revisions: bool,
        pub(crate) reject_state_subscribe: bool,
        pub(crate) bad_cap_description: bool,
        pub(crate) accept_bad_jsonrpc: bool,
        pub(crate) accept_unauth_session: bool,
        pub(crate) allow_ungranted_artifact_read: bool,
        pub(crate) leak_admin_approval_tool: bool,
        pub(crate) reject_byte_range: bool,
        pub(crate) reject_batch_methods: bool,
        pub(crate) omit_expected_revision: bool,
        pub(crate) oversize_state_payload: bool,
        pub(crate) omit_presence_uri: bool,
        pub(crate) reject_workspace_resource: bool,
        pub(crate) slow_control_call: bool,
        pub(crate) duplicate_idempotency_exec: bool,
        pub(crate) broken_job_attach: bool,
        pub(crate) human_active_ignores_handoff: bool,
        pub(crate) destructive_skips_approval: bool,
        pub(crate) unrelated_revision_bump: bool,
        pub(crate) weak_sandbox: bool,
    }

    pub(crate) struct MockServer {
        pub(crate) endpoint: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.endpoint.trim_start_matches("http://"));
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    pub(crate) fn spawn_mock_axp_server(defects: MockDefects) -> MockServer {
        use std::collections::HashMap;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state_rev = Arc::new(AtomicU64::new(1));
        let session_counter = Arc::new(AtomicU64::new(0));
        let poll_counter = Arc::new(AtomicU64::new(0));
        let idem_counter = Arc::new(AtomicU64::new(0));
        let doc_title = Arc::new(Mutex::new("initial".to_string()));
        let artifacts: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));

        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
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
                let mut range_hdr: Option<String> = None;
                let mut auth_hdr: Option<String> = None;
                let mut session_hdr: Option<String> = None;
                loop {
                    let mut hline = String::new();
                    if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = hline.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if kl == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        } else if kl == "range" {
                            range_hdr = Some(val);
                        } else if kl == "authorization" {
                            auth_hdr = Some(val);
                        } else if kl == "x-axp-session-id" {
                            session_hdr = Some(val);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }

                let (status, ct, resp_bytes): (u16, &str, Vec<u8>) = if method == "GET"
                    && path == "/"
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
                    (200, "application/json", serde_json::to_vec(&doc).unwrap())
                } else if method == "POST" && path == "/state/subscribe" {
                    if defects.reject_state_subscribe {
                        (
                            404,
                            "application/json",
                            b"{\"error\":\"unsupported\"}".to_vec(),
                        )
                    } else {
                        (200, "text/event-stream", b": keepalive\n\n".to_vec())
                    }
                } else if method == "GET" && path.starts_with("/job/attach") {
                    if defects.broken_job_attach {
                        (
                            500,
                            "application/json",
                            b"{\"error\":\"attach broken\"}".to_vec(),
                        )
                    } else {
                        (200, "text/event-stream", b"id: 1\ndata: {}\n\n".to_vec())
                    }
                } else if method == "PUT" && path == "/artifacts" {
                    let id = hex_sha256(&body);
                    let len = body.len();
                    artifacts.lock().unwrap().insert(id.clone(), body);
                    let meta = json!({ "id": id, "media_type": "application/octet-stream", "byte_len": len });
                    (201, "application/json", serde_json::to_vec(&meta).unwrap())
                } else if method == "GET" && path.starts_with("/artifacts/") {
                    let id = path.trim_start_matches("/artifacts/");
                    if (!defects.allow_ungranted_artifact_read
                        && auth_hdr.as_deref() == Some("Bearer tok-nogrant"))
                        || (defects.cross_session_artifact_hidden
                            && session_hdr.as_deref() != Some("sess-1"))
                    {
                        (
                            403,
                            "application/json",
                            b"{\"error\":\"forbidden\"}".to_vec(),
                        )
                    } else if let Some(data) = artifacts.lock().unwrap().get(id).cloned() {
                        if let Some(r) = range_hdr.as_deref() {
                            if defects.reject_byte_range {
                                (200, "application/octet-stream", data)
                            } else if r == "bytes=0-15" && data.len() >= 16 {
                                (206, "application/octet-stream", data[..16].to_vec())
                            } else {
                                (416, "application/json", b"{}".to_vec())
                            }
                        } else {
                            (200, "application/octet-stream", data)
                        }
                    } else {
                        (404, "application/json", b"{}".to_vec())
                    }
                } else if method == "POST" && path == "/" {
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let ver = req.get("jsonrpc").and_then(Value::as_str).unwrap_or("");
                    let rpc_method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = req.get("params").cloned().unwrap_or(json!({}));

                    let rpc_resp = if ver != "2.0" && !defects.accept_bad_jsonrpc {
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32600, "message": "invalid jsonrpc version" } })
                    } else if (rpc_method == "session.open"
                        && auth_hdr.is_none()
                        && !defects.accept_unauth_session)
                        || (rpc_method != "session.open"
                            && auth_hdr.as_deref() == Some("Bearer invalid-cap-token-0000"))
                    {
                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32002, "message": "unauthorized" } })
                    } else {
                        match rpc_method {
                            "session.open" => {
                                let has_ws_res = params["resources"]
                                    .as_array()
                                    .is_some_and(|a| a.iter().any(|r| r["kind"] == "workspace"));
                                if defects.reject_workspace_resource && has_ws_res {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32602, "message": "unsupported resource kind: `workspace`" }
                                    })
                                } else {
                                    let grants = params["capabilities"]
                                        .as_array()
                                        .map(|a| a.len())
                                        .unwrap_or(0);
                                    let sid_num =
                                        session_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                    let tok = if grants == 0 { "tok-nogrant" } else { "tok-ok" };
                                    let profs = if defects.omit_state_profile {
                                        json!(["axp.execution", "axp.artifact"])
                                    } else {
                                        json!([
                                            "axp.core",
                                            "axp.execution",
                                            "axp.state",
                                            "axp.artifact"
                                        ])
                                    };
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "session_id": format!("sess-{sid_num}"),
                                            "cap_token": tok,
                                            "profiles": profs,
                                            "sandbox": {
                                                "enforced_by": if defects.weak_sandbox { "process" } else { "os" }
                                            }
                                        }
                                    })
                                }
                            }
                            "axp.index" => {
                                let entries = if defects.empty_axp_index {
                                    json!([])
                                } else if defects.leak_admin_approval_tool {
                                    json!([
                                        { "name": "demo.ui.inspect", "description": "Inspect live UI state safely" },
                                        { "name": "demo.doc.edit", "description": "Edit document with dry_run support" },
                                        { "name": "admin.approve_request", "description": "Approve pending admin requests" }
                                    ])
                                } else if defects.bad_cap_description {
                                    json!([
                                        { "name": "demo.ui.inspect", "description": "Line1\nLine2" },
                                        { "name": "demo.doc.edit", "description": "" }
                                    ])
                                } else if defects.destructive_skips_approval {
                                    json!([
                                        { "name": "demo.ui.inspect", "description": "Inspect live UI state safely" },
                                        { "name": "demo.doc.edit", "description": "Edit document with dry_run support" },
                                        { "name": "demo.doc.delete_all", "description": "Delete all documents destructively" }
                                    ])
                                } else {
                                    json!([
                                        { "name": "demo.ui.inspect", "description": "Inspect live UI state safely" },
                                        { "name": "demo.doc.edit", "description": "Edit document with dry_run support" }
                                    ])
                                };
                                json!({ "jsonrpc": "2.0", "id": id, "result": { "entries": entries } })
                            }
                            "axp.describe" => {
                                let name = params["name"].as_str().unwrap_or("");
                                let addl = !defects.non_strict_schema;
                                if name == "demo.ui.inspect" {
                                    let mut obj = json!({
                                        "name": "demo.ui.inspect",
                                        "input_schema": {
                                            "type": "object",
                                            "properties": {},
                                            "additionalProperties": !addl
                                        }
                                    });
                                    if !defects.omit_annotations {
                                        obj["annotations"] =
                                            json!({ "read_only": true, "idempotent": true });
                                    }
                                    json!({ "jsonrpc": "2.0", "id": id, "result": obj })
                                } else {
                                    let props = if defects.omit_expected_revision {
                                        json!({ "dry_run": { "type": "boolean" } })
                                    } else {
                                        json!({
                                            "dry_run": { "type": "boolean" },
                                            "expected_revision": { "type": "integer" }
                                        })
                                    };
                                    let mut obj = json!({
                                        "name": name,
                                        "input_schema": {
                                            "type": "object",
                                            "properties": props,
                                            "additionalProperties": !addl
                                        }
                                    });
                                    if !defects.omit_annotations {
                                        obj["annotations"] =
                                            json!({ "read_only": false, "destructive": false });
                                    }
                                    json!({ "jsonrpc": "2.0", "id": id, "result": obj })
                                }
                            }
                            "axp.describe_batch" => {
                                if defects.reject_batch_methods {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Method not found" } })
                                } else {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "entries": [] } })
                                }
                            }
                            "state.list" => {
                                let uris = if defects.empty_state_list {
                                    json!([])
                                } else if defects.omit_presence_uri {
                                    json!(["state://app/ui"])
                                } else {
                                    json!(["state://host/presence", "state://app/ui"])
                                };
                                json!({ "jsonrpc": "2.0", "id": id, "result": { "uris": uris } })
                            }
                            "state.read" => {
                                let uri = params["uri"].as_str().unwrap_or("");
                                let base_rev = state_rev.load(Ordering::Relaxed);
                                let rev = if defects.cross_session_state_drift {
                                    let sid_offset = session_hdr
                                        .as_deref()
                                        .and_then(|s| s.strip_prefix("sess-"))
                                        .and_then(|n| n.parse::<u64>().ok())
                                        .unwrap_or(0);
                                    base_rev + sid_offset
                                } else {
                                    base_rev
                                };
                                if uri == "state://host/presence" && !defects.omit_presence_uri {
                                    let actor = if defects.human_active_ignores_handoff
                                        || (defects.same_rev_divergent_content
                                            && session_hdr.as_deref() != Some("sess-1"))
                                    {
                                        "human"
                                    } else {
                                        "idle"
                                    };
                                    let mut res =
                                        json!({ "value": { "actor": actor, "busy": false } });
                                    if !defects.omit_state_revisions {
                                        res["revision"] = json!(rev);
                                    }
                                    json!({ "jsonrpc": "2.0", "id": id, "result": res })
                                } else if uri != "state://app/ui" {
                                    json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32602, "message": format!("unknown state URI: {uri}") }
                                    })
                                } else {
                                    let controls = if defects.zero_area_ui_tree {
                                        json!([{ "id": "btn", "bounds": [0, 0, 0, 0] }])
                                    } else if defects.identical_fixed_ui_tree {
                                        json!([
                                            { "id": "a", "bounds": [0, 0, 1280, 800] },
                                            { "id": "b", "bounds": [0, 0, 1280, 800] },
                                            { "id": "c", "bounds": [0, 0, 1280, 800] }
                                        ])
                                    } else {
                                        json!([{ "id": "btn", "bounds": [10, 20, 120, 32] }])
                                    };
                                    let cur_title = doc_title.lock().unwrap().clone();
                                    let mut val =
                                        json!({ "controls": controls, "doc_title": cur_title });
                                    if defects.oversize_state_payload {
                                        val["blob"] = json!("x".repeat(70_000));
                                    }
                                    let mut res = json!({ "value": val });
                                    if !defects.omit_state_revisions {
                                        res["revision"] = json!(rev);
                                    }
                                    json!({ "jsonrpc": "2.0", "id": id, "result": res })
                                }
                            }
                            "state.read_batch" => {
                                if defects.reject_batch_methods {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Method not found" } })
                                } else {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "entries": [] } })
                                }
                            }
                            "job.start" => {
                                if defects.reject_job_start_method_not_found {
                                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Method not found" } })
                                } else {
                                    let kind = params["kind"].as_str().unwrap_or("");
                                    let cap = params["name"].as_str().unwrap_or("");
                                    let cap_params = &params["params"];
                                    let has_unknown =
                                        cap_params.get("__axp_assess_unexpected_field__").is_some();
                                    if kind != "capability" {
                                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "invalid kind" } })
                                    } else if has_unknown && !defects.accept_unknown_params {
                                        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "unknown field" } })
                                    } else if defects.hang_job_pending {
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": "job-hung", "status": "pending" } })
                                    } else if defects.async_running_then_exited
                                        && cap == "demo.ui.inspect"
                                    {
                                        poll_counter.store(0, Ordering::Relaxed);
                                        json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": "job-async-1", "status": "running" } })
                                    } else if cap == "demo.ui.inspect" {
                                        if defects.read_only_mutates_state {
                                            state_rev.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let mut res =
                                            json!({ "job_id": "job-ro-1", "status": "exited" });
                                        if defects.return_1x1_png_artifact {
                                            let png_1x1: Vec<u8> = vec![
                                                0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
                                                0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
                                                0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
                                            ];
                                            let art_id = hex_sha256(&png_1x1);
                                            artifacts
                                                .lock()
                                                .unwrap()
                                                .insert(art_id.clone(), png_1x1);
                                            res["result"] = json!({
                                                "artifact": { "artifact_id": art_id, "media_type": "image/png", "byte_len": 24 }
                                            });
                                        }
                                        json!({ "jsonrpc": "2.0", "id": id, "result": res })
                                    } else {
                                        if params.get("idempotency_key").is_some()
                                            && defects.duplicate_idempotency_exec
                                        {
                                            let n =
                                                idem_counter.fetch_add(1, Ordering::Relaxed) + 1;
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": format!("job-idem-dup-{n}"), "status": "exited" } })
                                        } else {
                                            let is_dry = params
                                                .get("dry_run")
                                                .and_then(Value::as_bool)
                                                .unwrap_or(false)
                                                || cap_params
                                                    .get("dry_run")
                                                    .and_then(Value::as_bool)
                                                    .unwrap_or(false);
                                            if !is_dry
                                                && let Some(new_t) =
                                                    cap_params.get("title").and_then(Value::as_str)
                                            {
                                                *doc_title.lock().unwrap() = new_t.to_string();
                                                state_rev.fetch_add(1, Ordering::Relaxed);
                                            } else if (is_dry && defects.dry_run_mutates_state)
                                                || defects.unrelated_revision_bump
                                            {
                                                state_rev.fetch_add(1, Ordering::Relaxed);
                                            }
                                            json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": "job-mut-1", "status": "exited" } })
                                        }
                                    }
                                }
                            }
                            "job.status" => {
                                if defects.slow_control_call {
                                    std::thread::sleep(Duration::from_millis(280));
                                }
                                let jid = params["job_id"].as_str().unwrap_or("");
                                if jid == "job-hung" {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "pending", "seq": 1 } })
                                } else if jid == "job-async-1" {
                                    let n = poll_counter.fetch_add(1, Ordering::Relaxed);
                                    let st = if n >= 1 { "exited" } else { "running" };
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": st, "seq": n + 1 } })
                                } else {
                                    json!({ "jsonrpc": "2.0", "id": id, "result": { "job_id": jid, "status": "exited", "seq": 1 } })
                                }
                            }
                            "job.attach_ticket" => {
                                json!({ "jsonrpc": "2.0", "id": id, "result": { "ticket": "tkt-1" } })
                            }
                            "job.cancel" | "job.respond" => {
                                if defects.slow_control_call {
                                    std::thread::sleep(Duration::from_millis(280));
                                }
                                json!({ "jsonrpc": "2.0", "id": id, "result": { "ok": true } })
                            }
                            _ => {
                                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "Method not found" } })
                            }
                        }
                    };
                    (
                        200,
                        "application/json",
                        serde_json::to_vec(&rpc_resp).unwrap(),
                    )
                } else {
                    (404, "application/json", b"{}".to_vec())
                };

                let header = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
            }
        });

        MockServer {
            endpoint: format!("http://{addr}"),
            stop,
            handle: Some(handle),
        }
    }

    pub(crate) fn base_test_opts(
        endpoint: String,
        self_audit_path: Option<PathBuf>,
    ) -> TestOptions {
        TestOptions {
            endpoint,
            token: Some("boot-token".into()),
            workspace: "default".into(),
            resources: SessionResourceSpec::Negotiated {
                workspace: "default".into(),
            },
            org: "axp-foundation".into(),
            app: "demo".into(),
            version: "0.1.0".into(),
            commit_sha: "a".repeat(40),
            repository: "https://github.com/axp-foundation/axp-native".into(),
            timeout_secs: 5,
            conformance_passed: true,
            ci_wired: true,
            grants: vec!["tool:demo.*".into(), "artifact.read(*)".into()],
            manifest_path: None,
            self_audit_path,
            repo_path: None,
            conformance_bin: None,
            conformance_args: Vec::new(),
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

    #[test]
    fn declarative_scenario_runner_verifies_independent_observer_and_unaffected_controls() {
        let srv = spawn_mock_axp_server(MockDefects::default());
        let suite: crate::scenarios::ScenarioSuite = serde_json::from_value(json!({
            "schema_version": "1.0",
            "suite_id": "generic-smoke",
            "grants": ["tool:demo.*", "artifact.read(*)"],
            "steps": [
                {
                    "id": "step-read-only",
                    "capability": "demo.ui.inspect",
                    "operation": "demo.ui.inspect",
                    "variant": "read_only",
                    "params": {},
                    "expect_status": "exited",
                    "observe_state_uris": ["state://host/presence"],
                    "unaffected_state_uris": ["state://host/presence"],
                    "predicates": [
                        { "uri": "state://host/presence", "op": "unchanged_from_before" }
                    ]
                },
                {
                    "id": "step-invalid-schema",
                    "capability": "demo.doc.edit",
                    "operation": "demo.doc.edit",
                    "variant": "invalid_input",
                    "params": { "__axp_assess_unexpected_field__": true },
                    "expect_status": "error",
                    "expect_error_code": -32602,
                    "unaffected_state_uris": ["state://host/presence"]
                }
            ]
        }))
        .unwrap();
        let ev = crate::scenarios::run_scenario_suite(
            &srv.endpoint,
            Some("boot-token"),
            &SessionResourceSpec::Negotiated {
                workspace: "default".to_string(),
            },
            5,
            &suite,
        )
        .unwrap();
        assert_eq!(ev.total_steps, 2);
        assert_eq!(ev.passed_steps, 2, "{ev:?}");
        assert!(ev.reused_job_ids_detected.is_empty());
        assert_eq!(ev.distinct_variants.len(), 2);
        let traces = crate::scenarios::to_execution_traces_json(&ev);
        assert!(traces.as_array().is_some_and(|a| !a.is_empty()));

        // Defective pair (Item 2): empty predicates + missing observer control MUST fail postconditions.
        let empty_suite: crate::scenarios::ScenarioSuite = serde_json::from_value(json!({
            "schema_version": "1.0",
            "suite_id": "empty-postcondition-suite",
            "grants": ["tool:demo.*", "artifact.read(*)"],
            "steps": [
                {
                    "id": "no-predicates",
                    "capability": "demo.doc.edit",
                    "variant": "mutate",
                    "params": {},
                    "expect_status": "exited"
                },
                {
                    "id": "missing-unaffected-uri",
                    "capability": "demo.ui.inspect",
                    "variant": "read_only",
                    "params": {},
                    "expect_status": "exited",
                    "unaffected_state_uris": ["state://nonexistent/missing"]
                }
            ]
        }))
        .unwrap();
        let empty_ev = crate::scenarios::run_scenario_suite(
            &srv.endpoint,
            Some("boot-token"),
            &SessionResourceSpec::ResourceFree,
            5,
            &empty_suite,
        )
        .unwrap();
        assert_eq!(
            empty_ev.passed_steps, 0,
            "empty postconditions must fail: {empty_ev:?}"
        );
        assert!(!empty_ev.observations[0].postcondition_verified);
        assert!(!empty_ev.observations[1].postcondition_verified);
        assert!(!empty_ev.observations[1].unaffected_preserved);

        // Defective pair (Item 1): missing or malformed --trust-policy MUST fail closed with Err.
        let mut bad_pol_opts = base_test_opts(srv.endpoint.clone(), None);
        bad_pol_opts.trust_policy_path =
            Some(PathBuf::from("/nonexistent/axp-missing-trust-policy.json"));
        let err = run_live_probes(&bad_pol_opts).unwrap_err();
        assert!(
            err.contains("read trust policy"),
            "expected fail-closed trust policy error, got: {err}"
        );

        // Generic resource CLI parsing (Item 4): resource-free, typed multi-resource, and invalid rejection.
        assert_eq!(
            SessionResourceSpec::from_cli(&[], true, "default").unwrap(),
            SessionResourceSpec::ResourceFree
        );
        let typed = SessionResourceSpec::from_cli(
            &["desktop:primary".to_string(), "host:local".to_string()],
            false,
            "default",
        )
        .unwrap();
        assert_eq!(typed.candidate_lists()[0].len(), 2);
        assert!(
            SessionResourceSpec::from_cli(&["badformat".to_string()], false, "default").is_err()
        );
        assert!(SessionResourceSpec::from_cli(&["a:b".to_string()], true, "default").is_err());

        // Defective pair (Item 8): self-reported coherence_trace.recovery_verified MUST NOT upgrade
        // GUI HI-7 to pass without independent scenario mutation evidence.
        let mut no_sc_opts = base_test_opts(srv.endpoint.clone(), None);
        let sa_only_coherence =
            std::env::temp_dir().join(format!("axp-hi7-self-report-{}.json", std::process::id()));
        fs::write(
            &sa_only_coherence,
            serde_json::to_string(&json!({
                "coherence_trace": {
                    "before_revision": 1,
                    "after_revision": 2,
                    "independent_session_revision": 2,
                    "content_matched": true,
                    "recovery_verified": true
                },
                "unified_state_verified": true
            }))
            .unwrap(),
        )
        .unwrap();
        no_sc_opts.self_audit_path = Some(sa_only_coherence.clone());
        let rep_no_sc = run_live_probes(&no_sc_opts).unwrap();
        let _ = fs::remove_file(&sa_only_coherence);
        assert_eq!(
            rep_no_sc["platinum_invariants"]["unified_state_coherence"]["status"], "unverified",
            "self-reported coherence_trace must not pass GUI HI-7 without independent scenario proof"
        );

        // Defective pair 1: Invalid conformance_evidence overrides CLI --conformance-passed=true
        // across HI-1, conformance.passed, and tier resolution (single authoritative path).
        let bad_conf_path =
            std::env::temp_dir().join(format!("axp-bad-conf-{}.json", std::process::id()));
        fs::write(
            &bad_conf_path,
            serde_json::to_string(&json!({
                "schema_version": "1.0",
                "candidate_commit_sha": "b".repeat(40), // wrong commit!
                "endpoint": srv.endpoint,
                "protocol_version": "1.0.0",
                "runner_binary": "/usr/bin/axp-conformance",
                "runner_sha256": format!("sha256:{}", "c".repeat(64)),
                "exit_code": 0,
                "passed": true,
                "output_sha256": format!("sha256:{}", "d".repeat(64))
            }))
            .unwrap(),
        )
        .unwrap();
        let mut bad_opts = base_test_opts(srv.endpoint.clone(), None);
        bad_opts.conformance_passed = true; // CLI claims true, but bound evidence fails!
        bad_opts.conformance_evidence_path = Some(bad_conf_path.clone());
        let bad_rep = run_live_probes(&bad_opts).unwrap();
        assert_eq!(bad_rep["conformance"]["passed"], json!(false));
        assert_eq!(
            bad_rep["platinum_invariants"]["axp_conformance_pass"]["status"],
            "fail"
        );
        assert_eq!(bad_rep["computed_verdict"]["tier"], "none");
        let _ = fs::remove_file(&bad_conf_path);

        // Defective pair 2: Self-reported execution_traces in self_audit WITHOUT independent
        // --scenario-evidence cannot earn HI-6 pass for unprobed parameterized capabilities.
        let sa_only_path =
            std::env::temp_dir().join(format!("axp-sa-only-{}.json", std::process::id()));
        fs::write(
            &sa_only_path,
            serde_json::to_string(&json!({
                "scenarios_run": 3,
                "scenarios_passed": 3,
                "total_jobs": 10,
                "failed_jobs": 0,
                "retry_count": 0,
                "schema_errors": 0,
                "stub_count": 0,
                "execution_traces": [
                    { "capability": "demo.read", "job_id": "fake-1", "status": "exited", "postcondition_verified": true },
                    { "capability": "demo.doc.edit", "job_id": "fake-2", "status": "exited", "postcondition_verified": true },
                    { "capability": "demo.ui.inspect", "job_id": "fake-3", "status": "exited", "postcondition_verified": true }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let sa_opts = base_test_opts(srv.endpoint.clone(), Some(sa_only_path.clone()));
        let sa_rep = run_live_probes(&sa_opts).unwrap();
        assert!(
            sa_rep["tickets"]
                .as_array()
                .is_some_and(|ts| ts.iter().any(|t| t["actual"]
                    .as_str()
                    .is_some_and(|s| s.contains("self-reported postcondition_verified")))),
            "expected diagnostic rejecting self-reported execution_traces"
        );
        let _ = fs::remove_file(&sa_only_path);

        drop(srv);
    }

    pub(crate) fn find_check_status<'a>(report: &'a Value, dim: &str, check_id: &str) -> &'a str {
        report["dimensions"][dim]["checks"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["id"] == check_id))
            .and_then(|c| c["status"].as_str())
            .unwrap_or("missing")
    }

    pub(crate) fn find_check_evidence<'a>(report: &'a Value, dim: &str, check_id: &str) -> &'a str {
        report["dimensions"][dim]["checks"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["id"] == check_id))
            .and_then(|c| c["detail"].as_str())
            .unwrap_or("")
    }

    #[test]
    fn defective_servers_are_rejected_by_live_axp_1_0_probes() {
        // Prepare a self-audit JSON claiming everything passed (including ui_tree_measured: true and verified status).
        let sa_path = std::env::temp_dir().join(format!("axp-mock-sa-{}.json", std::process::id()));
        fs::write(
            &sa_path,
            serde_json::to_vec(&json!({
                "scenarios_run": 3,
                "scenarios_passed": 3,
                "total_jobs": 10,
                "failed_jobs": 0,
                "retry_count": 0,
                "schema_errors": 0,
                "stub_count": 0,
                "execution_traces": [
                    { "capability": "demo.ui.inspect", "job_id": "j1", "status": "exited", "postcondition_verified": true },
                    { "capability": "demo.doc.edit", "job_id": "j2", "status": "exited", "postcondition_verified": true }
                ],
                "coherence_trace": {
                    "before_revision": 1,
                    "after_revision": 2,
                    "independent_session_revision": 2,
                    "content_matched": true,
                    "recovery_verified": true
                },
                "ui_tree_measured": true,
                "capture_redacted_before_crop": true,
                "unified_state_verified": true,
                "verification_status": "verified"
            }))
            .unwrap(),
        )
        .unwrap();

        // 0. Clean server: run real independent declarative scenario suite + live probes; status stays self_assessed.
        let clean = spawn_mock_axp_server(MockDefects::default());
        let sc_suite: crate::scenarios::ScenarioSuite = serde_json::from_value(json!({
            "schema_version": "1.0",
            "suite_id": "clean-mock-suite",
            "grants": ["tool:demo.*", "artifact.read(*)"],
            "steps": [
                {
                    "id": "s1",
                    "capability": "demo.ui.inspect",
                    "variant": "read_only",
                    "params": {},
                    "expect_status": "exited",
                    "observe_state_uris": ["state://host/presence"],
                    "unaffected_state_uris": ["state://host/presence"],
                    "predicates": [
                        { "uri": "state://host/presence", "pointer": "/actor", "op": "exists" }
                    ]
                },
                {
                    "id": "s2",
                    "capability": "demo.doc.edit",
                    "variant": "mutate",
                    "params": { "title": "edited" },
                    "dry_run": false,
                    "expect_status": "exited",
                    "observe_state_uris": ["state://app/ui"],
                    "unaffected_state_uris": ["state://host/presence"],
                    "predicates": [
                        { "uri": "state://app/ui", "pointer": "/doc_title", "op": "equals", "expected": "edited" }
                    ]
                }
            ]
        }))
        .unwrap();
        let sc_ctx = crate::scenarios::ScenarioRunContext {
            candidate_commit_sha: Some("a".repeat(40)),
            executable_sha256: None,
            assessment_run_id: Some("run-clean-test".to_string()),
            fixture_digest: None,
            ..Default::default()
        };
        let sc_ev = crate::scenarios::run_scenario_suite_with_context(
            &clean.endpoint,
            Some("boot-token"),
            &SessionResourceSpec::Negotiated {
                workspace: "default".to_string(),
            },
            5,
            &sc_suite,
            &sc_ctx,
        )
        .unwrap();
        let sc_path =
            std::env::temp_dir().join(format!("axp-clean-scenarios-{}.json", std::process::id()));
        fs::write(&sc_path, serde_json::to_string(&sc_ev).unwrap()).unwrap();
        let fp_path =
            std::env::temp_dir().join(format!("axp-clean-fp-{}.json", std::process::id()));
        fs::write(
            &fp_path,
            serde_json::to_string(&json!({
                "schema_version": "1.0",
                "isolated_resource_scope": "workspace:default",
                "authorized_probe_caps": ["demo.ui.inspect", "demo.doc.edit"]
            }))
            .unwrap(),
        )
        .unwrap();
        let ext_path = std::env::temp_dir().join(format!(
            "axp-assess-defective-ext-{}.json",
            std::process::id()
        ));
        fs::write(
            &ext_path,
            serde_json::to_string(&crate::rubric_regressions::full_passing_external_evidence())
                .unwrap(),
        )
        .unwrap();
        let mut clean_opts = base_test_opts(clean.endpoint.clone(), Some(sa_path.clone()));
        clean_opts.scenario_evidence_path = Some(sc_path.clone());
        clean_opts.fixture_plan_path = Some(fp_path.clone());
        clean_opts.external_evidence_path = Some(ext_path.clone());
        let rep = run_live_probes(&clean_opts).unwrap();
        let _ = fs::remove_file(&sc_path);
        let _ = fs::remove_file(&ext_path);
        assert_eq!(find_check_status(&rep, "D2", "d2.no_noop_stubs"), "pass");
        assert_eq!(
            find_check_status(&rep, "D2", "d2.mutation_safety_contracts"),
            "pass"
        );
        assert_eq!(
            find_check_status(&rep, "D9", "d9.strict_request_validation"),
            "pass"
        );
        assert_eq!(rep["verification"]["status"], "self_assessed");
        drop(clean);

        // 1. Missing/unsupported job.start (-32601) MUST be explicitly `unverified` (never `pass`).
        let no_job_start = spawn_mock_axp_server(MockDefects {
            reject_job_start_method_not_found: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            no_job_start.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            find_check_status(&rep, "D2", "d2.no_noop_stubs"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D2", "d2.mutation_safety_contracts"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D9", "d9.strict_request_validation"),
            "unverified"
        );
        drop(no_job_start);

        // 2. Mutating read_only capability MUST fail d2.no_noop_stubs (under authorized fixture plan).
        let mut_ro = spawn_mock_axp_server(MockDefects {
            read_only_mutates_state: true,
            ..Default::default()
        });
        let mut ro_opts = base_test_opts(mut_ro.endpoint.clone(), Some(sa_path.clone()));
        ro_opts.fixture_plan_path = Some(fp_path.clone());
        let rep = run_live_probes(&ro_opts).unwrap();
        assert_eq!(find_check_status(&rep, "D2", "d2.no_noop_stubs"), "fail");
        drop(mut_ro);

        // 3. Mutating dry_run capability MUST fail d2.mutation_safety_contracts (under authorized fixture plan).
        let mut_dry = spawn_mock_axp_server(MockDefects {
            dry_run_mutates_state: true,
            ..Default::default()
        });
        let mut dry_opts = base_test_opts(mut_dry.endpoint.clone(), Some(sa_path.clone()));
        dry_opts.fixture_plan_path = Some(fp_path.clone());
        let rep = run_live_probes(&dry_opts).unwrap();
        assert_eq!(
            find_check_status(&rep, "D2", "d2.mutation_safety_contracts"),
            "fail"
        );
        drop(mut_dry);

        // 4. Permissive schema accepting unknown field MUST fail d9.strict_request_validation (under authorized fixture plan).
        let permissive = spawn_mock_axp_server(MockDefects {
            accept_unknown_params: true,
            ..Default::default()
        });
        let mut perm_opts = base_test_opts(permissive.endpoint.clone(), Some(sa_path.clone()));
        perm_opts.fixture_plan_path = Some(fp_path.clone());
        let rep = run_live_probes(&perm_opts).unwrap();
        assert_eq!(
            find_check_status(&rep, "D9", "d9.strict_request_validation"),
            "fail"
        );
        drop(permissive);

        // 5. Degenerate 1x1 PNG artifact MUST emit blocking ticket and disqualify Platinum.
        let stub_png = spawn_mock_axp_server(MockDefects {
            return_1x1_png_artifact: true,
            ..Default::default()
        });
        let mut png_opts = base_test_opts(stub_png.endpoint.clone(), Some(sa_path.clone()));
        png_opts.fixture_plan_path = Some(fp_path.clone());
        let rep = run_live_probes(&png_opts).unwrap();
        assert!(
            rep["tickets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["category"] == "artifact" && t["severity"] == "blocking")
        );
        assert_eq!(rep["computed_verdict"]["platinum_eligible"], false);
        drop(stub_png);

        // 6. Zero-area UI tree MUST override self-attested ui_tree_measured: true and fail HI-4.
        let zero_ui = spawn_mock_axp_server(MockDefects {
            zero_area_ui_tree: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            zero_ui.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            rep["platinum_invariants"]["pure_axp_gui_ux_audit"]["status"],
            "fail"
        );
        assert_eq!(rep["computed_verdict"]["platinum_eligible"], false);
        drop(zero_ui);

        // 7. Identical fixed 1280x800 UI boxes MUST override self-attested ui_tree_measured: true and fail HI-4.
        let fixed_ui = spawn_mock_axp_server(MockDefects {
            identical_fixed_ui_tree: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            fixed_ui.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            rep["platinum_invariants"]["pure_axp_gui_ux_audit"]["status"],
            "fail"
        );
        assert_eq!(rep["computed_verdict"]["platinum_eligible"], false);
        drop(fixed_ui);

        // 8. Cross-session state drift MUST override self-attested unified_state_verified: true and fail HI-7.
        let drift = spawn_mock_axp_server(MockDefects {
            cross_session_state_drift: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            drift.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            rep["platinum_invariants"]["unified_state_coherence"]["status"],
            "fail"
        );
        assert_eq!(rep["computed_verdict"]["platinum_eligible"], false);
        drop(drift);

        // 9. Hung non-terminal `pending` job MUST NOT pass execution probes (remains unverified + ticket).
        let hung = spawn_mock_axp_server(MockDefects {
            hang_job_pending: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            hung.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            find_check_status(&rep, "D2", "d2.no_noop_stubs"),
            "unverified"
        );
        assert_eq!(
            find_check_status(&rep, "D2", "d2.mutation_safety_contracts"),
            "unverified"
        );
        drop(hung);

        // 10. Async `running` job that transitions to `exited` via `job.status` polling MUST pass.
        let async_ok = spawn_mock_axp_server(MockDefects {
            async_running_then_exited: true,
            ..Default::default()
        });
        let async_ev = crate::scenarios::run_scenario_suite_with_context(
            &async_ok.endpoint,
            Some("boot-token"),
            &SessionResourceSpec::Negotiated {
                workspace: "default".to_string(),
            },
            5,
            &sc_suite,
            &sc_ctx,
        )
        .unwrap();
        let async_sc_path =
            std::env::temp_dir().join(format!("axp-async-scenarios-{}.json", std::process::id()));
        fs::write(&async_sc_path, serde_json::to_string(&async_ev).unwrap()).unwrap();
        let ext_async =
            std::env::temp_dir().join(format!("axp-assess-async-ext-{}.json", std::process::id()));
        fs::write(
            &ext_async,
            serde_json::to_string(&crate::rubric_regressions::full_passing_external_evidence())
                .unwrap(),
        )
        .unwrap();
        let mut async_opts = base_test_opts(async_ok.endpoint.clone(), Some(sa_path.clone()));
        async_opts.scenario_evidence_path = Some(async_sc_path.clone());
        async_opts.fixture_plan_path = Some(fp_path.clone());
        async_opts.external_evidence_path = Some(ext_async.clone());
        let rep = run_live_probes(&async_opts).unwrap();
        let _ = fs::remove_file(&async_sc_path);
        let _ = fs::remove_file(&fp_path);
        let _ = fs::remove_file(&ext_async);
        assert_eq!(find_check_status(&rep, "D2", "d2.no_noop_stubs"), "pass");
        drop(async_ok);

        // 11. Same revision number across sessions but divergent JSON content MUST fail HI-7.
        let same_rev_drift = spawn_mock_axp_server(MockDefects {
            same_rev_divergent_content: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            same_rev_drift.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            rep["platinum_invariants"]["unified_state_coherence"]["status"],
            "fail"
        );
        drop(same_rev_drift);

        // 12. Cross-session artifact hidden from session 2 MUST fail HI-7.
        let hidden_art = spawn_mock_axp_server(MockDefects {
            cross_session_artifact_hidden: true,
            ..Default::default()
        });
        let rep = run_live_probes(&base_test_opts(
            hidden_art.endpoint.clone(),
            Some(sa_path.clone()),
        ))
        .unwrap();
        assert_eq!(
            rep["platinum_invariants"]["unified_state_coherence"]["status"],
            "fail"
        );
        drop(hidden_art);

        let _ = fs::remove_file(&sa_path);
    }

    #[test]
    fn inspect_ui_tree_bounds_skips_non_finite_and_overflowing_boxes() {
        assert_eq!(finite_quantizable_box(f64::NAN, 0.0, 10.0, 10.0), None);
        assert_eq!(finite_quantizable_box(0.0, f64::INFINITY, 10.0, 10.0), None);
        assert_eq!(
            finite_quantizable_box(0.0, 0.0, f64::NEG_INFINITY, 10.0),
            None
        );
        assert_eq!(finite_quantizable_box(1e308, 0.0, 10.0, 10.0), None);
        assert_eq!(finite_quantizable_box(1e20, 0.0, 10.0, 10.0), None);

        // Values whose `* 100.0` overflows f64 or exceeds i64 range must not saturate to
        // identical i64::MAX tuples and falsely trigger all_identical_fixed.
        let tree = json!({
            "controls": [
                { "id": "a", "x": 1e308, "y": 0, "width": 100, "height": 50 },
                { "id": "b", "bounds": [2e307, 0, 100, 50] },
                { "id": "c", "rect": { "x": 5e307, "y": 0, "width": 100, "height": 50 } },
                { "id": "d", "width": "NaN", "height": 50 }
            ]
        });
        let (total, nonzero, all_identical_fixed) = inspect_ui_tree_bounds(&tree);
        assert_eq!(total, 0);
        assert_eq!(nonzero, 0);
        assert!(!all_identical_fixed);

        let saturating_i64 = json!({
            "controls": [
                { "id": "s1", "x": 1e20, "y": 0, "width": 100, "height": 50 },
                { "id": "s2", "x": 2e20, "y": 0, "width": 100, "height": 50 },
                { "id": "s3", "x": 5e20, "y": 0, "width": 100, "height": 50 }
            ]
        });
        let (total, nonzero, all_identical_fixed) = inspect_ui_tree_bounds(&saturating_i64);
        assert_eq!(total, 0);
        assert_eq!(nonzero, 0);
        assert!(!all_identical_fixed);
    }
}
