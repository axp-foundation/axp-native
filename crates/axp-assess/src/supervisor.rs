//! Disposable process supervisor for local crash-restart verification (Section G/H).
//!
//! Kept strictly separate from the AXP-only observation channel:
//! - Verifies the requested endpoint is not already occupied before launch (`H-NEG-06`)
//! - Spawns an isolated candidate process pointing at a disposable `--data-dir`
//! - Commits a unique run-specific domain mutation over AXP 1.0 and verifies it via an
//!   independent observer session BEFORE restart (`H-NEG-01`)
//! - Uploads a unique probe artifact and records its SHA-256 digest
//! - Terminates ONLY `child1` (simulating crash), confirms exit and endpoint teardown,
//!   restarts `child2` against the same data directory (verifying `child2_pid != child1_pid`),
//!   and verifies durable state content, revision monotonicity, artifact digest retention,
//!   unaffected URI invariance, and expired-permission non-restoration over AXP 1.0.

use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::probes::{
    AxpClient, SessionResourceSpec, TerminalJobOutcome, read_state_snapshots,
    run_capability_to_terminal_pub,
};
use crate::trust::{EvidenceAuth, hex_encode};

/// Spec for a disposable crash-restart verification run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestartProbeSpec {
    pub command: String,
    pub args: Vec<String>,
    pub endpoint: String,
    pub token: Option<String>,
    pub state_uri: String,
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    #[serde(default)]
    pub mutate_capability: Option<String>,
    #[serde(default)]
    pub mutate_params_template: Option<Value>,
    #[serde(default)]
    pub mutation_value_field: Option<String>,
    #[serde(default)]
    pub expected_target_field: Option<String>,
    #[serde(default)]
    pub unaffected_uri: Option<String>,
    #[serde(default)]
    pub ephemeral_declared: bool,
    #[serde(default)]
    pub candidate_commit_sha: Option<String>,
    #[serde(default)]
    pub assessment_run_id: Option<String>,
    #[serde(default)]
    pub fixture_id: Option<String>,
    #[serde(default)]
    pub expired_grant_check_capability: Option<String>,
}

fn default_startup_timeout_ms() -> u64 {
    5000
}

/// Versioned evidence artifact emitted by supervised crash-restart verification (Section H).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryEvidence {
    pub schema_version: String,
    pub candidate_commit_sha: Option<String>,
    pub assessment_run_id: Option<String>,
    pub fixture_id: Option<String>,
    pub endpoint: String,
    pub child1_pid: Option<u32>,
    pub child2_pid: Option<u32>,
    pub baseline_value: Option<Value>,
    pub committed_value: Option<String>,
    pub post_restart_value: Option<Value>,
    pub pre_restart_rev: Option<u64>,
    pub post_restart_rev: Option<u64>,
    pub mutation_verified_before_restart: bool,
    pub state_persisted: bool,
    pub artifact_persisted: bool,
    pub artifact_sha256: Option<String>,
    pub expired_permissions_not_restored: bool,
    pub ephemeral_declared: bool,
    pub passed: bool,
    pub failure_reason: Option<String>,
    pub detail: String,
    pub auth: Option<EvidenceAuth>,
}

/// Result of a supervised crash-restart check over AXP 1.0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestartProbeOutcome {
    pub state_persisted: bool,
    pub artifact_persisted: bool,
    pub artifact_id: Option<String>,
    pub detail: String,
    pub recovery_evidence: RecoveryEvidence,
}

fn endpoint_host_port(endpoint: &str) -> Result<(String, u16), String> {
    let (rest, default_port) = endpoint
        .strip_prefix("http://")
        .map(|s| (s, 80u16))
        .or_else(|| endpoint.strip_prefix("https://").map(|s| (s, 443u16)))
        .ok_or_else(|| format!("unsupported endpoint scheme: {endpoint}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 endpoint: {endpoint}"))?;
        let host = &authority[1..end];
        let port = match authority[end + 1..].strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in endpoint: {endpoint}"))?,
            None => default_port,
        };
        Ok((host.to_string(), port))
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in endpoint: {endpoint}"))?;
        Ok((host.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn validate_endpoint_scheme(endpoint: &str) -> Result<(), String> {
    if let Some(path) = endpoint.strip_prefix("unix://") {
        if path.is_empty() {
            return Err(format!("empty unix socket path in endpoint: {endpoint}"));
        }
        #[cfg(not(unix))]
        return Err(format!(
            "unix:// endpoints are not supported on this platform: {endpoint}"
        ));
        #[cfg(unix)]
        return Ok(());
    }
    endpoint_host_port(endpoint).map(|_| ())
}

fn is_endpoint_reachable(endpoint: &str) -> bool {
    #[cfg(unix)]
    if let Some(sock_path) = endpoint.strip_prefix("unix://") {
        return std::os::unix::net::UnixStream::connect(sock_path).is_ok();
    }
    let Ok((host, port)) = endpoint_host_port(endpoint) else {
        return false;
    };
    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return true;
        }
    }
    false
}

fn wait_for_endpoint_down(endpoint: &str, timeout_ms: u64) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if !is_endpoint_reachable(endpoint) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    Err(format!(
        "endpoint {endpoint} remained reachable {timeout_ms}ms after killing child1"
    ))
}

fn wait_for_endpoint_ready(
    endpoint: &str,
    token: Option<&str>,
    timeout_ms: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Ok(mut client) = AxpClient::new(endpoint, token, 2)
            && (matches!(client.get_bytes("/", &[]), Ok((200, _)))
                || matches!(client.get_bytes("/.well-known/axp", &[]), Ok((200, _))))
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(format!(
        "candidate at {endpoint} did not become ready within {timeout_ms}ms"
    ))
}

fn extract_field<'a>(value: &'a Value, path: Option<&str>) -> Option<&'a Value> {
    let Some(path) = path else {
        return Some(value);
    };
    let mut cur = value;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn value_matches_target(value: Option<&Value>, field: Option<&str>, expected: &str) -> bool {
    let Some(root) = value else {
        return false;
    };
    let Some(target) = extract_field(root, field) else {
        return false;
    };
    target.as_str() == Some(expected)
}

fn build_mutation_params(
    template: Option<&Value>,
    field_name: &str,
    run_specific_value: &str,
) -> Value {
    match template {
        Some(Value::Object(map)) => {
            let mut out = map.clone();
            out.insert(field_name.to_string(), json!(run_specific_value));
            Value::Object(out)
        }
        Some(other) => {
            let s = other.to_string();
            if s.contains("{{value}}") {
                serde_json::from_str(&s.replace("{{value}}", run_specific_value))
                    .unwrap_or_else(|_| json!({ field_name: run_specific_value }))
            } else {
                json!({ field_name: run_specific_value })
            }
        }
        None => json!({ field_name: run_specific_value }),
    }
}

fn generate_run_id(configured: Option<&str>) -> String {
    if let Some(id) = configured
        && !id.is_empty()
    {
        return id.to_string();
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("run-{nanos}")
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Spawn candidate, commit a unique domain mutation verified by an independent observer session,
/// upload a disposable artifact over AXP, kill candidate (`child1`), confirm endpoint stops,
/// restart candidate (`child2`, distinct PID), and verify durable state, revision monotonicity,
/// artifact digest, unaffected URI invariance, and expired-permission non-restoration over AXP.
pub fn run_supervised_restart_probe(
    spec: &RestartProbeSpec,
) -> Result<RestartProbeOutcome, String> {
    if spec
        .args
        .iter()
        .any(|arg| arg.split('=').next() == Some("--unsafe-disable-grants"))
    {
        return Err("ANAS-19.10: refusing to launch with --unsafe-disable-grants".into());
    }
    validate_endpoint_scheme(&spec.endpoint)?;
    // H-NEG-06: Refuse to launch or kill anything if the target endpoint is already occupied.
    if is_endpoint_reachable(&spec.endpoint) {
        return Err(format!(
            "endpoint_already_occupied: {} is already accepting connections before candidate launch",
            spec.endpoint
        ));
    }

    let run_id = generate_run_id(spec.assessment_run_id.as_deref());

    let child1_proc = Command::new(&spec.command)
        .args(&spec.args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn candidate '{}': {e}", spec.command))?;
    let child1_pid = child1_proc.id();
    let mut child1 = ChildGuard(Some(child1_proc));

    wait_for_endpoint_ready(
        &spec.endpoint,
        spec.token.as_deref(),
        spec.startup_timeout_ms,
    )?;

    let mut actor_grants = vec!["artifact.read(*)".to_string()];
    if let Some(cap) = &spec.mutate_capability {
        if cap.starts_with("tool:") {
            actor_grants.push(cap.clone());
        } else {
            actor_grants.push(format!("tool:{cap}"));
        }
    }

    // Actor session 1
    let mut c1 = AxpClient::new(&spec.endpoint, spec.token.as_deref(), 5)?;
    let ((_, open1), _) = c1.open_session_negotiated_pub(
        &SessionResourceSpec::ResourceFree,
        None,
        &actor_grants,
        false,
    )?;
    let sid1 = open1["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "session 1 missing session_id".to_string())?
        .to_string();
    let tok1 = open1["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "session 1 missing cap_token".to_string())?
        .to_string();

    // Independent observer session 2 (must be distinct from actor session 1)
    let mut obs1 = AxpClient::new(&spec.endpoint, spec.token.as_deref(), 5)?;
    let ((_, open_obs1), _) = obs1.open_session_negotiated_pub(
        &SessionResourceSpec::ResourceFree,
        None,
        &["artifact.read(*)".to_string()],
        false,
    )?;
    let sid_obs1 = open_obs1["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "observer session missing session_id".to_string())?
        .to_string();
    let tok_obs1 = open_obs1["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "observer session missing cap_token".to_string())?
        .to_string();

    if sid_obs1 == sid1 {
        return Err("observer session_id matched actor session_id".to_string());
    }

    let mut read_uris = vec![spec.state_uri.as_str()];
    if let Some(u) = &spec.unaffected_uri {
        read_uris.push(u.as_str());
    }

    let baseline_snaps = read_state_snapshots(&mut obs1, &read_uris, &tok_obs1, &sid_obs1);
    let baseline_entry = baseline_snaps.get(&spec.state_uri).cloned();
    let baseline_value = baseline_entry.as_ref().map(|(_, v)| v.clone());
    let unaffected_before = spec
        .unaffected_uri
        .as_ref()
        .and_then(|u| baseline_snaps.get(u).map(|(_, v)| v.clone()));

    let committed_value = format!("axp-restart-{run_id}-{child1_pid}");
    let mut failure_reason: Option<String> = None;

    let (pre_restart_rev, pre_restart_val, mutation_verified_before_restart) =
        if let Some(cap) = &spec.mutate_capability {
            let field_name = spec.mutation_value_field.as_deref().unwrap_or("value");
            let params = build_mutation_params(
                spec.mutate_params_template.as_ref(),
                field_name,
                &committed_value,
            );
            let outcome = run_capability_to_terminal_pub(&mut c1, &sid1, &tok1, cap, params, false);
            let job_ok = matches!(outcome, TerminalJobOutcome::Exited(_));
            if !job_ok {
                failure_reason.get_or_insert_with(|| "mutation_job_failed".to_string());
            }

            let after_mut_snaps =
                read_state_snapshots(&mut obs1, &[spec.state_uri.as_str()], &tok_obs1, &sid_obs1);
            let after_mut_entry = after_mut_snaps.get(&spec.state_uri).cloned();
            let rev = after_mut_entry.as_ref().map(|(r, _)| *r);
            let val = after_mut_entry.as_ref().map(|(_, v)| v.clone());

            let value_updated = value_matches_target(
                val.as_ref(),
                spec.expected_target_field.as_deref(),
                &committed_value,
            );
            let changed_from_baseline = val.is_some() && val != baseline_value;
            let verified = job_ok && value_updated && changed_from_baseline;
            if !verified {
                failure_reason
                    .get_or_insert_with(|| "mutation_not_verified_before_restart".to_string());
            }
            (rev, val, verified)
        } else {
            (
                baseline_entry.as_ref().map(|(r, _)| *r),
                baseline_value.clone(),
                false,
            )
        };

    // Upload a unique run-specific artifact over AXP and record its SHA-256 digest
    let probe_bytes = format!("axp-assess-restart-probe:{run_id}:{child1_pid}").into_bytes();
    let artifact_sha256 = hex_encode(&Sha256::digest(&probe_bytes));
    let auth1 = format!("Bearer {tok1}");
    let put_hdrs = [
        ("authorization", auth1.as_str()),
        ("x-axp-session-id", sid1.as_str()),
        ("content-type", "application/octet-stream"),
    ];
    let artifact_id = match c1.put_bytes("/artifacts", &put_hdrs, &probe_bytes) {
        Ok((200 | 201, body)) => serde_json::from_str::<Value>(&body).ok().and_then(|v| {
            v.get("artifact_id")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .map(String::from)
        }),
        _ => None,
    };

    // Kill ONLY child1, wait for exit, and confirm endpoint stops responding
    if let Some(mut c) = child1.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    wait_for_endpoint_down(&spec.endpoint, spec.startup_timeout_ms)?;

    // Restart candidate (`child2`) against the same disposable state dir
    let child2_proc = Command::new(&spec.command)
        .args(&spec.args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("respawn candidate '{}': {e}", spec.command))?;
    let child2_pid = child2_proc.id();
    let _child2 = ChildGuard(Some(child2_proc));

    let distinct_pid = child2_pid != child1_pid;
    if !distinct_pid {
        failure_reason.get_or_insert_with(|| "same_pid_after_restart".to_string());
    }

    wait_for_endpoint_ready(
        &spec.endpoint,
        spec.token.as_deref(),
        spec.startup_timeout_ms,
    )?;

    // Open fresh authorized session after restart
    let mut c2 = AxpClient::new(&spec.endpoint, spec.token.as_deref(), 5)?;
    let ((_, open2), _) = c2.open_session_negotiated_pub(
        &SessionResourceSpec::ResourceFree,
        None,
        &["artifact.read(*)".to_string()],
        false,
    )?;
    let sid2 = open2["result"]["session_id"]
        .as_str()
        .ok_or_else(|| "session 2 missing session_id".to_string())?
        .to_string();
    let tok2 = open2["result"]["cap_token"]
        .as_str()
        .ok_or_else(|| "session 2 missing cap_token".to_string())?
        .to_string();

    let after_snaps = read_state_snapshots(&mut c2, &read_uris, &tok2, &sid2);
    let after_entry = after_snaps.get(&spec.state_uri).cloned();
    let post_restart_rev = after_entry.as_ref().map(|(r, _)| *r);
    let post_restart_value = after_entry.as_ref().map(|(_, v)| v.clone());

    let rev_not_stale = match (pre_restart_rev, post_restart_rev) {
        (Some(pre), Some(post)) => post >= pre,
        (Some(_), None) => false,
        _ => true,
    };

    let state_persisted = if spec.mutate_capability.is_some() {
        mutation_verified_before_restart
            && rev_not_stale
            && value_matches_target(
                post_restart_value.as_ref(),
                spec.expected_target_field.as_deref(),
                &committed_value,
            )
    } else {
        pre_restart_val.is_some() && pre_restart_val == post_restart_value && rev_not_stale
    };

    let unaffected_ok = match (&spec.unaffected_uri, &unaffected_before) {
        (Some(uri), Some(before_val)) => after_snaps.get(uri).map(|(_, v)| v) == Some(before_val),
        _ => true,
    };

    let artifact_persisted = if let Some(aid) = &artifact_id {
        let auth2 = format!("Bearer {tok2}");
        let get_hdrs = [
            ("authorization", auth2.as_str()),
            ("x-axp-session-id", sid2.as_str()),
        ];
        matches!(
            c2.get_bytes(&format!("/artifacts/{aid}"), &get_hdrs),
            Ok((200, bytes)) if hex_encode(&Sha256::digest(&bytes)) == artifact_sha256
        )
    } else {
        false
    };

    // H-NEG-07: verify expired/ungranted capability is NOT silently restored after restart
    let expired_permissions_not_restored = if let Some(expired_cap) =
        &spec.expired_grant_check_capability
    {
        let outcome =
            run_capability_to_terminal_pub(&mut c2, &sid2, &tok2, expired_cap, json!({}), false);
        !matches!(outcome, TerminalJobOutcome::Exited(_))
    } else {
        true
    };

    if !spec.ephemeral_declared {
        if !state_persisted {
            if !rev_not_stale {
                failure_reason.get_or_insert_with(|| "stale_revision_restored".to_string());
            } else {
                failure_reason.get_or_insert_with(|| "state_not_persisted".to_string());
            }
        }
        if !artifact_persisted {
            failure_reason.get_or_insert_with(|| "artifact_not_persisted".to_string());
        }
    }
    if !unaffected_ok {
        failure_reason.get_or_insert_with(|| "unaffected_uri_mutated".to_string());
    }
    if !expired_permissions_not_restored {
        failure_reason.get_or_insert_with(|| "expired_permissions_restored".to_string());
    }

    let passed = distinct_pid
        && unaffected_ok
        && expired_permissions_not_restored
        && (spec.ephemeral_declared || (state_persisted && artifact_persisted));

    let detail = format!(
        "passed={passed}, state_persisted={state_persisted}, artifact_persisted={artifact_persisted}, mutation_verified_before_restart={mutation_verified_before_restart}, expired_permissions_not_restored={expired_permissions_not_restored}, child1_pid={child1_pid}, child2_pid={child2_pid}{}",
        failure_reason
            .as_deref()
            .map(|r| format!(", failure_reason={r}"))
            .unwrap_or_default()
    );

    let recovery_evidence = RecoveryEvidence {
        schema_version: "1.0".to_string(),
        candidate_commit_sha: spec.candidate_commit_sha.clone(),
        assessment_run_id: Some(run_id),
        fixture_id: spec.fixture_id.clone(),
        endpoint: spec.endpoint.clone(),
        child1_pid: Some(child1_pid),
        child2_pid: Some(child2_pid),
        baseline_value,
        committed_value: spec.mutate_capability.as_ref().map(|_| committed_value),
        post_restart_value,
        pre_restart_rev,
        post_restart_rev,
        mutation_verified_before_restart,
        state_persisted,
        artifact_persisted,
        artifact_sha256: Some(artifact_sha256),
        expired_permissions_not_restored,
        ephemeral_declared: spec.ephemeral_declared,
        passed,
        failure_reason,
        detail: detail.clone(),
        auth: None,
    };

    Ok(RestartProbeOutcome {
        state_persisted,
        artifact_persisted,
        artifact_id,
        detail,
        recovery_evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static PORT_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn pick_unused_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        port
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let seq = PORT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("axp-sup-test-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.lines();
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let content_length = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[header_end..].to_vec();
        Some((method, path, body))
    }

    fn send_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    fn load_json(path: &Path) -> Option<Value> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save_json(path: &Path, v: &Value) {
        let _ = fs::write(path, serde_json::to_vec(v).unwrap());
    }

    fn serve_mock_candidate(port: u16, data_dir: &Path, mode: &str) {
        let state_file = data_dir.join("state.json");
        let meta_file = data_dir.join("meta.json");
        let artifact_file = data_dir.join("artifact.bin");

        let mut meta =
            load_json(&meta_file).unwrap_or_else(|| json!({ "boot_count": 0, "sid": 0 }));
        let boot_count = meta["boot_count"].as_u64().unwrap_or(0) + 1;
        meta["boot_count"] = json!(boot_count);
        save_json(&meta_file, &meta);

        // In-memory state initialized per mode on boot
        let mut doc_rev: u64 = 1;
        let mut doc_val = json!({ "text": "default-baseline" });
        let mut artifact_bytes: Option<Vec<u8>> = None;

        if boot_count > 1 {
            match mode {
                "pos_01" | "neg_07" => {
                    if let Some(s) = load_json(&state_file) {
                        doc_rev = s["revision"].as_u64().unwrap_or(1);
                        doc_val = s["value"].clone();
                    }
                    artifact_bytes = fs::read(&artifact_file).ok();
                }
                "neg_02" => {
                    // Loses mutation on restart (reverts to default value at current rev), keeps artifact
                    doc_rev = 2;
                    artifact_bytes = fs::read(&artifact_file).ok();
                }
                "neg_03" => {
                    // Restores state, loses artifact
                    if let Some(s) = load_json(&state_file) {
                        doc_rev = s["revision"].as_u64().unwrap_or(1);
                        doc_val = s["value"].clone();
                    }
                }
                "neg_04" => {
                    // Retains artifact, restores wrong document value
                    doc_rev = 5;
                    doc_val = json!({ "text": "wrong-restored-value" });
                    artifact_bytes = fs::read(&artifact_file).ok();
                }
                "neg_05" => {
                    // Restores stale revision (< pre_restart_rev) with mutated text
                    if let Some(s) = load_json(&state_file) {
                        doc_val = s["value"].clone();
                    }
                    doc_rev = 1;
                    artifact_bytes = fs::read(&artifact_file).ok();
                }
                _ => {}
            }
        }

        let listener = TcpListener::bind(format!("127.0.0.1:{port}")).expect("mock candidate bind");
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let Some((method, path, body)) = read_http_request(&mut stream) else {
                continue;
            };
            if method == "GET" && path == "/.well-known/axp" {
                let disc = json!({
                    "protocol": "axp",
                    "version": "1.0",
                    "capabilities": ["doc.write", "expired.admin"]
                });
                send_http(
                    &mut stream,
                    200,
                    "application/json",
                    &serde_json::to_vec(&disc).unwrap(),
                );
                continue;
            }
            if method == "PUT" && path == "/artifacts" {
                if mode == "pos_01"
                    || mode == "neg_02"
                    || mode == "neg_04"
                    || mode == "neg_05"
                    || mode == "neg_07"
                {
                    let _ = fs::write(&artifact_file, &body);
                }
                artifact_bytes = Some(body);
                let resp = json!({ "artifact_id": "art-1" });
                send_http(
                    &mut stream,
                    201,
                    "application/json",
                    &serde_json::to_vec(&resp).unwrap(),
                );
                continue;
            }
            if method == "GET" && path == "/artifacts/art-1" {
                if let Some(bytes) = &artifact_bytes {
                    send_http(&mut stream, 200, "application/octet-stream", bytes);
                } else {
                    send_http(&mut stream, 404, "text/plain", b"not found");
                }
                continue;
            }
            if method == "POST" && path == "/" {
                let rpc: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let id = rpc.get("id").cloned().unwrap_or(json!(1));
                let rpc_method = rpc["method"].as_str().unwrap_or("");
                let params = &rpc["params"];

                let reply = match rpc_method {
                    "session.open" => {
                        let mut m = load_json(&meta_file).unwrap_or(json!({ "sid": 0 }));
                        let sid = m["sid"].as_u64().unwrap_or(0) + 1;
                        m["sid"] = json!(sid);
                        save_json(&meta_file, &m);
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "session_id": format!("sess-{boot_count}-{sid}"),
                                "cap_token": format!("tok-{boot_count}-{sid}"),
                                "resources": params.get("resources").cloned().unwrap_or(json!([]))
                            }
                        })
                    }
                    "state.read" => {
                        let uri = params["uri"].as_str().unwrap_or("");
                        if uri == "axp://unaffected" {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "revision": 1, "value": { "stable": true } }
                            })
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "revision": doc_rev, "value": doc_val }
                            })
                        }
                    }
                    "job.start" => {
                        let cap = params["name"].as_str().unwrap_or("");
                        if cap == "doc.write" {
                            let val = params["params"]["text"].as_str().unwrap_or("");
                            if mode != "neg_01" {
                                doc_rev += 1;
                                doc_val = json!({ "text": val });
                                if mode != "neg_02" {
                                    save_json(
                                        &state_file,
                                        &json!({ "revision": doc_rev, "value": doc_val }),
                                    );
                                }
                            }
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "job_id": "job-1",
                                    "status": "exited",
                                    "result": { "ok": true }
                                }
                            })
                        } else if cap == "expired.admin" {
                            if mode == "neg_07" && boot_count > 1 {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "job_id": "job-expired",
                                        "status": "exited",
                                        "result": { "restored": true }
                                    }
                                })
                            } else {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32001, "message": "permission denied" }
                                })
                            }
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32601, "message": "unknown capability" }
                            })
                        }
                    }
                    "job.status" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "job_id": "job-1", "status": "exited", "result": { "ok": true } }
                    }),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "unknown method" }
                    }),
                };
                send_http(
                    &mut stream,
                    200,
                    "application/json",
                    &serde_json::to_vec(&reply).unwrap(),
                );
                continue;
            }
            send_http(&mut stream, 404, "text/plain", b"not found");
        }
    }

    /// Child-process entrypoint for mock restart candidates via self-reexec.
    #[test]
    fn mock_candidate_helper() {
        let Ok(mode) = std::env::var("AXP_MOCK_CANDIDATE_MODE") else {
            return;
        };
        let port: u16 = std::env::var("AXP_MOCK_CANDIDATE_PORT")
            .expect("AXP_MOCK_CANDIDATE_PORT")
            .parse()
            .expect("port u16");
        let dir = std::env::var("AXP_MOCK_CANDIDATE_DIR").expect("AXP_MOCK_CANDIDATE_DIR");
        serve_mock_candidate(port, Path::new(&dir), &mode);
    }

    fn spec_for_mode(fixture_id: &str, mode: &str, port: u16, dir: &Path) -> RestartProbeSpec {
        let exe = std::env::current_exe().expect("current_exe");
        // Wrap via env command to pass per-fixture mode/port/dir to self-reexec test binary
        RestartProbeSpec {
            command: "/usr/bin/env".to_string(),
            args: vec![
                format!("AXP_MOCK_CANDIDATE_MODE={mode}"),
                format!("AXP_MOCK_CANDIDATE_PORT={port}"),
                format!("AXP_MOCK_CANDIDATE_DIR={}", dir.display()),
                exe.to_string_lossy().into_owned(),
                "--exact".to_string(),
                "supervisor::tests::mock_candidate_helper".to_string(),
                "--nocapture".to_string(),
            ],
            endpoint: format!("http://127.0.0.1:{port}"),
            token: None,
            state_uri: "axp://doc/main".to_string(),
            startup_timeout_ms: 5000,
            mutate_capability: Some("doc.write".to_string()),
            mutate_params_template: Some(json!({})),
            mutation_value_field: Some("text".to_string()),
            expected_target_field: Some("text".to_string()),
            unaffected_uri: Some("axp://unaffected".to_string()),
            ephemeral_declared: false,
            candidate_commit_sha: Some("deadbeef".to_string()),
            assessment_run_id: Some(format!("test-{fixture_id}")),
            fixture_id: Some(fixture_id.to_string()),
            expired_grant_check_capability: Some("expired.admin".to_string()),
        }
    }

    #[test]
    fn refuses_disabled_grants_before_launch() {
        let mut spec = spec_for_mode("unsafe", "pos_01", 0, Path::new("."));
        spec.command = "not-a-real-command".to_owned();
        spec.args.push("--unsafe-disable-grants".into());
        assert!(
            run_supervised_restart_probe(&spec)
                .unwrap_err()
                .contains("ANAS-19.10")
        );
    }

    #[test]
    fn h_pos_01_durable_candidate_restores_value_and_artifact() {
        let dir = temp_dir("h_pos_01");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-POS-01", "pos_01", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("H-POS-01 should succeed");
        let ev = &outcome.recovery_evidence;
        assert!(ev.passed, "expected pass, got: {}", ev.detail);
        assert_eq!(ev.schema_version, "1.0");
        assert!(ev.child1_pid.is_some() && ev.child2_pid.is_some());
        assert_ne!(ev.child1_pid, ev.child2_pid);
        assert!(ev.mutation_verified_before_restart);
        assert!(ev.state_persisted);
        assert!(ev.artifact_persisted);
        assert!(ev.expired_permissions_not_restored);
        assert!(ev.failure_reason.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_01_unchanged_default_state_rejected() {
        let dir = temp_dir("h_neg_01");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-01", "neg_01", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(!ev.mutation_verified_before_restart);
        assert_eq!(
            ev.failure_reason.as_deref(),
            Some("mutation_not_verified_before_restart")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_02_lost_mutation_on_restart_rejected() {
        let dir = temp_dir("h_neg_02");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-02", "neg_02", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(ev.mutation_verified_before_restart);
        assert!(!ev.state_persisted);
        assert!(ev.artifact_persisted);
        assert_eq!(ev.failure_reason.as_deref(), Some("state_not_persisted"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_03_lost_artifact_rejected() {
        let dir = temp_dir("h_neg_03");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-03", "neg_03", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(ev.mutation_verified_before_restart);
        assert!(ev.state_persisted);
        assert!(!ev.artifact_persisted);
        assert_eq!(ev.failure_reason.as_deref(), Some("artifact_not_persisted"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_04_wrong_document_value_rejected() {
        let dir = temp_dir("h_neg_04");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-04", "neg_04", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(ev.mutation_verified_before_restart);
        assert!(!ev.state_persisted);
        assert!(ev.artifact_persisted);
        assert_eq!(ev.failure_reason.as_deref(), Some("state_not_persisted"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_05_stale_revision_rejected() {
        let dir = temp_dir("h_neg_05");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-05", "neg_05", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(ev.mutation_verified_before_restart);
        assert!(!ev.state_persisted);
        assert!(ev.pre_restart_rev.unwrap() > ev.post_restart_rev.unwrap());
        assert_eq!(
            ev.failure_reason.as_deref(),
            Some("stale_revision_restored")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_neg_06_occupied_endpoint_rejected_before_launch() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("occupy port");
        let port = listener.local_addr().unwrap().port();
        let spec = RestartProbeSpec {
            command: "/bin/false".to_string(),
            args: vec![],
            endpoint: format!("http://127.0.0.1:{port}"),
            token: None,
            state_uri: "axp://doc/main".to_string(),
            startup_timeout_ms: 1000,
            mutate_capability: None,
            mutate_params_template: None,
            mutation_value_field: None,
            expected_target_field: None,
            unaffected_uri: None,
            ephemeral_declared: false,
            candidate_commit_sha: None,
            assessment_run_id: Some("test-H-NEG-06".to_string()),
            fixture_id: Some("H-NEG-06".to_string()),
            expired_grant_check_capability: None,
        };
        let err = run_supervised_restart_probe(&spec)
            .expect_err("occupied endpoint must be rejected before launch");
        assert!(
            err.contains("endpoint_already_occupied"),
            "unexpected error: {err}"
        );
        drop(listener);
    }

    #[test]
    fn h_neg_07_expired_permissions_restored_rejected() {
        let dir = temp_dir("h_neg_07");
        let port = pick_unused_port();
        let spec = spec_for_mode("H-NEG-07", "neg_07", port, &dir);
        let outcome = run_supervised_restart_probe(&spec).expect("probe completes");
        let ev = &outcome.recovery_evidence;
        assert!(!ev.passed);
        assert!(ev.state_persisted);
        assert!(ev.artifact_persisted);
        assert!(!ev.expired_permissions_not_restored);
        assert_eq!(
            ev.failure_reason.as_deref(),
            Some("expired_permissions_restored")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_endpoint_scheme_and_occupancy_check() {
        use std::os::unix::net::UnixListener;

        assert!(validate_endpoint_scheme("unix://").is_err());
        assert!(validate_endpoint_scheme("ftp://127.0.0.1:21").is_err());

        let dir = temp_dir("unix_occ");
        let sock = dir.join("axp.sock");
        let ep = format!("unix://{}", sock.display());
        assert!(validate_endpoint_scheme(&ep).is_ok());
        assert!(!is_endpoint_reachable(&ep));

        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        assert!(is_endpoint_reachable(&ep));

        let spec = RestartProbeSpec {
            command: "/bin/true".to_string(),
            args: vec![],
            endpoint: ep.clone(),
            token: None,
            state_uri: "state://doc/main".to_string(),
            startup_timeout_ms: 1000,
            mutate_capability: None,
            mutate_params_template: None,
            mutation_value_field: None,
            expected_target_field: None,
            unaffected_uri: None,
            ephemeral_declared: false,
            candidate_commit_sha: None,
            assessment_run_id: Some("test-unix-occ".to_string()),
            fixture_id: Some("UNIX-OCC".to_string()),
            expired_grant_check_capability: None,
        };
        let err = run_supervised_restart_probe(&spec)
            .expect_err("occupied unix:// endpoint must be rejected before launch");
        assert!(
            err.contains("endpoint_already_occupied"),
            "unexpected error: {err}"
        );

        drop(listener);
        let _ = fs::remove_file(&sock);
        assert!(!is_endpoint_reachable(&ep));
        let _ = fs::remove_dir_all(&dir);
    }
}
