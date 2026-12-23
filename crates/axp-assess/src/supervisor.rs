//! Disposable process supervisor for local crash-restart verification (Section G).
//!
//! Kept strictly separate from the AXP-only observation channel:
//! - Spawns an isolated candidate process pointing at a disposable `--data-dir`
//! - Performs all state/artifact/job observations exclusively over AXP 1.0
//! - Terminates the process (simulating crash), restarts it against the same data directory,
//!   and verifies durable state content and artifact digest retention over AXP 1.0.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::probes::{AxpClient, SessionResourceSpec, read_state_snapshots};
use crate::trust::hex_encode;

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
}

fn default_startup_timeout_ms() -> u64 {
    5000
}

/// Result of a supervised crash-restart check over AXP 1.0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestartProbeOutcome {
    pub state_persisted: bool,
    pub artifact_persisted: bool,
    pub artifact_id: Option<String>,
    pub detail: String,
}

fn wait_for_endpoint_ready(
    endpoint: &str,
    token: Option<&str>,
    timeout_ms: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Ok(mut client) = AxpClient::new(endpoint, token, 2)
            && matches!(client.get_bytes("/.well-known/axp", &[]), Ok((200, _)))
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Err(format!(
        "candidate at {endpoint} did not become ready within {timeout_ms}ms"
    ))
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

/// Spawn candidate, snapshot state + upload disposable artifact over AXP, kill candidate,
/// restart candidate, and verify state content + artifact digest survive restart over AXP.
pub fn run_supervised_restart_probe(
    spec: &RestartProbeSpec,
) -> Result<RestartProbeOutcome, String> {
    let mut child1 = ChildGuard(Some(
        Command::new(&spec.command)
            .args(&spec.args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn candidate '{}': {e}", spec.command))?,
    ));
    wait_for_endpoint_ready(
        &spec.endpoint,
        spec.token.as_deref(),
        spec.startup_timeout_ms,
    )?;

    let mut c1 = AxpClient::new(&spec.endpoint, spec.token.as_deref(), 5)?;
    let ((_, open1), _) = c1.open_session_negotiated_pub(
        &SessionResourceSpec::ResourceFree,
        None,
        &["artifact.read(*)".to_string()],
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

    let before_snap = read_state_snapshots(&mut c1, &[spec.state_uri.as_str()], &tok1, &sid1);
    let before_val: Option<Value> = before_snap.get(&spec.state_uri).map(|(_, v)| v.clone());

    let probe_bytes = b"axp-assess-restart-durability-probe";
    let expected_sha = hex_encode(&Sha256::digest(probe_bytes));
    let auth1 = format!("Bearer {tok1}");
    let put_hdrs = [
        ("authorization", auth1.as_str()),
        ("x-axp-session-id", sid1.as_str()),
        ("content-type", "application/octet-stream"),
    ];
    let artifact_id = match c1.put_bytes("/artifacts", &put_hdrs, probe_bytes) {
        Ok((200 | 201, body)) => serde_json::from_str::<Value>(&body).ok().and_then(|v| {
            v.get("artifact_id")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .map(String::from)
        }),
        _ => None,
    };

    // Simulate crash by killing child1
    if let Some(mut c) = child1.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }

    // Restart candidate against the same disposable state
    let _child2 = ChildGuard(Some(
        Command::new(&spec.command)
            .args(&spec.args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("respawn candidate '{}': {e}", spec.command))?,
    ));
    wait_for_endpoint_ready(
        &spec.endpoint,
        spec.token.as_deref(),
        spec.startup_timeout_ms,
    )?;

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

    let after_snap = read_state_snapshots(&mut c2, &[spec.state_uri.as_str()], &tok2, &sid2);
    let after_val: Option<Value> = after_snap.get(&spec.state_uri).map(|(_, v)| v.clone());
    let state_persisted = before_val.is_some() && before_val == after_val;

    let artifact_persisted = if let Some(ref aid) = artifact_id {
        let auth2 = format!("Bearer {tok2}");
        let get_hdrs = [
            ("authorization", auth2.as_str()),
            ("x-axp-session-id", sid2.as_str()),
        ];
        matches!(
            c2.get_bytes(&format!("/artifacts/{aid}"), &get_hdrs),
            Ok((200, bytes)) if hex_encode(&Sha256::digest(&bytes)) == expected_sha
        )
    } else {
        false
    };

    Ok(RestartProbeOutcome {
        state_persisted,
        artifact_persisted,
        artifact_id,
        detail: format!(
            "state_persisted={state_persisted}, artifact_persisted={artifact_persisted}"
        ),
    })
}
