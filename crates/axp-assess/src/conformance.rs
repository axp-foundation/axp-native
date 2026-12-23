//! HI-1 (bound conformance execution/evidence), HI-2 (portable CI + branch protection evidence),
//! and HI-3 (isolated certification runner manifest + external harness boundary scan).

use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::probes::SessionResource;
use crate::trust::{EvidenceAuth, TrustPolicy, hex_encode, verify_evidence_auth};

/// Bound evidence from executing `axp-conformance` directly against the candidate endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceEvidence {
    pub schema_version: String,
    pub candidate_commit_sha: String,
    pub endpoint: String,
    pub protocol_version: String,
    #[serde(default)]
    pub negotiated_resources: Vec<SessionResource>,
    #[serde(default)]
    pub invoked_args: Vec<String>,
    /// Explicitly distinguishes protocol-only `--no-tools` runs from tested application actions.
    #[serde(default)]
    pub tool_coverage: String,
    pub runner_binary: String,
    pub runner_sha256: String,
    pub exit_code: i32,
    pub passed: bool,
    pub output_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EvidenceAuth>,
}

/// Portable CI execution + branch-protection evidence for HI-2 (GitHub Actions, GitLab CI, Buildkite, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiEvidence {
    pub schema_version: String,
    pub provider: String,
    pub repository: String,
    pub commit_sha: String,
    pub workflow: String,
    pub run_id: String,
    pub conformance_job_passed: bool,
    pub required_for_release_branch: bool,
    #[serde(default)]
    pub branch_protection_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EvidenceAuth>,
}

impl ConformanceEvidence {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.auth = None;
        serde_json::to_vec(&unsigned).unwrap_or_default()
    }
}

impl CiEvidence {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.auth = None;
        serde_json::to_vec(&unsigned).unwrap_or_default()
    }
}

/// Auditable isolated runner manifest for HI-3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationManifest {
    pub runner_binary: String,
    pub runner_sha256: String,
    pub forbidden_harness_detected: bool,
    pub findings: Vec<String>,
}

/// Execute a pinned `axp-conformance` binary directly against `endpoint` and bind its result
/// to `candidate_commit_sha` and the runner binary's SHA-256 digest.
#[allow(clippy::too_many_arguments)]
pub fn run_pinned_conformance(
    conformance_bin: &Path,
    endpoint: &str,
    workspace: &str,
    negotiated_resources: &[SessionResource],
    extra_args: &[String],
    token: Option<&str>,
    candidate_commit_sha: &str,
    timeout_secs: u64,
) -> Result<ConformanceEvidence, String> {
    let bin_bytes = fs::read(conformance_bin)
        .map_err(|e| format!("read conformance binary {}: {e}", conformance_bin.display()))?;
    let runner_sha256 = format!("sha256:{}", hex_encode(&Sha256::digest(&bin_bytes)));

    // If the candidate serves over `unix://`, spin up an ephemeral loopback TCP->Unix bridge
    // so `axp-conformance` (HTTP-only client) can test Unix-socket candidates without `socat`.
    #[cfg(unix)]
    let (_bridge_stop, target_url) = if let Some(sock_path) = endpoint.strip_prefix("unix://") {
        let (stop, url) = spawn_unix_tcp_bridge(sock_path)?;
        (Some(stop), url)
    } else {
        (None, endpoint.to_string())
    };
    #[cfg(not(unix))]
    let target_url = endpoint.to_string();

    let mut invoked_args = vec!["--url".to_string(), endpoint.to_string()];
    let mut cmd = Command::new(conformance_bin);
    cmd.arg("--url").arg(&target_url);

    // Propagate exact negotiated AXP 1.0 resources (`--no-resources`, `--resource <kind>:<id>`,
    // or `--workspace <dir>`) instead of unconditionally forcing a workspace resource.
    if negotiated_resources.is_empty() {
        invoked_args.push("--no-resources".to_string());
        cmd.arg("--no-resources");
    } else {
        for r in negotiated_resources {
            if r.kind == "workspace" {
                let effective_ws = if Path::new(&r.id).is_dir() {
                    r.id.clone()
                } else if Path::new(workspace).is_dir() {
                    workspace.to_string()
                } else {
                    let tmp =
                        std::env::temp_dir().join(format!("axp-conf-ws-{}", std::process::id()));
                    let _ = fs::create_dir_all(&tmp);
                    tmp.display().to_string()
                };
                invoked_args.push("--workspace".to_string());
                invoked_args.push(effective_ws.clone());
                cmd.arg("--workspace").arg(&effective_ws);
            } else {
                let spec = format!("{}:{}", r.kind, r.id);
                invoked_args.push("--resource".to_string());
                invoked_args.push(spec.clone());
                cmd.arg("--resource").arg(&spec);
            }
        }
    }

    invoked_args.push("--timeout-secs".to_string());
    invoked_args.push(timeout_secs.to_string());
    cmd.arg("--timeout-secs").arg(timeout_secs.to_string());
    if let Some(tok) = token {
        cmd.arg("--token").arg(tok);
    }
    for arg in extra_args {
        invoked_args.push(arg.clone());
        cmd.arg(arg);
    }
    let tool_coverage = if extra_args.iter().any(|a| a == "--no-tools") {
        "protocol_only_no_tools".to_string()
    } else {
        "with_application_tools".to_string()
    };
    let output = cmd
        .output()
        .map_err(|e| format!("execute {}: {e}", conformance_bin.display()))?;

    #[cfg(unix)]
    if let Some(stop) = _bridge_stop {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    let mut combined = output.stdout.clone();
    combined.extend_from_slice(&output.stderr);
    let output_sha256 = format!("sha256:{}", hex_encode(&Sha256::digest(&combined)));
    let exit_code = output.status.code().unwrap_or(-1);

    Ok(ConformanceEvidence {
        schema_version: "1.0".to_string(),
        candidate_commit_sha: candidate_commit_sha.to_string(),
        endpoint: endpoint.to_string(),
        protocol_version: "1.0.0".to_string(),
        negotiated_resources: negotiated_resources.to_vec(),
        invoked_args,
        tool_coverage,
        runner_binary: conformance_bin.display().to_string(),
        runner_sha256,
        exit_code,
        passed: exit_code == 0,
        output_sha256,
        auth: None,
    })
}

#[cfg(unix)]
fn spawn_unix_tcp_bridge(
    sock_path: &str,
) -> Result<(std::sync::Arc<std::sync::atomic::AtomicBool>, String), String> {
    use std::io;
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback bridge: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("bridge local_addr: {e}"))?
        .port();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let sock = sock_path.to_string();
    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let s = sock.clone();
                    std::thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        if let Ok(mut unix) = UnixStream::connect(&s)
                            && let (Ok(mut tcp_r), Ok(mut unix_w)) =
                                (tcp.try_clone(), unix.try_clone())
                        {
                            let t = std::thread::spawn(move || {
                                let _ = io::copy(&mut tcp_r, &mut unix_w);
                                let _ = unix_w.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = io::copy(&mut unix, &mut tcp);
                            let _ = tcp.shutdown(std::net::Shutdown::Write);
                            let _ = t.join();
                        }
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    Ok((stop, format!("http://127.0.0.1:{port}")))
}

/// Validate a `ConformanceEvidence` record against the assessed candidate commit, protocol,
/// and (when provided) verifier-controlled `TrustPolicy`.
pub fn validate_conformance_evidence(
    ev: &ConformanceEvidence,
    expected_commit_sha: &str,
    policy: Option<&TrustPolicy>,
    now_unix: u64,
) -> Result<(), String> {
    if ev.schema_version != "1.0" {
        return Err(format!(
            "unsupported conformance evidence schema '{}'",
            ev.schema_version
        ));
    }
    if ev.protocol_version != "1.0.0" {
        return Err(format!(
            "conformance protocol '{}' != 1.0.0",
            ev.protocol_version
        ));
    }
    if ev.candidate_commit_sha != expected_commit_sha {
        return Err(format!(
            "conformance evidence commit '{}' does not match candidate '{}'",
            ev.candidate_commit_sha, expected_commit_sha
        ));
    }
    if !ev.runner_sha256.starts_with("sha256:") || ev.runner_sha256.len() != 71 {
        return Err("conformance evidence missing valid runner_sha256".to_string());
    }
    if !ev.passed || ev.exit_code != 0 {
        return Err(format!(
            "conformance run failed (exit_code={})",
            ev.exit_code
        ));
    }
    if let Some(pol) = policy {
        let auth = ev.auth.as_ref().ok_or_else(|| {
            "conformance evidence is unsigned; verifier trust policy requires authenticated evidence"
                .to_string()
        })?;
        verify_evidence_auth(&ev.canonical_payload(), auth, pol, now_unix)?;
    }
    Ok(())
}

/// Validate portable CI + branch-protection evidence for HI-2 (with optional `TrustPolicy` authentication).
pub fn validate_ci_evidence(
    ev: &CiEvidence,
    expected_commit_sha: &str,
    policy: Option<&TrustPolicy>,
    now_unix: u64,
) -> Result<(), String> {
    if ev.schema_version != "1.0" {
        return Err(format!(
            "unsupported CI evidence schema '{}'",
            ev.schema_version
        ));
    }
    if ev.commit_sha != expected_commit_sha {
        return Err(format!(
            "CI evidence commit '{}' does not match candidate '{}'",
            ev.commit_sha, expected_commit_sha
        ));
    }
    if ev.provider.trim().is_empty() || ev.workflow.trim().is_empty() || ev.run_id.trim().is_empty()
    {
        return Err("CI evidence missing provider, workflow, or run_id".to_string());
    }
    if !ev.conformance_job_passed {
        return Err("CI conformance job did not pass".to_string());
    }
    if !ev.required_for_release_branch || !ev.branch_protection_verified {
        return Err(
            "CI conformance job is not verified as a required status check on the release branch"
                .to_string(),
        );
    }
    if let Some(pol) = policy {
        let auth = ev.auth.as_ref().ok_or_else(|| {
            "CI evidence is unsigned; verifier trust policy requires authenticated evidence"
                .to_string()
        })?;
        verify_evidence_auth(&ev.canonical_payload(), auth, pol, now_unix)?;
    }
    Ok(())
}

/// Audit a repository's CI audit/certification workflows (separate from ordinary developer tests)
/// for forbidden external UI/media harnesses (`HI-3`).
pub fn audit_repo_external_harness(repo_root: &Path) -> IsolationManifest {
    let exe_path = std::env::current_exe().ok();
    let runner_binary = exe_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "axp-assess".to_string());
    let runner_sha256 = exe_path
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .map(|b| format!("sha256:{}", hex_encode(&Sha256::digest(&b))))
        .unwrap_or_else(|| "unknown".to_string());

    let forbidden = [
        "playwright",
        "puppeteer",
        "selenium",
        "chromedriver",
        "geckodriver",
        "xdotool",
        "ydotool",
        "chromedp",
    ];
    let mut findings = Vec::new();
    let wf_dir = repo_root.join(".github").join("workflows");
    if let Ok(entries) = fs::read_dir(&wf_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if ext != "yml" && ext != "yaml" {
                continue;
            }
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            let lower = text.to_ascii_lowercase();
            // Only inspect workflows that invoke axp-assess / axp-conformance (certification workflows),
            // leaving ordinary developer test workflows untouched per PLATINUM §1.1.
            if lower.contains("axp-assess") || lower.contains("axp-conformance") {
                for tool in forbidden {
                    if lower.contains(tool) {
                        findings.push(format!(
                            "{}: certification workflow references forbidden external harness '{tool}'",
                            p.file_name().and_then(|n| n.to_str()).unwrap_or("workflow")
                        ));
                    }
                }
            }
        }
    }

    IsolationManifest {
        runner_binary,
        runner_sha256,
        forbidden_harness_detected: !findings.is_empty(),
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conformance_and_ci_evidence_valid_and_defective_pairs() {
        let sha = "a".repeat(40);
        let good_conf = ConformanceEvidence {
            schema_version: "1.0".to_string(),
            candidate_commit_sha: sha.clone(),
            endpoint: "http://127.0.0.1:7777".to_string(),
            protocol_version: "1.0.0".to_string(),
            negotiated_resources: Vec::new(),
            invoked_args: Vec::new(),
            tool_coverage: "with_application_tools".to_string(),
            runner_binary: "/usr/bin/axp-conformance".to_string(),
            runner_sha256: format!("sha256:{}", "b".repeat(64)),
            exit_code: 0,
            passed: true,
            output_sha256: format!("sha256:{}", "c".repeat(64)),
            auth: None,
        };
        assert!(validate_conformance_evidence(&good_conf, &sha, None, 0).is_ok());
        assert!(validate_conformance_evidence(&good_conf, &"d".repeat(40), None, 0).is_err());

        // Authenticated evidence pair with TrustPolicy
        let sk_hex = crate::trust::hex_encode(&[0x55u8; 32]);
        let mut signed_conf = good_conf.clone();
        let auth = crate::trust::sign_evidence_payload(
            &signed_conf.canonical_payload(),
            &sk_hex,
            "ci-key-1",
        )
        .unwrap();
        let pub_hex = auth.public_key.clone();
        signed_conf.auth = Some(auth);
        let pol = crate::trust::TrustPolicy {
            policy_version: "1.0".to_string(),
            require_non_expired: true,
            allow_self_assessed: true,
            revoked_key_ids: vec![],
            revoked_digests: vec![],
            trusted_signers: vec![crate::trust::TrustedSigner {
                key_id: "ci-key-1".to_string(),
                public_key: pub_hex,
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_projects: vec!["*".to_string()],
                allowed_workflows: vec!["*".to_string()],
                not_before: None,
                not_after: None,
                revoked: false,
            }],
        };
        assert!(validate_conformance_evidence(&signed_conf, &sha, Some(&pol), 1000).is_ok());
        // Unsigned conformance evidence MUST fail when TrustPolicy is active!
        assert!(validate_conformance_evidence(&good_conf, &sha, Some(&pol), 1000).is_err());
        // Tampered conformance evidence MUST fail signature verification!
        let mut tampered_conf = signed_conf.clone();
        tampered_conf.endpoint = "http://evil.local".to_string();
        assert!(validate_conformance_evidence(&tampered_conf, &sha, Some(&pol), 1000).is_err());

        let mut good_ci = CiEvidence {
            schema_version: "1.0".to_string(),
            provider: "github_actions".to_string(),
            repository: "axp-foundation/demo".to_string(),
            commit_sha: sha.clone(),
            workflow: "ci.yml".to_string(),
            run_id: "99123".to_string(),
            conformance_job_passed: true,
            required_for_release_branch: true,
            branch_protection_verified: true,
            auth: None,
        };
        assert!(validate_ci_evidence(&good_ci, &sha, None, 0).is_ok());
        assert!(validate_ci_evidence(&good_ci, &sha, Some(&pol), 1000).is_err());
        good_ci.auth = Some(
            crate::trust::sign_evidence_payload(&good_ci.canonical_payload(), &sk_hex, "ci-key-1")
                .unwrap(),
        );
        assert!(validate_ci_evidence(&good_ci, &sha, Some(&pol), 1000).is_ok());

        let mut optional_ci = good_ci.clone();
        optional_ci.required_for_release_branch = false;
        assert!(validate_ci_evidence(&optional_ci, &sha, None, 0).is_err());

        let mut failed_ci = good_ci;
        failed_ci.conformance_job_passed = false;
        assert!(validate_ci_evidence(&failed_ci, &sha, None, 0).is_err());
    }

    #[test]
    fn pinned_conformance_propagates_no_resources_and_typed_resources() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script =
                std::env::temp_dir().join(format!("axp-fake-conf-args-{}.sh", std::process::id()));
            fs::write(&script, "#!/bin/sh\necho \"$@\"\nexit 0\n").unwrap();
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();

            let ev_rf = run_pinned_conformance(
                &script,
                "http://127.0.0.1:19999",
                "/tmp",
                &[],
                &["--no-tools".to_string()],
                None,
                "a".repeat(40).as_str(),
                5,
            )
            .unwrap();
            assert!(ev_rf.invoked_args.contains(&"--no-resources".to_string()));
            assert!(!ev_rf.invoked_args.contains(&"--workspace".to_string()));
            assert_eq!(ev_rf.tool_coverage, "protocol_only_no_tools");

            let ev_typed = run_pinned_conformance(
                &script,
                "http://127.0.0.1:19999",
                "/tmp",
                &[SessionResource {
                    kind: "project".to_string(),
                    id: "calibr-demo".to_string(),
                }],
                &[],
                None,
                "a".repeat(40).as_str(),
                5,
            )
            .unwrap();
            assert!(ev_typed.invoked_args.contains(&"--resource".to_string()));
            assert!(
                ev_typed
                    .invoked_args
                    .contains(&"project:calibr-demo".to_string())
            );
            assert!(!ev_typed.invoked_args.contains(&"--workspace".to_string()));
            assert_eq!(ev_typed.tool_coverage, "with_application_tools");

            let _ = fs::remove_file(&script);
        }
    }

    #[test]
    fn external_harness_audit_separates_cert_workflow_from_dev_tests() {
        let dir = std::env::temp_dir().join(format!("axp-hi3-test-{}", std::process::id()));
        let wf = dir.join(".github").join("workflows");
        fs::create_dir_all(&wf).unwrap();
        // Ordinary dev test using playwright is allowed when NOT an AXP cert workflow.
        fs::write(
            wf.join("dev-e2e.yml"),
            "jobs:\n  e2e:\n    steps:\n      - run: npx playwright test\n",
        )
        .unwrap();
        let clean = audit_repo_external_harness(&dir);
        assert!(!clean.forbidden_harness_detected);

        // Certification workflow using playwright is forbidden!
        fs::write(wf.join("cert.yml"), "jobs:\n  cert:\n    steps:\n      - run: axp-assess test http://127.0.0.1:7777\n      - run: npx playwright test\n").unwrap();
        let dirty = audit_repo_external_harness(&dir);
        assert!(dirty.forbidden_harness_detected);
        let _ = fs::remove_dir_all(&dir);
    }
}
