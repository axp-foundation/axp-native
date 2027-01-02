use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

struct MockAxpServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    calls: Arc<Mutex<Vec<String>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockAxpServer {
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(addr) = self.endpoint.strip_prefix("http://") {
            let _ = std::net::TcpStream::connect(addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_mock_axp_server(
    ui_tree_value: Value,
    ux_audit_value: Value,
    ui_tree_rev: u64,
    viewport_rev: u64,
) -> MockAxpServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().expect("mock addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls_bg = Arc::clone(&calls);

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
            let mut content_len = 0usize;
            loop {
                let mut hline = String::new();
                if reader.read_line(&mut hline).unwrap_or(0) == 0 {
                    break;
                }
                let t = hline.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body);
            }
            let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            calls_bg.lock().unwrap().push(method.to_string());

            let resp = match method {
                "state.list" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "uris": ["state://actor/ui-tree", "state://actor/ux-audit"]
                    }
                }),
                "state.read_batch" => {
                    let mut audit = ux_audit_value.clone();
                    if let Some(obj) = audit.as_object_mut() {
                        obj.insert("viewport_rev".to_string(), json!(viewport_rev));
                    }
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "entries": {
                                "state://actor/ui-tree": {
                                    "revision": ui_tree_rev,
                                    "value": ui_tree_value
                                },
                                "state://actor/ux-audit": {
                                    "revision": ui_tree_rev,
                                    "value": audit
                                }
                            }
                        }
                    })
                }
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("unexpected {method}") }
                }),
            };

            let resp_bytes = serde_json::to_vec(&resp).expect("serialize resp");
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_bytes.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&resp_bytes);
            let _ = stream.flush();
        }
    });

    MockAxpServer {
        endpoint: format!("http://{addr}"),
        stop,
        calls,
        handle: Some(handle),
    }
}

#[test]
fn check_ux_attached_via_profile_and_session_id_never_opens_or_closes() {
    let ui_tree = json!({
        "controls": [
            { "id": "save-btn", "role": "button", "label": "Save", "x": 16, "y": 16, "width": 120, "height": 48 }
        ]
    });
    let audit = json!({
        "blank_screen": false,
        "viewport": { "width": 1280, "height": 800 },
        "clipped_elements": []
    });
    let server = spawn_mock_axp_server(ui_tree, audit, 23, 8);
    let endpoint = server.endpoint.clone();
    let calls = Arc::clone(&server.calls);

    let tmp_dir = std::env::temp_dir().join(format!(
        "axp-assess-e2e-profile-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let profiles_dir = tmp_dir.join("profiles");
    fs::create_dir_all(&profiles_dir).expect("create profiles dir");

    let secret_profile_tok = "profile-secret-cap-token-xyz";
    let profile_path = profiles_dir.join("actor.json");
    fs::write(
        &profile_path,
        serde_json::to_string(&json!({
            "url": endpoint,
            "session_id": "sess-profile-42",
            "cap_token": secret_profile_tok
        }))
        .unwrap(),
    )
    .expect("write profile");

    let bin = env!("CARGO_BIN_EXE_axp-assess");
    let out_profile = Command::new(bin)
        .env("AXP_CLI_STATE_DIR", &tmp_dir)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .args(["check-ux", "--profile", "actor", "--json"])
        .output()
        .expect("run axp-assess --profile");

    let stdout = String::from_utf8_lossy(&out_profile.stdout);
    let stderr = String::from_utf8_lossy(&out_profile.stderr);
    assert!(
        out_profile.status.success(),
        "expected success; stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains(secret_profile_tok),
        "cap_token leaked in stdout"
    );
    assert!(
        !stderr.contains(secret_profile_tok),
        "cap_token leaked in stderr"
    );

    let rep: Value = serde_json::from_str(&stdout).expect("parse profile JSON report");
    assert_eq!(rep["status"], "pass");
    assert_eq!(rep["session_mode"], "attached");
    assert_eq!(rep["session_id"], "sess-profile-42");
    assert_eq!(rep["ui_tree_revision"], 23);
    assert_eq!(rep["viewport_rev"], 8);

    {
        let rec = calls.lock().unwrap();
        assert!(!rec.iter().any(|m| m == "session.open"), "{rec:?}");
        assert!(!rec.iter().any(|m| m == "session.close"), "{rec:?}");
    }

    // Now verify --session-id + --cap-token-file against the same live server.
    calls.lock().unwrap().clear();
    let tok_file = tmp_dir.join("cap-token.txt");
    let secret_file_tok = "file-secret-cap-token-abc";
    fs::write(&tok_file, format!("{secret_file_tok}\n")).expect("write cap token file");

    let out_sid = Command::new(bin)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .args([
            "check-ux",
            &endpoint,
            "--session-id",
            "sess-explicit-99",
            "--cap-token-file",
            tok_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run axp-assess --session-id");

    server.stop();
    let _ = fs::remove_dir_all(&tmp_dir);

    let stdout2 = String::from_utf8_lossy(&out_sid.stdout);
    let stderr2 = String::from_utf8_lossy(&out_sid.stderr);
    assert!(
        out_sid.status.success(),
        "expected success; stdout={stdout2} stderr={stderr2}"
    );
    assert!(
        !stdout2.contains(secret_file_tok),
        "cap_token leaked in stdout"
    );
    assert!(
        !stderr2.contains(secret_file_tok),
        "cap_token leaked in stderr"
    );

    let rep2: Value = serde_json::from_str(&stdout2).expect("parse session-id JSON report");
    assert_eq!(rep2["status"], "pass");
    assert_eq!(rep2["session_mode"], "attached");
    assert_eq!(rep2["session_id"], "sess-explicit-99");
    assert_eq!(rep2["ui_tree_revision"], 23);
    assert_eq!(rep2["viewport_rev"], 8);

    let rec2 = calls.lock().unwrap().clone();
    assert!(!rec2.iter().any(|m| m == "session.open"), "{rec2:?}");
    assert!(!rec2.iter().any(|m| m == "session.close"), "{rec2:?}");
}

#[test]
fn check_ux_empty_ui_tree_exit_code_respects_allow_empty_flag() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "axp-assess-e2e-empty-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp_dir).expect("create tmp dir");
    let ui_path = tmp_dir.join("empty-ui.json");
    fs::write(&ui_path, r#"{"controls": []}"#).expect("write empty ui");

    let bin = env!("CARGO_BIN_EXE_axp-assess");
    let out_default = Command::new(bin)
        .args(["check-ux", "--ui-tree", ui_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run empty check-ux");
    assert_eq!(out_default.status.code(), Some(1));
    let rep_default: Value = serde_json::from_slice(&out_default.stdout).unwrap();
    assert_eq!(
        rep_default["telemetry_integrity"]["status"],
        "insufficient_evidence"
    );
    assert_eq!(rep_default["status"], "insufficient_evidence");

    let out_allowed = Command::new(bin)
        .args([
            "check-ux",
            "--ui-tree",
            ui_path.to_str().unwrap(),
            "--allow-empty-ui-tree",
            "--json",
        ])
        .output()
        .expect("run empty allowed check-ux");
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(out_allowed.status.code(), Some(0));
    let rep_allowed: Value = serde_json::from_slice(&out_allowed.stdout).unwrap();
    assert_eq!(rep_allowed["telemetry_integrity"]["status"], "pass");
    assert_eq!(rep_allowed["status"], "pass");
}
