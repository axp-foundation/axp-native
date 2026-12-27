//! Obligation-specific paired positive + negative regression fixtures for ALL 51 rubric checks
//! across D1..D10, plus semantic mutation verification (`already_satisfied` vs `changed`) and
//! candidate/rubric/run/resource binding enforcement.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::probes::tests::{
    MockDefects, base_test_opts, find_check_evidence, find_check_status, spawn_mock_axp_server,
};
use crate::probes::{SessionResourceSpec, run_live_probes};
use crate::scenarios::{ScenarioRunContext, ScenarioSuite, run_scenario_suite_with_context};

fn write_temp_json(prefix: &str, val: &Value) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "axp-reg-{prefix}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::write(&p, serde_json::to_string(val).unwrap()).unwrap();
    p
}

fn full_passing_self_audit() -> Value {
    json!({
        "scenarios_run": 4,
        "scenarios_passed": 4,
        "total_jobs": 10,
        "failed_jobs": 0,
        "retry_count": 0,
        "schema_errors": 0,
        "stub_count": 0,
        "ui_tree_measured": true,
        "capture_redacted_before_crop": true,
        "perception_checks_passed": 3,
        "stream_resume_verified": true,
        "job_lifecycle_verified": true,
        "job_attach_verified": true,
        "idempotency_verified": true,
        "durable_restart_verified": true,
        "undo_verified": true,
        "co_driving_verified": true,
        "enforced_by": "os"
    })
}

pub(crate) fn full_passing_external_evidence() -> serde_json::Value {
    let rubric = crate::trust::rubric_digest_sha256();
    json!({
        "schema_version": "1.0",
        "runner_id": "axp-external-runner-v1",
        "candidate_commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "assessment_run_id": "run-regress-ext-1",
        "rubric_digest": rubric,
        "scenario_suite_sha256": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "timestamp_utc": "2026-12-23T00:00:00Z",
        "blind_agent_runs": [
            {
                "scenario_id": "sc-1",
                "definition_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                "fixture_id": "fix-1",
                "attempt_id": "att-1",
                "session_id": "sess-ext-1",
                "is_retry": false,
                "discovered_without_docs": true,
                "contextual_next_action_used": true,
                "independent_checker_expected": {"ok": true},
                "independent_checker_observed": {"ok": true},
                "jobs": [{
                    "job_id": "j-1",
                    "capability": "demo.doc.edit",
                    "terminal_status": "exited",
                    "schema_error": false,
                    "latency_ms": 12.0,
                    "raw_observations": [{"uri": "state://app/doc", "val": "v1"}]
                }],
                "claimed_passed": true
            },
            {
                "scenario_id": "sc-2",
                "definition_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
                "fixture_id": "fix-2",
                "attempt_id": "att-2",
                "session_id": "sess-ext-2",
                "is_retry": false,
                "discovered_without_docs": true,
                "contextual_next_action_used": true,
                "independent_checker_expected": {"ok": true},
                "independent_checker_observed": {"ok": true},
                "jobs": [{
                    "job_id": "j-2",
                    "capability": "demo.ui.inspect",
                    "terminal_status": "exited",
                    "schema_error": false,
                    "latency_ms": 15.0,
                    "raw_observations": [{"uri": "state://app/ui", "val": "v2"}]
                }],
                "claimed_passed": true
            },
            {
                "scenario_id": "sc-3",
                "definition_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000003",
                "fixture_id": "fix-3",
                "attempt_id": "att-3",
                "session_id": "sess-ext-3",
                "is_retry": false,
                "discovered_without_docs": true,
                "contextual_next_action_used": true,
                "independent_checker_expected": {"ok": true},
                "independent_checker_observed": {"ok": true},
                "jobs": [{
                    "job_id": "j-3",
                    "capability": "demo.doc.edit",
                    "terminal_status": "exited",
                    "schema_error": false,
                    "latency_ms": 18.0,
                    "raw_observations": [{"uri": "state://app/doc", "val": "v3"}]
                }],
                "claimed_passed": true
            }
        ],
        "gui_perception_runs": [{
            "artifact_id": "art-gui-1",
            "artifact_sha256": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "frame_id": "frame-1",
            "revision": 2,
            "observed_geometry": [{"x": 0.0, "y": 0.0, "width": 800.0, "height": 600.0}],
            "redacted_regions_verified": true,
            "mask_before_crop_hash_distinct": true,
            "perception_expected": {"visible": true},
            "perception_observed": {"visible": true},
            "claimed_passed": true
        }],
        "interaction_runs": [
            {
                "kind": "job_lifecycle",
                "session_id": "sess-int-1",
                "ordered_events": [
                    {"seq": 1, "actor": "agent", "job_id": "jl-1", "timestamp_ms": 100, "state_before": {"status": "running"}, "state_after": {"status": "running"}, "outcome": "running"},
                    {"seq": 2, "actor": "agent", "job_id": "jl-1", "timestamp_ms": 120, "state_before": {"status": "running"}, "state_after": {"status": "exited"}, "outcome": "exited"}
                ],
                "claimed_passed": true
            },
            {
                "kind": "concurrency",
                "session_id": "sess-int-2",
                "ordered_events": [
                    {"seq": 1, "actor": "agent", "job_id": "c-1", "timestamp_ms": 200, "state_before": {"v": 1}, "state_after": {"v": 2}, "outcome": "exited"},
                    {"seq": 2, "actor": "agent", "job_id": "c-2", "timestamp_ms": 210, "state_before": {"v": 2}, "state_after": {"v": 3}, "outcome": "exited"}
                ],
                "claimed_passed": true
            },
            {
                "kind": "co_driving",
                "session_id": "sess-int-3",
                "ordered_events": [
                    {"seq": 1, "actor": "human", "job_id": "cd-1", "timestamp_ms": 300, "state_before": {"owner": "human"}, "state_after": {"owner": "human"}, "outcome": "yielded"},
                    {"seq": 2, "actor": "agent", "job_id": "cd-2", "timestamp_ms": 350, "state_before": {"owner": "idle"}, "state_after": {"owner": "idle"}, "outcome": "exited"}
                ],
                "claimed_passed": true
            }
        ]
    })
}

#[test]
fn regress_d1_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d1-sa-ok", &full_passing_self_audit());
    let manifest_dir = std::env::temp_dir().join(format!("axp-reg-d1-dir-{}", std::process::id()));
    let _ = fs::create_dir_all(&manifest_dir);
    let manifest_ok = manifest_dir.join("manifest.json");
    fs::write(
        &manifest_ok,
        serde_json::to_string(&json!({
            "schema_version": "1.0",
            "endpoint": "http://127.0.0.1:7777",
            "protocol_version": "1.0.0"
        }))
        .unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&manifest_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&manifest_ok, fs::Permissions::from_mode(0o600));
    }

    let ext_ok = write_temp_json("d1-ext-ok", &full_passing_external_evidence());
    // Positive baseline
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    opts.manifest_path = Some(manifest_ok.clone());
    opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&opts).unwrap();
    let _ = fs::remove_file(&ext_ok);
    assert_eq!(
        find_check_status(&rep, "D1", "d1.l0_discovery_document"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D1", "d1.session_open_profiles"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D1", "d1.lazy_index_and_describe"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D1", "d1.local_endpoint_manifest"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D1", "d1.blind_discovery_success"),
        "pass"
    );
    drop(clean);

    // Negative: d1.l0_discovery_document
    let d_disc = spawn_mock_axp_server(MockDefects {
        omit_discovery_protocol: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_disc.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D1", "d1.l0_discovery_document"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D1", "d1.l0_discovery_document").contains("GET /"));
    drop(d_disc);

    // Negative: d1.session_open_profiles
    let d_prof = spawn_mock_axp_server(MockDefects {
        omit_state_profile: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_prof.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D1", "d1.session_open_profiles"),
        "fail"
    );
    drop(d_prof);

    // Negative: d1.lazy_index_and_describe
    let d_idx = spawn_mock_axp_server(MockDefects {
        empty_axp_index: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_idx.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D1", "d1.lazy_index_and_describe"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D1", "d1.lazy_index_and_describe").contains("0/0"));
    drop(d_idx);

    // Negative: d1.local_endpoint_manifest + d1.blind_discovery_success (no manifest, no self-audit)
    let clean2 = spawn_mock_axp_server(MockDefects::default());
    let r = run_live_probes(&base_test_opts(clean2.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D1", "d1.local_endpoint_manifest"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D1", "d1.local_endpoint_manifest").contains("0700/0600"));
    assert_eq!(
        find_check_status(&r, "D1", "d1.blind_discovery_success"),
        "unverified"
    );
    assert!(
        find_check_evidence(&r, "D1", "d1.blind_discovery_success").contains("external_evidence=")
    );
    drop(clean2);

    let _ = fs::remove_file(sa_ok);
    let _ = fs::remove_dir_all(manifest_dir);
}

#[test]
fn regress_d2_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d2-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);
    assert_eq!(
        find_check_status(&rep, "D2", "d2.typed_capability_schemas"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D2", "d2.capability_annotations"),
        "pass"
    );
    // Section A1: Without an explicit --fixture-plan, inventory-only discovery dispatches ZERO
    // read_only/dry_run job.start calls and reports `unverified`.
    assert_eq!(
        find_check_status(&rep, "D2", "d2.mutation_safety_contracts"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D2", "d2.semantic_execution_coverage"),
        "pass"
    );
    drop(clean);

    // Negative: d2.typed_capability_schemas
    let d_sch = spawn_mock_axp_server(MockDefects {
        non_strict_schema: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_sch.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D2", "d2.typed_capability_schemas"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D2", "d2.typed_capability_schemas").contains("0/2"));
    drop(d_sch);

    // Negative: d2.capability_annotations
    let d_ann = spawn_mock_axp_server(MockDefects {
        omit_annotations: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_ann.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D2", "d2.capability_annotations"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D2", "d2.capability_annotations").contains("0/2"));
    drop(d_ann);

    // Negative: d2.semantic_execution_coverage (no self-audit)
    let clean2 = spawn_mock_axp_server(MockDefects::default());
    let r = run_live_probes(&base_test_opts(clean2.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D2", "d2.semantic_execution_coverage"),
        "unverified"
    );
    assert!(
        find_check_evidence(&r, "D2", "d2.semantic_execution_coverage")
            .contains("external_evidence=")
    );
    drop(clean2);

    let _ = fs::remove_file(sa_ok);
}

#[test]
fn regress_d3_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d3-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);
    assert_eq!(
        find_check_status(&rep, "D3", "d3.state_uri_addressing"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D3", "d3.monotonic_revisions"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D3", "d3.resumable_state_subscribe"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D3", "d3.measured_ui_tree_projection"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D3", "d3.unified_state_coherence"),
        "unverified"
    );
    drop(clean);

    // Negative: d3.measured_ui_tree_projection (zero-area UI tree)
    let d_ui = spawn_mock_axp_server(MockDefects {
        zero_area_ui_tree: true,
        ..Default::default()
    });
    let r_ui =
        run_live_probes(&base_test_opts(d_ui.endpoint.clone(), Some(sa_ok.clone()))).unwrap();
    assert_eq!(
        find_check_status(&r_ui, "D3", "d3.measured_ui_tree_projection"),
        "fail"
    );
    drop(d_ui);
    let _ = fs::remove_file(sa_ok);

    // Negative: d3.unified_state_coherence (same revision, divergent content across sessions)
    let d_coh = spawn_mock_axp_server(MockDefects {
        same_rev_divergent_content: true,
        ..Default::default()
    });
    let r_coh = run_live_probes(&base_test_opts(d_coh.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r_coh, "D3", "d3.unified_state_coherence"),
        "fail"
    );
    drop(d_coh);

    // Negative: d3.state_uri_addressing
    let d_list = spawn_mock_axp_server(MockDefects {
        empty_state_list: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_list.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D3", "d3.state_uri_addressing"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D3", "d3.state_uri_addressing").contains("0 state URIs"));
    drop(d_list);

    // Negative: d3.monotonic_revisions
    let d_rev = spawn_mock_axp_server(MockDefects {
        omit_state_revisions: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_rev.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D3", "d3.monotonic_revisions"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D3", "d3.monotonic_revisions").contains("false"));
    drop(d_rev);

    // Negative: d3.resumable_state_subscribe
    let d_sse = spawn_mock_axp_server(MockDefects {
        reject_state_subscribe: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_sse.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D3", "d3.resumable_state_subscribe"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D3", "d3.resumable_state_subscribe").contains("false"));
    drop(d_sse);
}

#[test]
fn regress_d4_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d4-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);
    assert_eq!(
        find_check_status(&rep, "D4", "d4.runtime_schema_introspection"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D4", "d4.typed_failure_diagnostics"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D4", "d4.constraint_and_unit_metadata"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D4", "d4.contextual_next_actions"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D4", "d4.zero_docs_onboarding"),
        "pass"
    );
    drop(clean);

    // Negative: d4.runtime_schema_introspection
    let d_desc = spawn_mock_axp_server(MockDefects {
        bad_cap_description: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_desc.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D4", "d4.runtime_schema_introspection"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D4", "d4.runtime_schema_introspection").contains("0/2"));
    drop(d_desc);

    // Negative: d4.typed_failure_diagnostics
    let d_rpc = spawn_mock_axp_server(MockDefects {
        accept_bad_jsonrpc: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_rpc.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D4", "d4.typed_failure_diagnostics"),
        "fail"
    );
    assert!(
        find_check_evidence(&r, "D4", "d4.typed_failure_diagnostics")
            .contains("bad_jsonrpc_rejected=false")
    );
    drop(d_rpc);

    // Negative: d4.constraint_and_unit_metadata
    let d_meta = spawn_mock_axp_server(MockDefects {
        non_strict_schema: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_meta.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D4", "d4.constraint_and_unit_metadata"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D4", "d4.constraint_and_unit_metadata").contains("0 strict"));
    drop(d_meta);

    // Negative: d4.contextual_next_actions + d4.zero_docs_onboarding (no self-audit)
    let clean2 = spawn_mock_axp_server(MockDefects::default());
    let r = run_live_probes(&base_test_opts(clean2.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D4", "d4.contextual_next_actions"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r, "D4", "d4.zero_docs_onboarding"),
        "unverified"
    );
    drop(clean2);

    let _ = fs::remove_file(sa_ok);
}

#[test]
fn regress_d5_all_checks_paired_positive_and_negative() {
    // Sections A & E: Without an explicit --fixture-plan, default discovery dispatches ZERO
    // unsolicited effectful probes and self-audit booleans NEVER upgrade Unverified to Pass.
    // Full behavioural positive+negative D5 pairs are in `work_order_tests::test_section_c_*`.
    let sa_ok = write_temp_json("d5-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);
    assert_eq!(
        find_check_status(&rep, "D5", "d5.job_lifecycle_contract"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.resumable_job_attach"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.nonblocking_control_calls"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.timeouts_and_idempotency"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D5", "d5.concurrent_job_resilience"),
        "pass"
    );
    drop(clean);
    let _ = fs::remove_file(sa_ok);
}

#[test]
fn regress_d6_d7_d8_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d678-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);

    // Positive D6
    assert_eq!(
        find_check_status(&rep, "D6", "d6.zero_external_harness"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D6", "d6.artifact_offloaded_media"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D6", "d6.frame_locked_masked_capture"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D6", "d6.deterministic_perception_metrics"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D6", "d6.independent_checker_audit"),
        "pass"
    );

    // Section E: Without an explicit --fixture-plan, behavioural D7/D8 checks remain `unverified`
    // even when self-audit claims true. Full behavioural pairs are in `work_order_tests::test_section_d_*`.
    assert_eq!(
        find_check_status(&rep, "D7", "d7.reversible_mutations"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D7", "d7.atomic_writes_and_conflicts"),
        "unverified"
    );
    // Amendment 8: Missing durability / recovery evidence MUST remain `unverified` (never free `pass` or forged `not_applicable`).
    assert_eq!(
        find_check_status(&rep, "D7", "d7.crash_safe_artifact_refs"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D7", "d7.rollback_and_restart_audit"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.standard_presence_uri"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.human_priority_handoff"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.approval_staging_and_respond"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.opaque_element_handles"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&rep, "D8", "d8.co_driving_conflict_audit"),
        "pass"
    );

    // Negative D6/D7/D8 without self-audit (V2 self-audit-backed checks fail cleanly)
    let r_no_sa = run_live_probes(&base_test_opts(clean.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r_no_sa, "D6", "d6.frame_locked_masked_capture"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D6", "d6.deterministic_perception_metrics"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D6", "d6.independent_checker_audit"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D7", "d7.durable_session_persistence"),
        "fail"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D7", "d7.rollback_and_restart_audit"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D8", "d8.co_driving_conflict_audit"),
        "unverified"
    );
    drop(clean);

    // V3 Behavioural Negative (IDENTICAL lying self-audit): d8.standard_presence_uri
    let d_pres = spawn_mock_axp_server(MockDefects {
        omit_presence_uri: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(
        d_pres.endpoint.clone(),
        Some(sa_ok.clone()),
    ))
    .unwrap();
    assert_eq!(
        find_check_status(&r, "D8", "d8.standard_presence_uri"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D8", "d8.standard_presence_uri").contains("false"));
    drop(d_pres);

    let _ = fs::remove_file(sa_ok);
}

#[test]
fn regress_d9_d10_all_checks_paired_positive_and_negative() {
    let sa_ok = write_temp_json("d910-sa-ok", &full_passing_self_audit());
    let ext_ok = write_temp_json("ext-ok-reg", &full_passing_external_evidence());
    let clean = spawn_mock_axp_server(MockDefects::default());
    let mut pos_opts = base_test_opts(clean.endpoint.clone(), Some(sa_ok.clone()));
    pos_opts.external_evidence_path = Some(ext_ok.clone());
    let rep = run_live_probes(&pos_opts).unwrap();
    let _ = fs::remove_file(&ext_ok);

    // Positive D9
    assert_eq!(
        find_check_status(&rep, "D9", "d9.transport_and_origin_auth"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D9", "d9.grants_and_delegation"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D9", "d9.honest_enforced_by_and_sandbox"),
        "pass"
    );
    assert_eq!(find_check_status(&rep, "D9", "d9.mask_before_crop"), "pass");
    assert_eq!(
        find_check_status(&rep, "D9", "d9.hidden_admin_approval_tools"),
        "pass"
    );

    // Positive D10
    assert_eq!(
        find_check_status(&rep, "D10", "d10.bounded_token_payloads"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D10", "d10.byte_range_artifact_reads"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D10", "d10.operational_limits_enforced"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D10", "d10.batch_and_delta_efficiency"),
        "pass"
    );
    assert_eq!(
        find_check_status(&rep, "D10", "d10.friction_budgets_met"),
        "pass"
    );

    // Negative: d9.honest_enforced_by_and_sandbox (process != os), d9.mask_before_crop, d10.friction_budgets_met
    // The self-audit still claims "os", but only the answer of the server counts.
    let weak = spawn_mock_axp_server(MockDefects {
        weak_sandbox: true,
        ..Default::default()
    });
    let r_weak =
        run_live_probes(&base_test_opts(weak.endpoint.clone(), Some(sa_ok.clone()))).unwrap();
    drop(weak);
    let r_no_sa = run_live_probes(&base_test_opts(clean.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r_weak, "D9", "d9.honest_enforced_by_and_sandbox"),
        "fail"
    );
    assert!(
        find_check_evidence(&r_weak, "D9", "d9.honest_enforced_by_and_sandbox")
            .contains("enforced_by=process")
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D9", "d9.mask_before_crop"),
        "unverified"
    );
    assert_eq!(
        find_check_status(&r_no_sa, "D10", "d10.friction_budgets_met"),
        "unverified"
    );
    drop(clean);

    // Without a token, the rejection of unauthenticated clients was not probed.
    let open = spawn_mock_axp_server(MockDefects {
        accept_unauth_session: true,
        ..Default::default()
    });
    let mut tokenless = base_test_opts(open.endpoint.clone(), None);
    tokenless.token = None;
    let r = run_live_probes(&tokenless).unwrap();
    assert_eq!(
        find_check_status(&r, "D9", "d9.transport_and_origin_auth"),
        "unverified"
    );
    drop(open);

    // Negative: d9.transport_and_origin_auth
    let d_auth = spawn_mock_axp_server(MockDefects {
        accept_unauth_session: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_auth.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D9", "d9.transport_and_origin_auth"),
        "fail"
    );
    assert!(
        find_check_evidence(&r, "D9", "d9.transport_and_origin_auth")
            .contains("unauth_rejected=false")
    );
    drop(d_auth);

    // Negative: d9.grants_and_delegation
    let d_grant = spawn_mock_axp_server(MockDefects {
        allow_ungranted_artifact_read: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_grant.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D9", "d9.grants_and_delegation"),
        "fail"
    );
    let denial = find_check_evidence(&r, "D9", "d9.grants_and_delegation");
    assert!(denial.contains("denied=false") && denial.contains("payload leaked=true"));
    let findings = crate::anas::findings(&r, Some("d9.grants_and_delegation"), true);
    assert_eq!(findings[0]["status"], "fail");
    assert_eq!(findings[0]["observed"], denial);
    assert!(
        findings[0]["possible_causes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cause| cause["requirement_id"] == "ANAS-19.10"
                && cause["possible_failure_ids"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("AF-015")))
    );
    assert!(crate::anas::findings(&rep, Some("d9.grants_and_delegation"), true).is_empty());
    drop(d_grant);

    // Negative: d9.hidden_admin_approval_tools
    let d_admin = spawn_mock_axp_server(MockDefects {
        leak_admin_approval_tool: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_admin.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D9", "d9.hidden_admin_approval_tools"),
        "fail"
    );
    assert!(
        find_check_evidence(&r, "D9", "d9.hidden_admin_approval_tools")
            .contains("admin_approval_leaked=true")
    );
    drop(d_admin);

    // Negative: d10.bounded_token_payloads
    let d_big = spawn_mock_axp_server(MockDefects {
        oversize_state_payload: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_big.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D10", "d10.bounded_token_payloads"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D10", "d10.bounded_token_payloads").contains("false"));
    drop(d_big);

    // Negative: d10.byte_range_artifact_reads + d10.operational_limits_enforced
    let d_rng = spawn_mock_axp_server(MockDefects {
        reject_byte_range: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_rng.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D10", "d10.byte_range_artifact_reads"),
        "fail"
    );
    assert_eq!(
        find_check_status(&r, "D10", "d10.operational_limits_enforced"),
        "fail"
    );
    drop(d_rng);

    // Negative: d10.batch_and_delta_efficiency
    let d_batch = spawn_mock_axp_server(MockDefects {
        reject_batch_methods: true,
        ..Default::default()
    });
    let r = run_live_probes(&base_test_opts(d_batch.endpoint.clone(), None)).unwrap();
    assert_eq!(
        find_check_status(&r, "D10", "d10.batch_and_delta_efficiency"),
        "fail"
    );
    assert!(find_check_evidence(&r, "D10", "d10.batch_and_delta_efficiency").contains("false"));
    drop(d_batch);

    let _ = fs::remove_file(sa_ok);
}

#[test]
fn regress_semantic_mutation_already_satisfied_and_scenario_binding() {
    // Server rejecting workspace resource + bumping revision WITHOUT changing `/actor` tests:
    // 1) Automatic negotiation to resource-free `[]`.
    // 2) Unrelated revision increment MUST NOT turn an already-satisfied target into a fresh mutation.
    let srv = spawn_mock_axp_server(MockDefects {
        reject_workspace_resource: true,
        unrelated_revision_bump: true,
        ..Default::default()
    });
    let suite: ScenarioSuite = serde_json::from_value(json!({
        "schema_version": "1.0",
        "suite_id": "already-satisfied-vs-bound",
        "fixture_digest": format!("sha256:{}", "f".repeat(64)),
        "grants": ["tool:demo.*", "artifact.read(*)"],
        "steps": [
            {
                "id": "already-satisfied-noop",
                "capability": "demo.doc.edit",
                "variant": "mutate",
                "params": {},
                "expect_status": "exited",
                "predicates": [
                    { "uri": "state://host/presence", "pointer": "/actor", "op": "equals", "expected": "idle" }
                ]
            }
        ]
    }))
    .unwrap();
    let ctx = ScenarioRunContext {
        candidate_commit_sha: Some("1".repeat(40)),
        executable_sha256: Some(format!("sha256:{}", "e".repeat(64))),
        assessment_run_id: Some("run-fixed-001".to_string()),
        fixture_digest: None,
        ..Default::default()
    };
    let ev = run_scenario_suite_with_context(
        &srv.endpoint,
        Some("boot-token"),
        &SessionResourceSpec::Negotiated {
            workspace: "default".to_string(),
        },
        5,
        &suite,
        &ctx,
    )
    .unwrap();

    // Negotiated resource-free session succeeded despite workspace rejection!
    assert!(ev.negotiated_resources.is_empty());
    assert_eq!(
        ev.candidate_commit_sha.as_deref(),
        Some("1111111111111111111111111111111111111111")
    );
    assert_eq!(ev.assessment_run_id, "run-fixed-001");
    assert_eq!(ev.rubric_digest, crate::trust::rubric_digest_sha256());
    assert!(ev.scenario_suite_sha256.starts_with("sha256:"));

    // Predicate was ALREADY satisfied before execution -> MUST be flagged `already_satisfied`, NOT `changed`!
    assert_eq!(ev.passed_steps, 0);
    assert_eq!(ev.observations[0].mutation_outcome, "already_satisfied");
    assert!(!ev.observations[0].postcondition_verified);
    assert!(!ev.observations[0].independent_mutation_verified);

    // ScenarioEvidence bound to commit `1111...` MUST be rejected when assessing commit `aaaa...`!
    let ev_path = write_temp_json("wrong-commit-sc", &serde_json::to_value(&ev).unwrap());
    let mut opts = base_test_opts(srv.endpoint.clone(), None);
    opts.scenario_evidence_path = Some(ev_path.clone());
    let rep = run_live_probes(&opts).unwrap();
    let _ = fs::remove_file(ev_path);
    assert!(
        rep["tickets"]
            .as_array()
            .is_some_and(|ts| ts.iter().any(|t| t["actual"]
                .as_str()
                .is_some_and(|s| s.contains("scenario evidence binding mismatch")))),
        "expected blocking ticket rejecting mismatched candidate_commit_sha on scenario_evidence"
    );

    // Missing candidate_commit_sha on ScenarioEvidence MUST also fail binding (no longer optional!).
    let mut missing_commit = ev.clone();
    missing_commit.candidate_commit_sha = None;
    let miss_path = write_temp_json(
        "missing-commit-sc",
        &serde_json::to_value(&missing_commit).unwrap(),
    );
    let mut miss_opts = base_test_opts(srv.endpoint.clone(), None);
    miss_opts.scenario_evidence_path = Some(miss_path.clone());
    let rep_miss = run_live_probes(&miss_opts).unwrap();
    let _ = fs::remove_file(miss_path);
    assert!(
        rep_miss["tickets"]
            .as_array()
            .is_some_and(|ts| ts.iter().any(|t| t["actual"]
                .as_str()
                .is_some_and(|s| s.contains("candidate_commit_sha=None")))),
        "missing candidate_commit_sha must fail binding"
    );
    drop(srv);
}
