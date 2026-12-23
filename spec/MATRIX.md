# AXP Native Specification-to-Implementation Matrix

Tracks every normative requirement across `PLATINUM.md`, `ANAS.md`, `COVERAGE.md`, and `SCORING.md` against actual code in `axp-assess`, `axp-coverage`, `axp-coverage-codegraph`, schemas, rubric, and CI.

Status legend:
- **Implemented:** Enforced in code with automated regression tests.
- **Partial:** Enforced for key cases; known edge cases or deeper verification still open.
- **Deferred:** Specified in draft; awaiting real-app calibration before normative freeze.
- **Unverified:** Not yet enforced by automated tooling.

---

## 1. AXP Native Platinum (`spec/v1.0/PLATINUM.md` & `rubric.json`)

| Requirement | Implementation Site | Regression Test(s) | Status |
| --- | --- | --- | --- |
| `HI-1` (`axp_conformance_pass`) | `crates/axp-assess/src/probes.rs` (`opts.conformance_passed`) | CLI flag attestation | **Partial** (not executed directly by `axp-assess`) |
| `HI-2` (`ci_conformance_wired`) | `crates/axp-assess/src/probes.rs` (`verify_ci_conformance_workflow` via `--repo`) | `ci_workflow_verifier_detects_blocking_and_non_blocking_conformance` | **Partial** (static YAML scan; no live GitHub API check) |
| `HI-3` (`zero_external_harness`) | `crates/axp-assess/src/probes.rs` (`external_harness_used`) | `probes.rs` | **Partial** (self-audit flag; no CI dependency graph audit) |
| `HI-4` (`pure_axp_gui_ux_audit`) | `crates/axp-assess/src/probes.rs` (`inspect_ui_tree_bounds`: all-zero + identical fixed boxes) | Defective servers #6, #7 | **Partial** (detects 2 fabrication patterns; no active resize/scroll delta yet) |
| `HI-5` (`no_inline_base64_media`) | `crates/axp-assess/src/probes.rs` (`count_inline_base64`, `/artifacts` PUT/GET/Range/403, `validate_artifact_content`) | `inline_base64_detector_*`, `artifact_content_validator_*`, Defective server #5 | **Implemented** |
| `HI-6` (`no_noop_stubs`) | `crates/axp-assess/src/probes.rs` (`run_capability_to_terminal` + `job.status` polling, `execution_traces` 100% coverage, `read_only` invariance) | `no_stubs_verification_*`, Defective servers #1, #2, #9, #10 | **Partial** (live probes cover zero-arg caps; parameterized caps rely on `execution_traces`) |
| `HI-7` (`unified_state_coherence`) | `crates/axp-assess/src/probes.rs` (2-session revision + full JSON content comparison + cross-session artifact PUT→GET + `coherence_trace`) | Defective servers #8, #11, #12 | **Partial** (cross-session state+artifact live; GUI-to-backend drift still requires `coherence_trace`) |
| `HI-8` (`blind_agent_self_audit_pass`) | `crates/axp-assess/src/probes.rs` + `main.rs` (`verify_audit_report_semantics`) | `verify_audit_report_semantics_*` | **Implemented** (friction budgets + recomputation) |
| Full capability enumeration | `crates/axp-assess/src/probes.rs` (unbounded `axp.describe` loop) | `no_stubs_verification_*` | **Implemented** |
| 4-state probe outcomes (`pass`/`fail`/`unverified`/`not_applicable`) | `spec/v1.0/rubric.json`, `spec/schemas/audit-report.schema.json`, `probes.rs` (`ProbeOutcome`) | Defective servers #1, #9 | **Implemented** |
| Authoritative rubric verdict recomputation | `crates/axp-assess/src/main.rs` (`verify_audit_report_semantics` against embedded `RUBRIC_JSON`) | `verify_audit_report_semantics_enforces_authoritative_rubric_points_and_verdict` | **Implemented** |
| Cryptographic signed provenance (`verified`) | `crates/axp-assess/src/probes.rs` (`verify_provenance_signature`: Ed25519 `verify_strict` + canonical SHA-256 digest + `commit_sha` + trusted OIDC issuer) | `ed25519_provenance_signature_and_scoring_reference_vectors` | **Implemented** (local `test` stays `self_assessed`; `verify` enforces Ed25519) |

---

## 2. AXP Coverage (`spec/coverage/COVERAGE.md`)

| Requirement | Implementation Site | Regression Test(s) | Status |
| --- | --- | --- | --- |
| Exact integer half-up math & 9 statuses | `crates/axp-coverage/src/{math,model,engine}.rs` | `axp-coverage` unit suite | **Implemented** |
| Operation-boundary rule (no registration-only credit) | `crates/axp-coverage/src/engine.rs`, `crates/axp-coverage-codegraph/src/lib.rs` | `registration_only_candidate_does_not_clear_expected_inventory_missing`, `calib_11_*` | **Implemented** |
| Handler-target tracing for `.capability_with_meta` | `crates/axp-coverage-codegraph/src/lib.rs` (`scan_registration_handler_target`) | `discovers_cross_file_const_capability_with_meta_and_cap_spec`, `calib_11_*` | **Partial** (balanced-paren text scan, not full type-checked call graph) |
| Bidirectional bypass reporting (`Unwired AXP caps` + `GUI bypasses`) | `crates/axp-assess/src/main.rs` | `calib_01`..`calib_11` | **Implemented** |

---

## 3. AXP Native Scoring (`spec/scoring/SCORING.md`) & CI

| Requirement | Implementation Site | Regression Test(s) | Status |
| --- | --- | --- | --- |
| Applicable-dimension total score normalization | `crates/axp-assess/src/probes.rs` (`compute_total_score_over_applicable`) | `na_dimension_does_not_award_free_points_to_total_score` | **Implemented** |
| Weighted geometric mean quality | `crates/axp-assess/src/probes.rs` (`weighted_geometric_mean`, reported in CLI summary) | `ed25519_provenance_signature_and_scoring_reference_vectors` | **Partial** (computed & printed; `rubric.json` weights await calibration) |
| Wilson 95% lower confidence bound | `crates/axp-assess/src/probes.rs` (`wilson_lower_bound_95`, reported in CLI summary) | `ed25519_provenance_signature_and_scoring_reference_vectors` | **Partial** (computed & printed; verdict floor awaits calibration) |
| Efficiency decay curves (latency/retry/tokens) | `spec/scoring/SCORING.md` | — | **Deferred** (awaiting ≥4 real-app calibration datasets) |
| Repository CI (fmt, clippy, tests, badge contracts) | `.github/workflows/ci.yml` | GitHub Actions on `push`/`pull_request` | **Implemented** |

---

## 4. Evidence Authority, Tamper Suite & Mutation Calibration

| Requirement | Implementation Site | Regression Test / CLI | Status |
| --- | --- | --- | --- |
| Single evidence eligibility authority | `crates/axp-assess/src/evidence.rs` | `axp-assess` unit suite | **Implemented** |
| 42-case mutation calibration | `crates/axp-assess/src/mutation_calibration.rs` | `axp-assess calibrate-mutations` | **Implemented** |
| 18-field evidence-tamper suite | `crates/axp-assess/src/tamper_tests.rs` | `axp-assess` unit suite | **Implemented** |
| Machine-verifiable `scoring_trace` explanation | `crates/axp-assess/src/main.rs` | `axp-assess explain` | **Implemented** |
