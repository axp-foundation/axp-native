# AXP Native Specification-to-Implementation Matrix

## How to trace a requirement

1. Find the rule in the [current ANAS draft](anas/RULES.md). Its [registry entry](anas/requirements.json) lists the related checks and invariants.
2. Look up the rule ID under `engineering` in the [ledger](ledger.json). Its status describes how much of that rule the assessor can verify. Follow the positive and negative case IDs into `calibration.cases` to see what each test exercises.
3. Look up a check or invariant under `rows` for its implementation, regression tests, evidence and CI job. Passing a related check alone cannot prove the entire engineering rule.

The Rust CI job runs `axp-assess calibrate-mutations`. A partial result may cover only a predicate or a tampered record. Manual review requires an engineering decision. Unimplemented means the map credits no automation.

### Engineering evidence

A partial rule can have a `manual_boundary`. This names the checks still owed by a reviewer. The manual-review total includes these mixed cases. Status counts remain mutually exclusive.

An implemented rule needs a production symbol, a defined boundary, no outstanding gaps and paired positive and defective cases exercising that symbol under the same rule ID. CI checks case identities, mechanisms and evidence references against the executable mutation report. Use `--calibration` when validating or regenerating a registry with implemented rules.

Reviewers decide whether the stated boundary covers the whole rule and whether the tests exercise it adequately. The validator checks the evidence structure. It cannot prove semantic completeness or the truth of arbitrary explanatory prose.

Status legend:
- **Implemented:** Enforced in code with automated regression tests.
- **Partial:** Enforced for key cases; known edge cases or deeper verification still open.
- **Deferred:** Specified in draft; awaiting real-app calibration before normative freeze.
- **Unverified:** Not yet enforced by automated tooling.

---

## 1. AXP Native Platinum (`spec/v1.0/PLATINUM.md` & `rubric.json`)

| Requirement | Implementation Site | Regression Test(s) | Status |
| --- | --- | --- | --- |
| HI-1 through HI-8 | [Current component and regression records](ledger.json) | See invariant IDs and [Platinum §2](v1.0/PLATINUM.md#2-eight-must-pass-rules-automatic-failure) | Assessor status per row. Black-box findings cannot establish source architecture. |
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
| 60-case mutation calibration | `crates/axp-assess/src/mutation_calibration.rs` | `axp-assess calibrate-mutations` | **Implemented** |
| 18-field evidence-tamper suite | `crates/axp-assess/src/tamper_tests.rs` | `axp-assess` unit suite | **Implemented** |
| Machine-verifiable `scoring_trace` explanation | `crates/axp-assess/src/main.rs` | `axp-assess explain` | **Implemented** |
