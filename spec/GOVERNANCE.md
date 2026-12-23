# AXP Native Certification & Standards Governance

See [authority and conflict resolution](anas/AUTHORITY.md) for the relationship with [ANAS](anas/ANAS.md), the rubric, scoring, governance and optional Coverage.

**Status:** Pre-1.0 Draft · Applies to `axp-native` certification, verification, and future examination boundaries.

---

## 1. Scope of Assessment & Evidence Control

- **What is assessed:** The observable external behavior of a specific application build (`org/name` at exact `commit_sha`) over AXP `1.0.0`, evaluated against a version-pinned `rubric.json`.
- **Control of evidence:**
  - Applicants MAY propose fixtures, declarative scenario suites (`scenario.schema.json`), and operation mappings.
  - The **assessor** controls challenge execution, independent state observation, and verdict computation.
  - The **verifier** controls `trust-policy.json` (authorized signing keys, issuers, projects, workflows, expiry, revocation) and independent score recomputation from raw evidence.
  - Applicant-carried public keys or self-declared booleans MUST NEVER authorize `verification.status = "verified"`.
- **Equivalent implementations:** Any conforming implementation of `axp-assess` or `axp-assess verify` in any programming language MUST produce identical scores, rounding, tier verdicts, and trust decisions on `spec/vectors/scoring-vectors.json` and `spec/vectors/trust-vectors.json`.

### 1.1 Evidence-Tamper Trust Boundary & Assessment Contexts

- **Tamper boundary:** Unsigned tampering is detectable only when it creates a semantic or manifest contradiction. Detecting a consistent full-package rewrite requires cryptographic provenance verified under `TrustPolicy`.
- **Assessment contexts:** Reports distinguish `local_development` (local, self-assessed runs without external trust binding) from `independently_verified` (runs corroborated under an authorized `TrustPolicy` and reproducible recomputation).

---

## 2. Credential Semantics, Reproducibility & Version Transitions

- **What a credential means:** A `verified` credential certifies that the exact `commit_sha` passed the pinned `standard_version` + `rubric_digest` under an authorized CI/assessor signer within its validity window. It does NOT certify unassessed commits, other deployments, or future versions.
- **Self-assessed credentials:** Local or unsigned runs MUST emit `verification.status = "self_assessed"` and MUST display a visible `SELF-ASSESSED` indicator on all hosted and static badges.
- **Historical preservation:** Every issued report embeds `standard_version`, `protocol_version`, and `rubric_digest` (`sha256:...`). Verifiers MUST archive historical `rubric.json` versions so historical credentials remain deterministically reproducible.
- **Version transitions:** Breaking rubric or scoring-formula changes require a new `standard_version` and MUST NEVER silently retroactively alter or upgrade previously issued credentials.

---

## 3. Privacy, Evidence Retention & Public vs. Administered Cases

- **Least privilege & privacy:** Assessments MUST run against disposable, authorized fixtures with least-privilege grants. Private traces, credentials, source code, and customer data MUST NEVER be published in public profiles or hosted badge JSON.
- **Public vs. administered suites:**
  - Public conformance examples and regression fixtures live in this repository for developer self-testing.
  - Independently administered certification authorities SHOULD run private, randomized holdout scenarios using the same `scenario.schema.json` contract to prevent overfitting to public fixtures.

---

## 4. Retesting, Appeals, Corrections, Expiry & Revocation

- **Expiry:** Verified credentials MUST carry a `valid_until` UTC timestamp (recommended maximum: 180 days). Expired credentials MUST resolve to HTTP `410 Gone` in hosted badges and fail verification when `require_non_expired: true`.
- **Revocation & key rotation:**
  - Compromised keys are revoked via `revoked_key_ids` in `trust-policy.json`; compromised or fraudulent reports are revoked via `revoked_digests`.
  - Key rotation adds the new signer with overlapping `not_before`/`not_after` windows before retiring the old key.
- **Appeals & false rejections:** An applicant contesting a rejection submits the exact `commit_sha`, `audit-report.json`, and scenario trace. If the failure stems from an assessor bug, the defect MUST be added as a paired valid/defective regression case before reissuing.

---

## 5. Boundaries for Future Examinations (Governance Proposal — Requires Owner Ratification)

- **Three distinct subjects:**
  1. **Application certification** (this standard): evaluates software artifacts over AXP `1.0.0`.
  2. **Agent evaluation** (separate benchmark): evaluates an AI model/agent's task performance.
  3. **Human examination** (future, out of scope here): evaluates an individual developer's or auditor's competence.
- **Strict non-inference rule:** Application certification MUST NEVER be used to infer individual human competence, nor does an agent's success on one application certify another application.
- **Items requiring explicit owner ratification before 1.0 freeze:**
  - Production CI OIDC / Sigstore Fulcio root-of-trust key management & rotation authority.
  - Official maximum credential TTL and revocation SLA.
  - Final calibrated dimension weights and efficiency-curve coefficients in `spec/scoring/SCORING.md` (after ≥4 real-application calibration datasets).
