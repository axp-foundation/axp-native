# AXP Native Scoring Specification

See [authority and conflict resolution](../anas/AUTHORITY.md) for the relationship with [ANAS](../anas/ANAS.md), the rubric, scoring, governance and optional Coverage.

**Draft 1.0.0-draft · Pre-v1 specification**

> This document specifies the multilayer scoring model for AXP Native `1.0` alongside [`../v1.0/rubric.json`](../v1.0/rubric.json). Coefficients marked *uncalibrated* MUST be empirically calibrated across real applications before freezing `1.0.0`.

## 1. Design Principles

1. **Evidence integrity precedes math.** No curve can rescue unverified or fabricated evidence. Hard integrity gates and live black-box probes come first.
2. **No silent compensation.** Excellence in discoverability MUST NOT mask defects in security, state coherence, or execution correctness.
3. **Never reward missing or skipped probes.** Every probe yields one of four explicit outcomes: `pass`, `fail`, `unverified`, or `not_applicable`. Only `pass` earns credit; `not_applicable` is excluded from denominators; `unverified` and `fail` earn `0`.
4. **Separate quality, breadth, and execution coverage.** Report all three independently so narrow high-quality apps and broad stubbed apps are never conflated.
5. **Anti-Goodharting.** Every known failure mode (no-op stubs, shadow stores, degenerate artifacts, fixed UI boxes, partial execution, tampered reports) MUST have a permanent defective-server regression test in `axp-assess`.

### 1.1 Certification score

Use `scoring.dimension_formula` and `scoring.aggregate` in the [rubric](../v1.0/rubric.json). All operations use nonnegative integers. Round each dimension first, then compute the total.

1. Include every applicable check in the possible points. Only a pass earns its points. A missing observation is unverified and earns zero. An omitted required check or dimension makes the report incomplete and invalid.
2. Exclude a check only when its rubric condition is false on the verified surface. Omit dimensions with no applicable points from the total and floors.
3. For each remaining dimension with earned points E and possible points P, compute `(10 × E + P div 2) div P`. Here `div` means integer division rounding down.
4. Let S be the sum of those dimension scores and n their count. If n is zero, the total is zero. Otherwise the score is `(10 × S + n div 2) div n`. This rounds exact halves up. For scores 8, 8, 8 and 9 the result is 83.
5. Apply the rubric’s tier gates, including applicable dimension floors and required invariants. A high total cannot override a failed or unverified gate. Apply the Platinum blocking-ticket rules and conformance caps.

The geometric mean and Wilson bounds below are research measurements. They do not replace the certification score. See the [integer reference cases](../vectors/scoring-vectors.json).

## 2. Three Independent Public Measurements

| Measurement | Definition | Role |
| --- | --- | --- |
| **AXP Native Quality** (`0.00..=100.00`) | Weighted geometric mean across applicable quality dimensions, gated by hard integrity invariants | Draft quality model pending rubric adoption |
| **AXP Functional Coverage** (`0.0..=100.0%`) | Confirmed domain-wired operations reachable via AXP (`spec/coverage/COVERAGE.md`) | Independent breadth metric |
| **Verified Execution Coverage** (`0.0..=100.0%`) | `exercised_and_verified_caps / advertised_caps` observed in independent live execution | Measures how much of `axp.index` was actually proven live |

## 3. Multilayer Architecture

| Layer | Question | Mechanism |
| --- | --- | --- |
| **L1 — Integrity** | Is the implementation genuine? | Hard gates (`HI-1`..`HI-8`); any applicable `fail` or `unverified` blocks Platinum |
| **L2 — Quality** | How well does it work across dimensions? | Weighted geometric mean over applicable dimensions |
| **L3 — Reliability** | How consistently does it work under repeated trials? | 95% Wilson lower confidence bound |
| **L4 — Efficiency** | How efficiently can agents operate it? | Calibrated nonlinear decay curves (latency, retries, tokens) |
| **L5 — Evidence Assurance** | How strongly was the run verified? | Assurance levels `E0`..`E3` |

## 4. Weighted Geometric Mean (L2)

For applicable dimensions $i \in A$ with normalized scores $D_i \in [0, 100]$ and weights $w_i > 0$ normalized so $\sum_{i \in A} w_i = 1$:

$$Q = 100 \prod_{i \in A} \left(\frac{D_i}{100}\right)^{w_i}$$

- A dimension whose checks are all `not_applicable` is omitted from $A$ and its weight is redistributed proportionally across $A$. It NEVER awards free points.
- Any applicable dimension at $D_i = 0$ collapses $Q$ to $0$.

## 5. Statistical Reliability (L3)

For $k$ independent, representative passing trials out of $n$ total trials ($\hat{p} = k / n$, $z = 1.96$ for 95% confidence), report the Wilson lower bound:

$$W_{95}(k, n) = \frac{\hat{p} + \frac{z^2}{2n} - z\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}$$

| Trials ($k/n$) | Observed Rate | 95% Wilson Lower Bound |
| --- | ---: | ---: |
| `3/3` | `100.0%` | `43.9%` |
| `10/10` | `100.0%` | `72.2%` |
| `100/100` | `100.0%` | `96.3%` |
| `1,000/1,000` | `100.0%` | `99.6%` |

Repeating the same trivial fixture does not increase independent trial count.

### 5.1 Reliability Integration into Verdict

- Reported alongside `Q` on every run (`Wilson 95% LB`).
- Minimum reliability floor for Platinum certification (target: `W_95 >= 43.0%` at `3/3` baseline; `>= 72.0%` for high-assurance `10/10+` profiles) will be frozen in `rubric.json` after calibration.

### 5.2 Efficiency Curves (L4 — Uncalibrated Draft Equations)

- **Latency (logistic decay):** $S_{\text{lat}}(m) = \frac{100}{1 + e^{k_l (m - m_0)}}$ where $m$ is median latency in ms.
- **Retry rate (exponential decay):** $S_{\text{retry}}(r) = 100 e^{-k_r r}$ where $r = \text{retry\_count} / \text{total\_jobs}$.
- **Token overhead (logarithmic penalty):** $S_{\text{tok}}(t) = 100 \cdot \text{clamp}\!\left(1 - k_t \ln\!\left(\max(1, t / t_0)\right), 0, 1\right)$.

### 5.3 Deterministic Rounding & Reference Numerical Test Vectors

- Continuous scores round half-up to 2 decimal places: $\text{round}_2(x) = \lfloor 100x + 0.5 \rfloor / 100$.
- Reference vectors verified in `crates/axp-assess/src/probes.rs` (`ed25519_provenance_signature_and_scoring_reference_vectors`):
  - `weighted_geometric_mean([(90.0, 0.5), (90.0, 0.5)]) == 90.00`
  - `weighted_geometric_mean([(100.0, 0.9), (0.0, 0.1)]) == 0.00`
  - `weighted_geometric_mean([(100.0, 0.9), (20.0, 0.1)]) == 85.13`
  - `wilson_lower_bound_95(3, 3) == 43.85%`
  - `wilson_lower_bound_95(10, 10) == 72.25%`
  - `wilson_lower_bound_95(100, 100) == 96.30%`

## 6. Evidence Assurance Levels (L5)

| Level | Meaning | Max Claimable Status |
| --- | --- | --- |
| `E0` | Self-attested CLI flags or unverified JSON assertions | `self_assessed` only |
| `E1` | Live black-box `axp-assess` run with 4-state probes + cross-session coherence | `self_assessed` |
| `E2` | `E1` + full advertised capability execution (`Verified Execution Coverage == 100%`) + independent `axp-assess verify` recomputation | `self_assessed` |
| `E3` | `E2` + cryptographically verified CI OIDC/Sigstore provenance bound to commit SHA, runner digest, and canonical evidence digest | `verified` |

### 6.1 Orthogonal Evidence Class Taxonomy & Assessment Context

`EvidenceClass` is orthogonal to assurance levels (`E0`–`E3`) and verification levels (`V0`–`V5`):

| `EvidenceClass` | Meaning |
| --- | --- |
| `unit_test` | Isolated in-process unit test |
| `integration_mock` | Integration run against a mock or defective test server |
| `live_production` | Run against a live application over AXP `1.0.0` |
| `independent_challenge` | Independent holdout or counterfactual challenge run |

`AssessmentContext` distinguishes `local_development` (local/unverified runs) from `independently_verified` (reproducible, policy-verified runs). Every verdict emits a machine-verifiable `scoring_trace` inspectable via `axp-assess explain`.

### 6.2 Mutation Calibration

Mutation calibration (`axp-assess calibrate-mutations`) evaluates 42 controlled defect cases and positive controls independently of structural coverage. Each case resolves to `detected`, `escaped`, `inconclusive`, or `invalid_mutant`. Any escaped defect or rejected positive control exits non-zero.

## 7. Calibration Protocol (Required Before 1.0.0 Freeze)

Before freezing dimension weights $w_i$ and L4 efficiency curves (latency logistic decay, retry exponential decay, token logarithmic penalty):

1. Collect live `axp-assess` traces from at least 4 distinct real-world applications spanning GUI, headless, media, and browser surfaces.
2. Verify every curve against the defective-server regression suite so no known stub or bypass gains score.
3. Publish calibration datasets and freeze `1.0.0` scoring coefficients in `spec/v1.0/rubric.json`.
