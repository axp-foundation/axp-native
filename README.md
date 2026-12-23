# AXP Native

<img src="./badges/lustre/axp-platinum.svg" width="150" height="168" alt="AXP Native Platinum">

Built for humans. Ready for agents.

AXP Native defines how software teams build and verify agent-ready apps on AXP `1.0.0`.

Passing `axp-conformance` only checks wire messages. **AXP Native Platinum** sets the full bar: **self-testing through AXP with no outside test tools**.

A Platinum app needs no Chromium, Playwright, Puppeteer, Selenium, CDP, OS click driver, or outside media test suite. Teams can keep their own internal tests. Platinum checks run strictly through AXP `1.0.0` (`axp.core`, `axp.execution`, `axp.state`, `axp.artifact`).

An AI agent or checker connects over AXP and verifies everything directly:

- UI layout, real element sizes, and masked visual capture (when the app has a GUI)
- Discrete images, video, audio, and resumable event streams (when the app handles media)
- Undo, crash recovery, and state sync
- Human presence and approval prompts
- Security limits and real blind-agent task success

Pure headless, CLI, database, and backend apps can earn Platinum too. Checks that do not apply to an app's declared surfaces are marked `not_applicable` and never penalize the score.

## Tiers and Badges

Use **AXP Compatible** for basic protocol support. Use **AXP Bronze** and **AXP Silver** without the word Native. Reserve **AXP Native** for Gold and Platinum.

An app earns the highest tier whose minimum score, area floors, and required rules all pass.

| Tier | Badge | Public Label | Min Score | Minimum Rules |
| --- | --- | --- | --- | --- |
| `compatible` | <img src="./badges/lustre/axp-compatible.svg" width="48" height="54" alt="AXP Compatible"> | **AXP Compatible** | n/a | Pass `axp-conformance` |
| `bronze` | <img src="./badges/lustre/axp-bronze.svg" width="48" height="54" alt="AXP Bronze"> | **AXP Bronze** | 25+ | D1 >= 4, D2 >= 4, D9 >= 4 |
| `silver` | <img src="./badges/lustre/axp-silver.svg" width="48" height="54" alt="AXP Silver"> | **AXP Silver** | 50+ | Bronze rules + D3 >= 5, D5 >= 5, D9 >= 6 |
| `gold` | <img src="./badges/lustre/axp-gold.svg" width="48" height="54" alt="AXP Native Gold"> | **AXP Native Gold** | 75+ | Silver rules + all applicable areas >= 5, D6 >= 7, D7 >= 7, D9 >= 8 |
| `platinum` | <img src="./badges/lustre/axp-platinum.svg" width="48" height="54" alt="AXP Native Platinum"> | **AXP Native Platinum** | 90+ | Gold rules + all applicable areas >= 8, D9 >= 9, all 8 must-pass rules (`HI-1` to `HI-8`) |

## Files in This Repo

- [`spec/v1.0/PLATINUM.md`](./spec/v1.0/PLATINUM.md): Full AXP Native 1.0 Platinum Standard in plain English
- [`spec/v1.0/rubric.json`](./spec/v1.0/rubric.json): Machine-readable 10-area scorecard, limits, and Platinum rules
- [`spec/schemas/audit-report.schema.json`](./spec/schemas/audit-report.schema.json): JSON schema for AXP self-audit reports
- [`spec/schemas/profile.schema.json`](./spec/schemas/profile.schema.json): JSON schema for public app profiles
- [`spec/coverage/COVERAGE.md`](./spec/coverage/COVERAGE.md): Optional AXP Coverage 1.0 specification (independent of certification)
- [`spec/coverage/coverage-report.schema.json`](./spec/coverage/coverage-report.schema.json): JSON schema for AXP Coverage reports
- [`spec/coverage/exposure-policy.schema.json`](./spec/coverage/exposure-policy.schema.json): JSON schema for compact `[coverage]` exposure policies in `axp.toml`
- [`spec/anas/ANAS.md`](./spec/anas/ANAS.md): **AXP Native Application Standard (ANAS)** — **mandatory** implementation standard for developers and AI coding agents designing, building, verifying, and migrating real AXP Native applications (`axp.toml`, counterfactuals, evidence classes, anti-tautology rules; confers no badge)
- [`spec/scoring/SCORING.md`](./spec/scoring/SCORING.md): AXP Native Scoring Specification (draft) — multilayer geometric-mean, Wilson reliability, Evidence Assurance Levels (`E0`–`E3`), and calibration protocol
- [`spec/MATRIX.md`](./spec/MATRIX.md): Specification-to-implementation matrix tracking status across `axp-assess`, `axp-coverage`, schemas, rubric, and CI
- [`spec/ledger.json`](./spec/ledger.json): Machine-checked obligation-level ledger validated in CI (`axp-assess check-ledger`)
- [`spec/GOVERNANCE.md`](./spec/GOVERNANCE.md): Certification governance, evidence control, revocation/expiry, appeals, and future exam boundaries
- [`badges/README.md`](./badges/README.md): All 20 static SVGs (`lustre`, `compact` light/dark, `seals`) and hosted badge contract
- [`badges/hosted/README.md`](./badges/hosted/README.md): Hosted endpoint contract v1 (`badges.axp.dev`), reference resolver, and offline tests

## Roadmap

1. **Phase 1: Platinum Standard and Schemas (done):** `PLATINUM.md`, `rubric.json`, and strict JSON Schemas.
2. **Phase 2: `axp-assess` CLI (next):** Build the command-line tool that runs Platinum checks and scores apps.
3. **Phase 3: Badges, Seals, and Hosted Contract (done):** Lustre hexagons, light/dark compact pills, seals, and `badges/hosted/` contract tests.
4. **Phase 4: Registry and CI Action (planned):** Launch the public app directory and GitHub Action for automated checks.

## ANAS Draft 0.3.0

Start with the [textbook](spec/anas/ANAS.md), [atomic requirements](spec/anas/RULES.md), [failure catalogue](spec/anas/FAILURES.md) and [adoption templates](spec/anas/GUIDE.md). The CLI embeds the [registry](spec/anas/requirements.json) for offline use.

```sh
axp-assess explain ANAS-19.08
axp-assess explain AF-004 --json
axp-assess explain surface:gui
axp-assess explain audit-report.json --check HI-6 --json
```

Edit normative text in [RULES.md](spec/anas/RULES.md). Run `python3 scripts/standards.py --write` to regenerate the registry, linked rule excerpts and both §16 templates. Rebuild the CLI after regeneration.

Keep [IDs](spec/anas/ids.json) stable and update the [ledger](spec/ledger.json) when enforcement changes. CI uses Python 3.12 and jsonschema 4.23.0.

```sh
cargo build -p axp-assess --bin axp-assess
target/debug/axp-assess check-ledger --ledger spec/ledger.json --repo .
target/debug/axp-assess calibrate-mutations --output target/calibration.json
python3 scripts/standards.py --calibration target/calibration.json
python3 -B scripts/test_standards.py
```

The Rust ledger check covers assessor rows and test references. The complementary Python check covers the ANAS graph and compares the recorded calibration mapping with the run. Reviewers still assess meaning, evidence independence, scope and the relevance of each mapping. A green standards check establishes structural consistency only.
