# AXP Coverage 1.0: Specification

See [authority and conflict resolution](../anas/AUTHORITY.md) for the relationship with [ANAS](../anas/ANAS.md), the rubric, scoring, governance and optional Coverage.

Built for humans. Ready for agents.

- **Standard version:** `v1.0`
- **Status:** Optional breadth and exposure standard (independent of AXP Native certification)
- **Machine files:** [`coverage-report.schema.json`](./coverage-report.schema.json), [`exposure-policy.schema.json`](./exposure-policy.schema.json)

In this document, `must` marks a required rule. `can` marks an allowed option.

## 1. Goal and Independence

AXP Coverage measures how much of an application's functionality is reachable through AXP `1.0.0`. It also detects accidental overexposure against owner policy.

AXP Coverage is completely independent of AXP Conformance and AXP Native certification.

| Standard | Question | Needs Source Code | Needs Runtime | Required for Platinum |
| --- | --- | --- | --- | --- |
| **AXP Conformance** | Does it speak AXP correctly? | No | Yes | Yes |
| **AXP Native** | How well can agents operate it? | No | Yes | Yes |
| **AXP Coverage** | How much functionality is exposed? | Usually | No | **No** |

- An app with 35% coverage and Platinum certification is valid when the owner exposes a focused subset well.
- An app with 100% coverage and Bronze certification is valid when everything is exposed poorly.
- Static analysis (`code2graph`) stays behind an optional feature in `axp-assess`. Black-box certification never requires source code.

## 2. Four Coverage Metrics

Tools report four separate metrics. **Feature coverage** is the headline number.

| Metric | What It Measures | Headline |
| --- | --- | --- |
| **Feature coverage** | Discovered application operations reachable through AXP | Yes |
| **Implementation coverage** | Application code reachable from AXP entry points | No (diagnostic only) |
| **Schema coverage** | Exposed operations with valid structured AXP schemas | No |
| **State coverage** | Discovered state resources observable via `state://` URIs | No |

Never use implementation coverage as a quality score. Internal helpers, allocators, and low-level math kernels do not belong in AXP.

## 3. Operation-Boundary Rule

Coverage compares two sets of entry points:

- **Application entry points:** UI commands, CLI subcommands, API routes, and domain command enums.
- **AXP entry points:** Registered capabilities, dispatch branches, state providers, and artifact handlers.

- Analyzers must match at the **operation or dispatch boundary** (enum variant, command ID, handler symbol).
- Analyzers must never mark an operation covered just because AXP reaches a shared downstream engine.
- If `Extrude` and `Loft` share one geometry engine, exposing `Extrude` covers `Extrude` only.
- In `auto` mode, derive stable lowercase dot-separated IDs as `<module>.<entity>.<action>` or `<module>.<action>`.

## 4. Classifications and Exact Math

Every discovered operation gets one of nine statuses. Operations declared in `coverage.expected_inventory` but absent from discovery receive `missing`:

| Status | Meaning | Covered Num | Raw Den | Intended Den |
| --- | --- | --- | --- | --- |
| `covered` | Confirmed AXP mapping to the operation | Yes | Yes | Yes |
| `restricted` | Confirmed AXP mapping with permission or approval gates | Yes | Yes | Yes |
| `partial` | AXP exposes only part of the operation | No | Yes | Yes |
| `uncovered` | No confirmed AXP mapping found | No | Yes | Yes |
| `human_only` | Deliberately excluded by owner policy | No | Yes | No |
| `unknown` | Analyzer cannot resolve the mapping | No | Yes | Yes |
| `policy_violation` | AXP reaches an operation marked `human_only` or `internal` | No | Yes | No |
| `internal` | Non-user-facing detail excluded by policy | No | No | No |
| `missing` | Expected inventory operation not discovered in source | No | No | No |

Unmatched operations receive policy `default`, which behaves as `expose`. `internal` applies only to operations with no user-facing `app_entry_points`.

### 4.1 Deterministic Formulas

Let `covered_num = covered + restricted`.
Let `raw_den = covered + restricted + partial + uncovered + human_only + unknown + policy_violation`.
Let `intended_den = raw_den - human_only - policy_violation`.

- **Exact rounding:** Compute tenths of a percent with integer half-up math. Use `floor((1000 * num + floor(den / 2)) / den) / 10`.
- **Zero denominators:** Any metric with denominator `0` must report `null`.
- **Raw coverage:** `pct(covered_num, raw_den)`.
- **Intended coverage:** `pct(covered_num, intended_den)`.
- **Expected implementation:** `pct(raw_den, raw_den + missing)` (reported when `coverage.expected_inventory` is configured).
- **Target coverage:** `pct(covered_num, intended_den + missing_intended)` where `missing_intended` excludes `human_only` and `internal` missing operations (reported when `coverage.expected_inventory` is configured).
- **Analysis confidence:** `pct(raw_den - unknown, raw_den)`.
- **Schema coverage:** `pct(with_schema, total_exposed)`, where `total_exposed = covered + restricted + partial + policy_violation`.
- **State coverage:** `pct(observable_via_axp, total_discovered)`.
- **Implementation coverage:** `pct(reachable_symbols, total_symbols)`.
- **Diff deltas:** `current_pct - base_pct` (`null` if either side is `null`).
- Partial and unknown operations never receive half credit.
- If `fail_on_policy_violation` is `true` (default) and `policy_violation > 0`, `passed` must be `false` and the CLI exits non-zero.

## 5. Evidence Confidence Levels

Static resolvers vary in precision. Reports must record evidence confidence per operation:

| Level | Meaning | Default Status | Counts as Confirmed |
| --- | --- | --- | --- |
| `confirmed` | Compiler, SCIP, or explicit registration resolves exact handler | `covered` or `restricted` | Yes |
| `structurally_confirmed` | Unambiguous AST or scope-aware dispatch match | `covered` or `restricted` | Yes |
| `declared` | Owner manifest entry with no code confirmation | `uncovered` | No |
| `candidate` | Name-only heuristic match | `uncovered` | No |
| `unknown` | Insufficient evidence to map | `unknown` | No |
| `unresolved_dynamic` | Dynamic dispatch or macro analyzer cannot resolve | `unknown` | No |

Only `confirmed` and `structurally_confirmed` mappings count toward `covered` or `restricted`. Manifest entries with non-empty `axp` but confidence `declared` increment `summary.declared_only_count`.

## 6. Discovery Modes and Exposure Policy

AXP Coverage supports three discovery sources:

1. **Automatic discovery:** Structural graph extraction (`code2graph`) plus built-in framework detectors. Works with zero config.
2. **Source annotations:** Optional zero-runtime annotations (for example, `#[axp_operation("cad.feature.extrude")]`) for hard-to-trace handlers.
3. **Language-neutral manifest:** Optional JSON manifest (inline or via `coverage.manifest_path`) using the `manifest` object shape in [`exposure-policy.schema.json`](./exposure-policy.schema.json).

### 6.1 Unified Project Config & Compact Exposure Policy (`axp.toml`)

Owners can add an optional `axp.toml` at repository root whose `[coverage]` section conforms to [`exposure-policy.schema.json`](./exposure-policy.schema.json):

- `coverage.mode`: `auto`, `manifest`, or `hybrid`. Mode `manifest` requires `manifest` or `coverage.manifest_path`.
- `coverage.default_policy`: optional default policy (`expose` or `restricted`) for unmatched operations.
- `coverage.source` and `coverage.exclude_paths`: source roots and `/` path globs (`tests/**`, `target/**`, `vendor/**`).
- `coverage.fail_on_policy_violation`: defaults to `true`.
- `coverage.expected_inventory`: optional path to a single `.toml` inventory file or directory of `*.toml` files using compact `expose = [...]` and `[restricted]`/`[human_only]`/`[internal]` tables. Absent operations are emitted with status `missing`.
- `coverage.fail_on_regression`: defaults to `false`. When `true` in `--diff` mode, sets `passed = false` if coverage delta is negative, `removed_mappings > 0`, or `new_uncovered` is non-empty.
- Compact rule tables inside `[coverage]`: `expose = ["pattern", ...]` and `[coverage.restricted]` / `[coverage.human_only]` / `[coverage.internal]` mapping `"pattern" = "non-empty reason"`.
- **Glob grammar:** `.` separates segments in operation patterns. `/` separates segments in `exclude_paths`. `*` matches one segment. `**` crosses segments.
- **Rule precedence:** Explicit `[coverage]` rules override `manifest.operations[].exposure` and `coverage.default_policy`. Rank matches by `(is_exact, non_wildcard_segments, literal_chars, policy_priority)` where stricter policies (`internal` > `human_only` > `restricted` > `expose`) win ties.

## 7. CLI Workflow and Incremental Cache

Tools maintain a local graph snapshot for fast re-runs.

```sh
axp-assess coverage
axp-assess coverage --module cam
axp-assess coverage explain cam.fixture.edit
axp-assess coverage --diff main
```

- **Cache invalidation:** Recompute affected nodes when file hashes, `axp.toml`, build flags, macro/type imports, file names, or analyzer version change.
- **Large repos:** Reports can omit `internal` items from `operations[]` unless `--include-internal` is set, while keeping `summary.counts.internal` exact.
- **Local runs:** `app.commit_sha` accepts 40-char SHA-1, 64-char SHA-256, or `null` with `app.dirty: true` for uncommitted worktrees.

## 8. Privacy and Optional Coverage Badges

- Source code never leaves the developer's machine. Publishing coverage summaries is strictly opt-in.
- Optional hosted endpoints (`/org/app/coverage.svg`, `/org/app/coverage.json`) are additive extensions that never collide with v1 certification routes (`badges/hosted/README.md`).
- Public `/org/app/coverage.json` exposes aggregate fields only (`schemaVersion`, `org`, `app`, `commit_sha`, `generated_at`, `raw_coverage_pct`, `intended_coverage_pct`, `analysis_confidence_pct`, `counts`, `passed`). Never publish `operations[]`, file paths, symbol names, or policy `reason` strings.
- `/org/app/coverage.svg` supports `?mode=raw|intended` and `?theme=light|dark`, showing `AXP Coverage` or `AXP Intended`.
