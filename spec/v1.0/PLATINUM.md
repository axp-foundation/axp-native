# AXP Native 1.0: Platinum Standard

See [authority and conflict resolution](../anas/AUTHORITY.md) for the relationship with [ANAS](../anas/ANAS.md), the rubric, scoring, governance and optional Coverage.

Built for humans. Ready for agents.

- **Wire protocol version:** AXP `1.0.0` (stable `1.0` profiles: `axp.core`, `axp.execution`, `axp.state`, `axp.artifact`)
- **Standard version:** `1.0.0`
- **Machine files:** [`rubric.json`](./rubric.json), [`../schemas/audit-report.schema.json`](../schemas/audit-report.schema.json), [`../schemas/profile.schema.json`](../schemas/profile.schema.json)

In this document, `must` marks a required rule. `can` marks an allowed option.

## 1. Goal and Core Rule

This standard defines **AXP Native Platinum** first. Lower tiers relax specific Platinum rules.

Any programming language, UI toolkit, or operating system can earn Platinum. The standard checks what an app exposes over AXP `1.0.0`, never its internal code.

### 1.1 Zero Outside Test Tools

An **AXP Native Platinum** app must pass its full audit using AXP `1.0.0` alone.

- The audit runner (`axp-assess`) and CI workflow must never require Chromium, Playwright, Puppeteer, Selenium, or Chrome DevTools Protocol (CDP).
- They must never require an OS click driver or an outside image, video, audio, or stream test suite.
- A repository can keep external test tools (like Playwright or ffmpeg) outside the certification workflow for local QA.
- The certification workflow itself runs only through AXP `1.0.0`. The runner checks CI dependencies and runtime limits (`HI-3`).

### 1.2 Why Full AXP Replaces External UI Vision Scripts

Many teams audit UI and UX by taking OS screenshots and sending them to an AI vision script. Those scripts break when CSS changes, window sizes shift, or animations lag. They also risk leaking sensitive pixels and waste tokens on raw base64 images.

Full AXP `1.0.0` replaces that outside layer with built-in controls:

- **Live UI tree:** Replaces DOM scraping and fragile selectors.
- **Session-bound element handles:** Replace raw screen coordinates and CSS paths.
- **Screen capture with privacy masking:** Hides sensitive areas before cropping or sending a frame.
- **`axp.artifact` file handles:** Replace base64 blobs inside JSON messages.
- **Structured UI metrics and `state://` URIs:** Replace visual guesswork and sleep-and-poll loops.
- **Presence and approval prompts:** Stop agents from fighting a human at the keyboard.

Humans, everyday agents, and the Platinum checker all use the same AXP surface.

### 1.3 App Surfaces and N/A Scoring

Not every app has a GUI, media pipeline, or live human co-driver. Pure headless, CLI, database, and backend apps can earn Platinum.

Every audit report and public profile declares five boolean `app_surfaces`:

- `gui`: App renders an interactive visual UI.
- `media`: App produces or inspects discrete images, video, audio, or binary renders.
- `streams`: App emits live event or media streams.
- `mutations`: App changes persistent or in-memory state.
- `human_codriving`: Humans and agents share a live interactive session.

The runner verifies `app_surfaces` against live probes. If probes detect a GUI, media, stream, or write capability, `false` declarations fail.

Checks tied to a `false` surface are marked `not_applicable` (`N/A`). Area scores use integer half-up rounding: `floor((10 * earned + floor(applicable / 2)) / applicable)`.

## 2. Eight Must-Pass Rules (Automatic Failure)

Breaking any applicable rule below blocks **AXP Native Platinum**, even with a score of 90 or higher. Every rule maps 1-to-1 to `rubric.json` and `audit-report.schema.json`.

| Code | Schema ID | Applies When | What Fails Platinum |
| --- | --- | --- | --- |
| `HI-1` | `axp_conformance_pass` | Always | Missing passing `axp-conformance` run for AXP `1.0.0`. |
| `HI-2` | `ci_conformance_wired` | Always | `axp-conformance` is not wired as a blocking CI check. |
| `HI-3` | `zero_external_harness` | Always | Audit runner or CI requires Chromium, Playwright, CDP, OS click drivers, or outside media test suites. |
| `HI-4` | `pure_axp_gui_ux_audit` | `gui: true` | UI tree reports fake or fixed sizes (like `1280x800` or `[0,0,0,0]`), or capture skips mask-before-crop. |
| `HI-5` | `no_inline_base64_media` | Always | Discrete screenshots, renders, audio clips, or exports use inline base64 (including AXP `1.0.0`'s optional `inline_base64` event field) instead of `axp.artifact`. |
| `HI-6` | `no_noop_stubs` | Always | Any advertised capability returns success without real work or observable effect. |
| `HI-7` | `unified_state_coherence` | Always | Drift or echo loops between AXP backend, live GUI view, and saved files on disk. |
| `HI-8` | `blind_agent_self_audit_pass` | Always | Blind-agent self-audit fails, runs fewer than 3 scenarios, or breaks friction budgets. |

### 2.1 Policy Notes: `HI-1` (Board Policy #2) and `HI-7` (Amendment 5)

- **`HI-1` (Board Policy #2):** `protocol_only_no_tools` (`--no-tools`) conformance runs and CLI `--conformance-passed` attestations are capped at `compatible` and excluded from normative calibration freeze. Bronze through Platinum require `with_application_tools` conformance.
- **`HI-7` (Amendment 5):** Mutable applications require independent cross-session mutation proof. Read-only/immutable headless applications require cross-session consistency plus read-only counterfactual verification; there is no `!has_gui_cap` bypass.

### 2.2 Action and Discovery Rules

- Follow RFC 0000 discovery layers. Unauthenticated `GET <base>` returns only the basic `DiscoveryDocument` and never exposes profiles, tools, or auth posture.
- Local desktop apps write a `LocalEndpointManifest` with `0700` directory and `0600` file permissions.
- Authenticated `session.open` returns negotiated `1.0` profiles and grants. Agents discover tools lazily through `axp.index`, `axp.describe`, and `axp.describe_batch`.
- Every capability in `axp.index` must map 1-to-1 to a real handler matching its JSON Schema (`HI-6`).
- Read-only capabilities (`CapabilityAnnotations.read_only: true`) must never change state.
- Mutating capabilities must support `dry_run` preview, `expected_revision` conflict checks (`revision_conflict`), and `idempotency_key` (`idempotency_conflict`).

## 3. UI and UX Self-Audit Over AXP (`gui: true`)

Apps with `gui: true` must expose these controls over AXP `1.0.0`. Apps with `gui: false` mark `HI-4` and GUI-only checks `not_applicable`.

### 3.1 Live UI Tree, Updates, and Element Handles

1. **UI tree URI:** Serve a live read-only UI tree at a revisioned `state://` URI (for example, `state://studio/ui-tree`).
2. **Real measured boxes:** Every visible UI item must report real `x`, `y`, `width`, `height`, and scale. Include role, label, and visibility flags. Fixed fallback boxes fail `HI-4`.
3. **Pagination and updates:** Page large trees by node cap (`ui_tree_max_nodes_per_page`). Send small coalesced diffs tied to the tree revision instead of full dumps.
4. **Capped search:** Support filtered queries over the UI tree (by role, text, visibility, or bounds) with strict result caps.
5. **Safe element handles:** Address clickable controls with session-scoped opaque handles (an app-level extension) tied to the current revision. Reject stale or forged handles with a clear error.

### 3.2 Safe Visual Capture

1. **Frame lock:** Pin captures to a revision number (`viewport_rev` or `document_epoch`). Wait for a complete frame or return an error instead of a torn frame.
2. **Mask before crop:** Hide sensitive areas (passwords, private fields, system secrets) across the full frame before cropping, resizing, or encoding. Cropping before masking is forbidden.
3. **Artifact delivery:** Return captures through `axp.artifact` (`artifact_id`, `media_type`, `byte_len`) with `width`, `height`, `redacted_regions` count, and revision pin. Never inline base64 (`HI-5`).
4. **Permission checks:** Block image capture when the agent lacks image permission.
5. **Headless behavior:** Support visual capture without an open desktop window when possible. If a live window is required and missing, return a clear error instead of a blank image.

### 3.3 Built-In UI and UX Checks

Expose machine-readable UI quality metrics over AXP so checks do not depend on pixel guesswork:

- Clipped or off-screen elements
- Unwanted overlapping elements
- Small click or tap targets
- Text and background contrast scores
- Blank screens or stalled renders
- Font, layout, and image load status

### 3.4 Human Presence and Approval Prompts

1. **Standard AXP presence:** Serve `state://host/presence` matching AXP `1.0.0` (`actor` in `human`, `agent`, `idle`, `unknown`, plus `busy`, `updated_at_millis`, and `reason`).
2. **Human priority:** When `human_codriving: true`, track active human ownership as an app-level control policy. If `busy: true` for `actor: "human"` (or within an activity timeout), agent UI writes must pause, queue, or return a conflict.
3. **Approval gates:** Mark destructive or high-impact capabilities with `requires_approval: true`. Pause jobs in `awaiting_approval` and resolve them through `job.respond`. Never expose admin approval tools in unprivileged agent schemas.

## 4. Images, Video, Audio, and Streams Over AXP

### 4.1 Discrete Media Files (`axp.artifact`)

1. **No base64 in JSON (`HI-5`):** Deliver all discrete binary media through `axp.artifact`. This covers screenshots, renders, PDFs, recorded audio clips, video exports, and diagnostic dumps. Never use AXP `1.0.0`'s optional `inline_base64` event field for media.
2. **Real AXP `1.0.0` fields:** Use `ArtifactMeta` (`id`, `media_type`, `byte_len`, `filename`) on `PUT /artifacts`. Use `ArtifactRef` (`artifact_id`, `media_type`, `byte_len`, `filename`) in job results. Both IDs are lowercase 64-char SHA-256 hex digests.
3. **Byte-range reads:** Serve `GET /artifacts/{id}` with HTTP `Range: bytes=<start>-<end>`, returning `206 Partial Content` and `Content-Range`, or `416 Range Not Satisfiable` for invalid ranges.
4. **Grant enforcement:** Require `artifact.read(*)` or `artifact.read(<sha256>)` for reads. Return `-32002` (HTTP `403`) without a valid grant.
5. **Byte integrity:** Verify downloaded bytes against the SHA-256 `id`. Note that SHA-256 checks transport integrity, not cross-OS pixel equality.

### 4.2 Real-Time Media and Resumable Streams

1. **Continuous real-time streams:** High-rate live video or audio streams do not mint one `axp.artifact` per frame. Use binary streaming or bounded ring-buffer segments, plus periodic `axp.artifact` checkpoints.
2. **Resumable SSE:** Support `from_offset` on `/job/attach` and `from_seq` on `/state/subscribe`. HTTP `Last-Event-ID` takes priority on both.
3. **Replay gap handling:** If a `/state/subscribe` cursor expires, return `-32005` (HTTP `409`). Include `details.reason: "replay_gap"`, `details.earliest_seq`, and `details.latest_seq`.
4. **Real AXP job states:** Follow AXP `1.0.0`'s closed `job_status` set: `pending`, `running`, `awaiting_approval`, `exited`, `killed`, `failed`, `interrupted`. Canceling a job via `job.cancel` ends in `killed`.
5. **Fast control calls:** `job.status`, `job.cancel`, and `job.respond` must never block behind heavy compute or media jobs.
6. **Stream status URIs:** Expose light revisioned `state://` URIs. Report readiness, frame counts, byte totals, dropped frames, and latest checkpoint `artifact_id`.

## 5. Automated Self-Audit Loop

Every **AXP Native Platinum** app must pass a repeatable self-audit. Two separate AXP `1.0.0` clients run the audit with zero internal access.

### 5.1 Blind Agent

- Connects as an unprivileged AXP `1.0.0` client using only `session.open`, `axp.index`, `axp.describe`, `state://` URIs, and `axp.artifact`.
- Runs at least **3 scenarios**, plus at least one scenario per `true` `app_surfaces` entry and major capability group.
- Pins `benchmark_version`, `model_id`, `model_config`, `fixtures_digest`, `token_budget`, and `time_budget_s` for reproducibility.
- Logs every call, duration, retry, and schema error into a run trace.

### 5.2 Independent Checker and Consistency Probes

- Opens a fresh AXP session after the Blind Agent finishes and never trusts self-reported success.
- Runs active consistency probes to catch fake measurements and silent no-ops:
  - Resizes, scrolls, or mutates state and confirms UI bounds and revisions actually change (`HI-4`).
  - Invokes write actions and confirms state revisions or emitted artifacts actually change (`HI-6`).
- Verifies results strictly over AXP:
  - State values via `state.read` and `state.read_batch`
  - `axp.artifact` existence, `media_type`, HTTP `Range` reads, and SHA-256 byte integrity (`HI-5`)
  - Matching state across headless, GUI, and disk (`HI-7`)
  - Undo via `undo_token` or rollback, plus session reload when `durable_sessions: true`

### 5.3 Friction Budgets and Tickets

The self-audit computes friction metrics from the run trace and `session.audit`:

- `scenarios_run`: at least `3` and covering every `true` surface (all must pass for Platinum)
- `schema_errors`: `0`
- `failed_jobs / total_jobs`: at most `0.02`
- `retry_count / total_jobs`: at most `0.10`
- `median_latency_ms` and `p95_latency_ms` recorded per run
- Reproducibility pins: `benchmark_version`, `model_id`, `fixtures_digest`, `token_budget`, `time_budget_s`

Every broken rule or budget miss creates a typed ticket (`category`, `severity`, `repro_step`, `expected`, `actual`, optional `artifact_id`). Any open blocking ticket fails Platinum.

## 6. Operational Performance Limits

Operational limits split into universal interoperability minimums and deployment-configurable budgets.

| Limit Key | Class | Rule | Purpose |
| --- | --- | --- | --- |
| `max_artifact_bytes` | Interoperability | Explicit advertised cap (default <= 100 MiB) | Prevents unbounded artifact writes |
| `ui_tree_max_nodes_per_page` | Interoperability | <= 500 nodes per page (when `gui: true`) | Prevents context-window blowup on large UIs |
| `sse_replay_buffer_events` | Interoperability | Bounded ring buffer (default >= 256 events) | Guarantees `Last-Event-ID` resume without leaks |
| `artifact_ttl_s` | Deployment | Explicit retention or pin/release GC policy | Prevents unbounded disk growth |
| `sse_heartbeat_ms` | Deployment | Configurable keepalive (default <= 30000 ms) | Detects idle stream disconnects |
| `max_concurrent_captures` | Deployment | Explicit concurrency cap (default 1 to 4) | Prevents capture storms from freezing rendering |

## 7. Ten Scored Areas and Tier Ladder

Each area scores `0` to `10` points (`100` points total), scaled across applicable checks. See [`rubric.json`](./rubric.json) for exact weights and layers (`conformance`, `probe`, `self_audit`).

### 7.1 Ten Areas (Platinum Floor: All Applicable >= 8, D9 >= 9)

| ID | Area | What Platinum Requires |
| --- | --- | --- |
| `D1` | **Discoverability** | Clean RFC 0000 L0 `DiscoveryDocument` (and `0600` local manifest), authenticated `session.open` profiles, compact `axp.index`, and `axp.describe` / `axp.describe_batch`. |
| `D2` | **Semantic Capabilities** | Clear domain capabilities with strict JSON Schemas, `CapabilityAnnotations`, `idempotency_key`, `dry_run`, `expected_revision`, and zero fake stubs (`HI-6`). |
| `D3` | **State Awareness** | Fast lazy `state://` URIs (`state.list`, `state.read`, `state.read_batch`), rising revisions, `/state/subscribe` with `from_seq` and `replay_gap`, window scoping for multi-window apps, and real UI tree when `gui: true` (`HI-4`). |
| `D4` | **Self-Learning and Self-Describing** | Actionable schemas, RFC 0010 error codes with `field_path` and recovery hints, and built-in diagnostics so a new agent succeeds without external docs. |
| `D5` | **Execution and Long-Running Jobs** | Closed AXP `1.0.0` `job_status` lifecycle, resumable `/job/attach` (`from_offset` / `Last-Event-ID`), `job.cancel` to `killed`, `wait_ms`, and fast control calls. |
| `D6` | **Verification and Perception** | Pure-AXP verification with zero outside harnesses (`HI-3`): measured UI tree, masked capture, perception metrics (when `gui: true`), `axp.artifact` media (`HI-5`), and independent checker pass. |
| `D7` | **Recovery, Undo, and Durability** | Atomic writes, `expected_revision` conflict guards, `undo_token` or undo/redo rollback, crash-safe state sync (`HI-7`), and `lifecycle.durable` / `reattachable` sessions when declared. |
| `D8` | **Human Collaboration and Presence** | Standard `state://host/presence`, actor attribution, human-first conflict yield when `human_codriving: true`, and `awaiting_approval` + `job.respond` staging for risky actions. |
| `D9` | **Security and Confinement** | Loopback or `0600` UDS default, bearer token + `Host`/`Origin` checks, strict `fs`/`artifact.read` grants, `session.delegate` narrowing, honest `enforced_by`, mask-before-crop, origin/trust tags on untrusted external content, and OS sandboxing where untrusted code runs. |
| `D10` | **Efficiency and Ergonomics** | Passes Platinum friction budgets (`schema_errors == 0`, low retries/failures), small state diffs, `axp.artifact` offloading (`HI-5`), and enforced operational limits. |

### 7.2 Tier Ladder

An app earns the **highest tier** whose minimum score, area floors, and required rules all pass. Lower tiers have no upper score cap.

| Tier | Public Label | Min Score | Minimum Rules |
| --- | --- | --- | --- |
| `compatible` | `AXP Compatible` | n/a | Pass `axp-conformance` (AXP `1.0.0`). |
| `bronze` | `AXP Bronze` | `25+` | `D1 >= 4`, `D2 >= 4`, `D9 >= 4`. |
| `silver` | `AXP Silver` | `50+` | Bronze rules + `D3 >= 5`, `D5 >= 5`, `D9 >= 6`. |
| `gold` | `AXP Native Gold` | `75+` | Silver rules + all applicable areas >= 5, `D6 >= 7`, `D7 >= 7`, `D9 >= 8`. |
| `platinum` | `AXP Native Platinum` | `90+` | Gold rules + all applicable areas >= 8, `D9 >= 9`, all applicable `HI-1` to `HI-8` passed. |

### 7.3 Nine Standard Capability Flags

Both `audit-report.schema.json` and `profile.schema.json` report `true` or `false` for all 9 `capabilities`:

1. `headless_operation`: Runs full workflows and checks without a desktop window or display server.
2. `live_synchronization`: Keeps AXP backend, live GUI, and disk files in sync without echo loops.
3. `self_describing`: Provides complete schemas, error fix hints, and guidance so new agents need no outside docs.
4. `human_takeover`: Serves `state://host/presence`, yields to active humans, and stages risky actions for approval.
5. `undo_and_recovery`: Supports `undo_token` or rollback and recovers cleanly from failed writes.
6. `artifact_management`: Serves discrete binary media through `axp.artifact` with HTTP `Range` reads and SHA-256 digests.
7. `long_running_jobs`: Runs async jobs with resumable SSE (`from_offset` / `Last-Event-ID`) and `job.cancel` to `killed`.
8. `os_sandboxed`: Runs untrusted code or content inside fail-closed OS isolation (`enforced_by: "os"`).
9. `durable_sessions`: Persists session state, receipts, and history safely across restarts (`lifecycle.durable: true`).

## 8. Trust and Certification Rules

### 8.1 Free and Zero Telemetry

- Certification and badges are free for open-source and commercial apps.
- Certified apps never send runtime telemetry to an AXP server. All checks run locally or in your own CI.

### 8.2 Evidence-Computed Scores

Scores come strictly from machine-readable audit reports (`../schemas/audit-report.schema.json`). Developers never type in a self-claimed score.

- **`verified`:** Produced by a reproducible CI run with signed `provenance`. The proof links commit SHA, spec version, `axp-conformance`, and audit trace.
- **`self-assessed`:** Generated locally or without signed CI proof. Self-assessed apps must display that label and cannot claim `verified` Platinum.

### 8.3 Version Pinning, Badge States, Downgrade, and Revocation

1. **Pinned versions:** Every report, profile, and badge pins AXP `1.0.0`, standard `v1.0`, `commit_sha`, and `valid_until`. Include the release tag when present.
2. **Badge states:** Hosted badges show four states: `verified` (metallic mark), `self_assessed` (`SELF-ASSESSED` label), `stale` (expired), and `revoked` (HTTP `410`).
3. **Tier downgrade:** Losing a Platinum-only rule (like `HI-4` or `HI-8`) drops the app to its highest passing lower tier.
4. **Full revocation:** Falsified provenance, broken `axp-conformance`, or deliberate security fraud revokes all certification tiers.

## 9. Real-World App Calibration (Examples Only)

This table shows real strengths and blockers found in four ecosystem apps. No app needs to copy their language or libraries.

| App | What Already Meets Platinum | What Blocks Platinum Today |
| --- | --- | --- |
| **`calibr`** | Runs a full blind-agent + independent checker loop (`calibr-dogfood`) with friction metrics and typed tickets. Serves `state://studio/{state,ui-tree,activity}` and `state://host/presence`. Sends PNG and STEP files via `axp.artifact` with byte-range reads. Hides `approve_job` from agent schemas and stages ghost-diff previews. | GUI snapshot mirroring still taps internal mutexes (`sync_automation_snapshots`). Screenshot capture needs a live viewport host with no headless fallback yet. |
| **`zenith`** | Renders `png`, `pdf`, `svg`, `scene`, `html`, and `email` through `axp.artifact` with zero inline base64. Provides built-in page quality checks (`zenith.perceive.page`). | **Fails `HI-2`:** CI conformance unwired. **Fails `HI-4`:** `snapshot_ui_tree` returns fixed `1280x800` sizes and `[0,0,0,0]` selection boxes. **Fails `HI-6`:** `StudioAction::SetTool` does nothing. **Fails `HI-7`:** `push_axp_source` skips some out-of-band edits. |
| **`gliderun`** | Exposes 40 `gliderun.*` actions with non-blocking stdio and HTTP handlers, safe default config locks, and clear safety modes (`DryRun`, `Guide`, `Confirm`, `Live`). | **Fails `HI-5`:** `screenshot_base64`, `wav_base64`, and `pcm16_b64` send inline base64 inside JSON. **Fails `HI-3`:** `apps/desktop/scripts/verify-ui.mjs` checks UI outside AXP. **Protocol gap (`D3`):** uses custom `gliderun://` state URIs instead of `state://`. |
| **`axp-browser`** | Strong blueprint for zero-outside-harness UI and media audits: live projection diffs, capped UI queries, opaque element handles, frame-locked mask-before-crop capture, built-in audio/video/stream handling, and fail-closed OS sandboxing (`sandboxr`, Landlock, seccomp). | **Fails `HI-5`:** `browser.capture` still includes optional `image_base64` inside JSON instead of using `axp.artifact` only. |
