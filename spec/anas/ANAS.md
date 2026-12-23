# AXP Native Application Standard (ANAS)

**Mandatory Implementation Standard · Draft 0.2.0 · 23 December 2026**  
Applies to all applications, developers, maintainers, and AI coding agents targeting Agent Execution Protocol (AXP) 1.0.0 and AXP Native 1.0. Compliance with ANAS is mandatory for AXP Native engineering; this standard confers no certification badge on its own.

> When an agent opens a tab, the browser must be able to navigate it. When a person closes that tab, the agent must see it disappear. When either saves the page, the other must be able to open the result.

This is the basic design test for an AXP Native application. A person and an agent can use different controls, receive different permissions and see different amounts of information. Within the same authorized session, they operate on the same application objects. A completed action means the application did the work it promised.

## Contents

1. [Scope and authority](#1-scope-and-authority)
2. [Decide what the application promises](#2-decide-what-the-application-promises)
3. [Design one application](#3-design-one-application)
4. [Build one operation end to end](#4-build-one-operation-end-to-end)
5. [Design the agent interface](#5-design-the-agent-interface)
6. [Execute commands safely](#6-execute-commands-safely)
7. [Keep state coherent](#7-keep-state-coherent)
8. [Support graphical and headless operation](#8-support-graphical-and-headless-operation)
9. [Handle authority and human control](#9-handle-authority-and-human-control)
10. [Deliver jobs and artifacts](#10-deliver-jobs-and-artifacts)
11. [Prove the effect](#11-prove-the-effect)
12. [Make release claims defensible](#12-make-release-claims-defensible)
13. [Worked example for a browser](#13-worked-example-for-a-browser)
14. [Apply the standard to other products](#14-apply-the-standard-to-other-products)
15. [Repair an existing implementation](#15-repair-an-existing-implementation)
16. [Templates for developers and coding agents](#16-templates-for-developers-and-coding-agents)
17. [References and maintenance](#17-references-and-maintenance)

## 1. Scope and authority

ANAS is the **mandatory engineering standard** governing application developers, maintainers, coding agents, and reviewers from feature design through release. Every repository building an AXP Native application MUST adopt ANAS in its developer and coding-agent instructions (`AGENTS.md` / `CONTRIBUTING.md`) and enforce its pull-request and CI gates. It applies to a new product, an existing application adopting AXP, or a provider backed by another service, independent of language or framework.

| Document | Decision it owns |
| --- | --- |
| AXP protocol and schemas | Which messages, profiles, grants, errors and lifecycle semantics interoperate |
| AXP Native and its rubric | Which quality requirements, evidence, floors and hard invariants determine a tier |
| AXP Coverage | How to discover, classify and count operations and exposure |
| This draft | How a team designs, implements, tests and releases real application behaviour |
| Product contract | Which tasks, platforms, modes and handoffs the product promises to users |

**MUST** marks a requirement for following this draft. **SHOULD** permits an alternative when the team records its rationale and equivalent protection. **MAY** marks an option. Examples, suggested filenames and pseudocode are informative. Requirements apply to the surfaces and behaviours described in each clause. Sections 2–12 define the engineering requirements. The remaining sections show how to apply them.

The upstream documents control their respective decisions. ANAS adds engineering checks inside a project. It does not add wire fields, change the Coverage formulas, award badges or make source inspection a condition of black-box certification. When documents disagree, preserve the upstream contract, record the conflict and withhold the disputed claim until resolved.

A narrowly scoped product can implement its selected operations well. A product promising full human parity takes on an additional obligation to account for every user-facing operation. A tier alone cannot establish that promise.

## 2. Decide what the application promises

### 2.1 Define workflows before capabilities

**ANAS-01.** The team MUST describe each supported workflow in terms a user can verify. Record the starting state, actor, target, permitted actions, completion condition, failure condition and what remains after closing or restarting. Include recovery paths that users depend on.

For example, “download a report” ends when the authorized recipient can retrieve the requested report and open its contents. “Start a download” ends earlier, when the real transfer service accepts the job and provides an identity that can be monitored. These are different promises.

Declare supported platforms, build features, deployment configurations and which workflows work headlessly, graphically or across a live handoff. Identify required services and devices. A server with no GUI has no obligation to invent a window. A desktop application running without a visible window still has the graphical obligations of its declared product.

### 2.2 Inventory the application independently

**ANAS-02.** Derive the inventory from user entry points and the commands they invoke. Inspect menus, shortcuts, context actions, gestures, toolbars, dialogs, accessibility actions, preferences, CLI commands, public APIs and extension surfaces where supported. Include conditional actions that appear only with a selection, a specific role or a failed job. Compare the result with actual user workflows and the product roadmap.

Keep three lists distinguishable even when stored together.

| List | What belongs there | What it can establish |
| --- | --- | --- |
| Current operations | Behaviour available in the product build, independently discovered | What a user can do today |
| Planned operations | Desired behaviour missing from the product or a target mode | Work remaining against the product promise |
| Published AXP surface | What a particular build and authorized session can discover and invoke | What that client is offered |

Map each entry point to an operation and each operation to its AXP route, including required parameters. Count aliases once. Keep distinct effects separate even when they share a function. “Close tab” and “close other tabs” have different targets and consequences. A single typed dispatcher can implement both.

Record the exposure decision, rationale, accountable owner and test for each operation. Review exclusions whenever an entry point changes. An unavailable implementation MUST remain a gap. It cannot become human-only, internal or inapplicable merely because it is difficult. A policy that reserves final approval for a person can still allow the agent to prepare and monitor the work.

### 2.3 Define full parity precisely

**ANAS-03.** A full-parity claim MUST name the reference build, platforms, roles and modes. Every in-scope user operation, meaningful option, target and supported recovery path MUST have a demonstrated equivalent outcome. Every interactive control on a claimed graphical surface MUST be discoverable and operable in its relevant state, or explicitly disclosed as an exception. Include transient surfaces such as popovers and permission prompts.

Report missing product functionality separately. Parity with an incomplete browser says nothing about compatibility with every website. Where an external authority reserves an action for a person, publish the boundary and qualify the claim. Never count a successful handoff as autonomous completion.

## 3. Design one application

**ANAS-04.** Assign one authority for each fact. Identify who decides whether an operation succeeded, who owns its objects, and how other components learn about changes.

| Component | Responsibility | Example |
| --- | --- | --- |
| Interface adapter | Resolve intent, validate representation, identify actor and target | Menu, keyboard shortcut, CLI, AXP provider |
| Application command or query | Apply rules, authorize, coordinate work and define completion | Create a tab in a particular window |
| Domain authority | Own the real object and its lifecycle | Browser engine, document model, database, remote service |
| Projection | Present an authorized, versioned view of authoritative facts | Tab strip, state resource, search index |
| Persistence | Retain the facts covered by the durability contract | Saved document, session snapshot, receipt log |

The same application operation MUST enforce the same domain invariants through every interface. Prefer a shared command service. Existing applications may use an established command bus, UI-thread dispatcher, library or remote API. A separate process is acceptable when it invokes the authority and observes its outcome. The architecture need not use a single database, thread or language.

An AXP adapter MAY own protocol sessions, grants, subscriptions, request deduplication, artifact references and caches. It MUST NOT invent a second set of business objects that can succeed independently of the application. A database can be the authority for bookmarks if the actual bookmark manager uses it. Writing a row called “running” cannot start playback.

**Review test.** Disconnect the subsystem required for a new operation. Can the handler still report fresh completion? If so, identify an alternate legitimate authority or reject the implementation. Repeat with reads after changing the object through a different interface. Document cache freshness and any permitted offline behaviour.

### 3.1 Separate intent from presentation

A UI click may resolve focus, selection and modifiers before generating a command. A semantic AXP request can supply explicit identifiers. Both converge before domain validation and execution. The agent need not simulate pointer movement to perform a domain action. A request to exercise a particular menu, drag or focus transition must go through the real interaction path and prove that interaction.

Keep the dependency direction clear. The application must be able to execute its domain rules without importing AXP transport types. A headless build must be able to run all promised commands without constructing a visible desktop. When an existing application depends on a GUI event loop, extract the command boundary or host the required runtime offscreen and test it under the promised conditions.

### 3.2 Single-definition operation registry

Maintaining parallel GUI callbacks, AXP handlers, schemas, permission checks and parity tests by hand creates a recurring maintenance tax that encourages drift and stubbing. Where the language and framework allow, define each domain operation once in a canonical typed registry and project its interfaces from that definition:

- **Developer defines once:** typed parameters, bounds, domain logic, state transitions, permission requirements, preview/revision behaviour and expected outcome.
- **Shared layer derives:** GUI command bindings, AXP capability registration, strict JSON Schemas, `CapabilityAnnotations`, grant enforcement, progress streaming and parity test scaffolding.

A registry reduces boilerplate, but it does not replace independent discovery (**ANAS-02**). Assessment and CI MUST still scan user entry points outside the registry so GUI-only controls or direct mutations cannot hide from parity checks.

## 4. Build one operation end to end

**ANAS-05.** For each distinct effect, complete the following sequence before advertising it in a release. Teams may develop multiple operations concurrently. Each needs its own evidence.

1. **Specify the outcome.** Write a fixture and an assertion that would fail if the handler only echoed its input. Select a negative case and a second target that must remain untouched.
2. **Find the authority.** Trace an existing user action to its owner. If the feature is new, implement the owner and its application contract first. If the dependency is unavailable, record the gap.
3. **Implement the shared path.** Resolve identity, enforce policy, validate state, perform the operation, handle failure and expose the committed result. Test this path directly.
4. **Connect the interfaces.** Route each supported human entry point and the AXP adapter through that path. Connect state readers, views, events, persistence and recovery as applicable.
5. **Exercise a candidate build.** Use test-only registration or a private candidate to discover, describe and invoke the operation through a real client. Check the effect through a different observation path. Repeat in every claimed mode.
6. **Publish together.** Ship the working handler, accurate schema, policy, state contract, tests and evidence together. Compare the packaged release surface with the tested one.

A schema, interface trait or mock may precede implementation in a development branch. Production discovery MUST exclude unfinished actions and options. A feature flag is useful only when an enabled release configuration also passes its tests. Enforce the same boundary for direct invocation, aliases, batches and generic dispatchers.

## 5. Design the agent interface

**ANAS-06.** Give a new client enough information to discover an operation, select the right target, predict consequences, perform it and verify the result without private source knowledge.

Use AXP 1.0.0 discovery and negotiated profiles. Keep the index compact. Put precise argument and result details in descriptions and schemas available on demand. Each advertised capability MUST resolve to a real handler for all documented variants. Distinguish stable functionality from optional extensions.

- Name capabilities by the user's intent. Prefer bounded, typed operations over a tool for each widget or an unrestricted string interpreter.
- Split actions when permissions, risk, completion or recovery differ substantially. Group related variants when their semantics are clear and each variant can be independently checked and authorized. An inventory operation does not require a 1-to-1 top-level capability; group cohesive operations with matching risk and permission boundaries under typed sub-actions or parameters to keep `axp.index` compact. There is no target tool count.
- Define identifiers, units, bounds, defaults, ordering, pagination, preconditions, effects and result interpretation. Describe how to obtain valid identifiers and how to verify completion.
- Mark read-only operations accurately. Reads MUST leave application state unchanged. If opening a message marks it read, expose that consequence as a mutation.
- Distinguish unsupported functionality, missing permission, unavailable runtime dependency, invalid target, stale state and failed execution using the applicable protocol errors and safe, actionable details.
- Constrain generic actions to the same permissions as specialized ones. If an operation is forbidden through its named capability, an alternate route MUST NOT silently bypass that restriction.

A disabled control can be visible with a reason and a prerequisite. An installed capability may be temporarily unavailable. A permanent placeholder has no place in the advertised surface. Keep policy-sensitive resources hidden where disclosure itself would violate policy.

## 6. Execute commands safely

**ANAS-07.** Mutating capabilities MUST implement the AXP Native preview, revision and idempotency contracts. Bind execution to the intended actor, resource scope and target. The following is application pseudocode, independent of wire encoding.

```text
execute(intent, context):
    validate_shape_and_resolve_scope(intent, context)
    authorize_request(context, intent)
    if preview_requested:
        return plan_without_committing(intent, current_snapshot)

    within the authority's concurrency boundary:
        check_current_grant_and_control(context, intent)
        check_for_replay_or_conflicting_key(context, intent)
        resolve_stable_target_and_check_revision(intent)
        validate_domain_rules_and_required_approval(intent)
        commit_effect_or_record_real_job(intent)
        retain_outcome_and_change_record()
    publish_committed_changes()
    return outcome_with_verification_reference()
```

The concurrency boundary can be a transaction, serialized actor or conditional write. Never hold a global application lock while waiting for a user, remote job or renderer. Recheck mutable preconditions when work resumes.

| Condition | Required application behaviour |
| --- | --- |
| Dry run | Predict effects, affected objects, irreversible steps and required approval. Do not change product state, reserve a live effect key or start external work. |
| Stale expected revision | Reject with the applicable revision conflict before mutation. Provide a safe way to refresh. |
| Same key and same logical request | After access checks, return the retained outcome or running job within the promised replay window. Do not repeat the effect, even if the first write advanced the revision. |
| Same key and different request | Reject the idempotency conflict. Include scope, target, arguments and relevant preconditions in request identity. |
| Concurrent duplicate | Serialize or join the in-flight request. A read followed by an unlocked insert is insufficient. |
| Desired state already holds | Report the actual unchanged state accurately. Do not mint an artificial revision to make a test pass. |
| Dependency accepts work | Return the real job or pending outcome. Claim completion only after the promised postcondition holds. |
| Connection lost after submission | Reconcile by receipt or provider identity. If the outcome is uncertain, expose the uncertainty and prevent an unsafe automatic repeat. |

Define receipt retention, restart guarantees and scope. Use atomic persistence where possible. For external effects, use provider deduplication, a durable work record and reconciliation as appropriate. Never promise exactly-once delivery across an unsupported boundary.

For batches, document order, limits, atomicity and the first failure behaviour. Check each step under the caller's authority. Return enough information to identify committed, skipped, failed and uncertain steps. Define rollback or compensation for partial success. Undo must affect the original object and respect intervening edits. Describe irreversible operations honestly.

## 7. Keep state coherent

**ANAS-08.** For each state resource, define the owning subsystem, scope, stable identity, revision source, freshness guarantee, access rules and persistence policy. Expose bounded, lazy observations through the supported AXP state methods. A revision identifies a real version of a defined resource. A timestamp generated at read time is insufficient.

1. Commit through the authority. Record the affected identities and revision. Deliver changes to all relevant projections, regardless of whether a person, agent, background task or external service initiated the change.
2. Distinguish domain, view and artifact revisions. Tie a rendered frame to its source state and view. If rendering lags, expose the last rendered revision and let clients wait for convergence with a deadline.
3. Subscribe from a known sequence where supported. Detect gaps, fetch a consistent snapshot and resume from its matching cursor. Deduplicate delivery without suppressing legitimate changes by another actor.
4. Scope handles to their lifetime. Closing a document, navigating a page or replacing a view must invalidate obsolete handles. A stale handle must never silently refer to a new object at the same position.
5. Keep synchronization one-way per committed event. Applying a view update must not dispatch the originating mutation a second time. Correlate requests, commits and projection updates for diagnosis.

**ANAS-09.** Define what survives disconnect, process restart and explicit save. A document with unsaved changes should retain its dirty state until saved. Its disk copy should still represent the last successful save. Do not force an automatic save merely to make two observations equal.

For durable writes, use atomic replacement or transactional commit as appropriate. Test interrupted saves and recovery with a fresh process. Restore only authorized resources. A restored client must not regain expired rights. For ephemeral sessions, verify cleanup and the documented loss of state. Test private browsing, temporary workspaces and ordinary durable profiles separately.

## 8. Support graphical and headless operation

**ANAS-10.** For each promised mode, execute the same workflow against equivalent fixtures and compare meaningful outcomes. Define allowed differences in advance. Generated identifiers, timing and device scale may differ. Target identity within a live session, business rules and durable content must remain consistent.

| Mode | Minimum demonstration |
| --- | --- |
| Headless | Launch without a desktop window or display server. Discover, execute, observe and recover. Render on demand when the workflow needs visual output. |
| Graphical | Operate the real running application. Verify visible state, focus, selection and any consequential dialog. Exercise the actual control when claiming control coverage. |
| Live attachment | Attach the GUI to existing work. Preserve object identity, authorization context, unsaved edits and running jobs. No silent reload or replacement session. |
| Detachment | Remove presentation while preserving work promised to continue. Verify progress and reattach to the same objects. |

A hidden window requiring a display server does not meet the headless definition. A separate offscreen renderer is acceptable if it consumes the real model and produces the promised content. A window-management action that has no headless meaning must be described as such. Expose an equivalent domain action where one exists. Never return synthetic success for an unavailable platform service.

### 8.1 Graphical interaction

**ANAS-11.** A declared graphical surface MUST expose a live, scoped tree with stable handles, roles, accessible names, enabled and selected state, visibility, measured bounds and scale. Include menus, dialogs, nested views, overlays and application-owned chrome. For custom canvases, expose meaningful scene objects, selection, coordinate transforms and supported interactions. Provide scoped visual observation where semantics alone are insufficient.

Resolve controls from the active view and its actual layout. Support relevant focus, text entry, keyboard, scrolling, pointer, drag, selection and dismissal behaviour. Respect modal blocking, hit testing and disabled state. Bounds must reflect the actual viewport, scrolling, clipping and device scale. Page large trees and tie diffs to revisions. Handle virtualization by exposing how to reveal and reacquire an item.

Test with two deliberately different layouts. Choose an element expected to move or reflow, plus a control expected to remain fixed. Check both. Exercise keyboard-only navigation, focus restoration, text scaling, clipping, overlap, label quality and practical target size. A changing frame hash alone cannot verify layout.

## 9. Handle authority and human control

**ANAS-12.** Bind each request to its authenticated principal, session, granted capabilities, resource scope and application permissions. Apply the most restrictive applicable decision. A protocol grant cannot override the product's account, tenant, document, origin or role restrictions. Check access on reads, writes, subscriptions, exports, artifact retrieval, retries and job resumption.

Use least privilege. Treat page text, imported files, model output and remote metadata as untrusted data. They cannot confer permission or approve their own instructions. Keep secrets out of schemas, logs, state diffs, error details and captures. Report the enforcement actually in use. Fail closed when required isolation is unavailable. Do not label in-process checks as OS isolation.

**ANAS-13.** For shared control, publish presence through `state://host/presence` and define ownership by target or session. When a person takes control, stop dispatching conflicting agent input. Pause, reject or explicitly queue affected work. Identify already-committed effects and in-flight work that cannot be stopped. Continue safe observation only within the grant.

Approval must describe the exact action, target, material parameters, consequences and requesting actor. Bind the decision to that proposal, authorized approver and validity period. Reject expired, denied, reused or materially changed proposals. A client must never be able to approve its own request by simulating input to the approval control. If headless execution requires a person, expose a pending decision or a clear inability to proceed.

On release of control, refresh state and revalidate targets, grants, approvals and revisions. Never replay buffered clicks against a changed screen. Test takeover during an edit, during approval and after an irreversible job has started.

## 10. Deliver jobs and artifacts

**ANAS-14.** Long-running work MUST have an observable lifecycle backed by the real worker. Define acceptance, progress where measurable, completion, failure, cancellation and recovery. Distinguish a cancellation request from a stopped worker. Check the final output and residual effects. Keep status, cancellation and response calls responsive under load.

Bound queues, concurrency, payload sizes, replay history and resource use. Document deadlines, backpressure and overflow behaviour. For supported streams, provide ordered resumable delivery, handle replay gaps and stop delivery when access expires. Use the negotiated protocol mechanisms. A preview profile cannot be silently required for a stable-only workflow.

**ANAS-15.** Deliver discrete binary results through `axp.artifact`. Bind the result to the authorized resource, operation, revision and requested region or range. Supply the required media type, length, integrity and access information. Support the applicable range, expiry and retention rules. Never place inline base64 media in the Native interface.

For screenshots, resolve the actual frame and sensitive regions at the same revision. Mask the full source before cropping, scaling, encoding, caching or exposing any derivative. If safe masking cannot be established, fail closed. Check thumbnails, recordings, overlays and alternate export routes. Protect semantic state independently of pixel masking.

Verify that the output is useful. Decode an image and locate expected content. Reopen an export and inspect its data. For audio and video, test content, duration, ordering and discontinuities using a known varying fixture. Validate pagination and selected ranges where relevant. A valid digest proves which bytes arrived. It cannot prove that those bytes represent the requested document.

## 11. Prove the effect

**ANAS-16.** Each advertised operation and materially distinct variant MUST have a repeatable test that can distinguish real execution from a plausible false success. Use the release implementation, scoped disposable fixtures and a client that invokes the public AXP surface. Do not run destructive tests against real customer resources.

### 11.1 Construct an independent check

1. Prepare two targets with different, run-specific content. Record the relevant baseline through an authorized observation path.
2. Invoke the operation against one target. Preserve the request identity, result, job and revision where applicable.
3. Verify the promised outcome through a consumer of that effect. A second reader of the provider's private table is still the same evidence source. Prefer a downstream operation that requires the real object.
4. Check the untouched target, unauthorized scope and expected absence of collateral effects. For reads, vary the underlying source independently and verify the returned values without side effects.
5. Repeat relevant conflict, replay, denial, dependency failure, cancellation and recovery cases. Force at least one case where the desired state already holds.
6. Restore or discard the fixture. Record any failed cleanup. Never reclassify an inconclusive run as a pass.

**Test the test.** During development, replace a real result with a plausible stub, omit the commit, route to the wrong target or return yesterday's artifact. The acceptance test should fail for the expected reason. Keep fault injection outside production execution and certification. A verifier that accepts the broken variant needs repair.

| Claim | Insufficient evidence | Useful independent observation |
| --- | --- | --- |
| Open a tab | An identifier appears in a list | Navigate that identity, inspect the loaded content, then close it through another surface |
| Pause a debugger | Stored paused flag | A controlled script stops advancing at the selected location and resumes on command |
| Set a preference | Successful write and readback | The affected product behaviour changes and persists under its declared policy |
| Export a PDF | Nonempty bytes and valid header | Reopen the result and find the fixture's text, selected pages and expected layout |
| Reject a write | An error response | Original content, downstream effects and queued jobs remain unchanged |
| Perform a read | Structurally valid JSON | The observed value follows a change made independently at the source |
| Cancel a computation | A cancelled label | Worker activity ends and incomplete output cannot be mistaken for a finished result |

### 11.2 Separate engineering tests from certification

**ANAS-17.** Internal engineering tests MAY inspect source, instrument calls, inject faults and use independent test infrastructure. Keep this evidence separate from the AXP Native Platinum audit. That audit uses only AXP 1.0.0 through its stable profiles, with no external UI driver, debugging backdoor, direct disk inspection or outside media harness.

The blind agent receives the task and allowed resources, discovers the application and performs the work. A separate checker opens a fresh authorized session to the same intended resources and verifies the result through AXP. Where durable output is claimed, reopen it through the application. Where a session is private, provide a legitimate scoped verification path or mark that assertion unverified. Never weaken access controls for the checker.

Follow the pinned Platinum specification for scenario coverage, friction budgets, independent consistency probes, provenance and tickets. Its minimum scenario count is a certification floor. It cannot establish that every branch of a large application works. Keep the operation suite and blind workflow suite separately visible.

If all available AXP observations can be fabricated by one disconnected provider, record the limitation. Add a real downstream consumer or withhold the claim. A black-box check alone cannot prove internal architecture.

### 11.3 Independent outcome verification vs. external harnesses

Independent outcome verification is permitted and required where state must be corroborated: the assessor observes fixture-owned consequences and validates returned artifacts locally (digest, media type, range reads, and decoded content) without driving the application outside AXP. Prohibited external application-driving harnesses are Playwright, Puppeteer, Selenium, Chrome DevTools Protocol (CDP), and OS click drivers.

Read-only authority derives solely from the authoritative `axp.describe` contract (`annotations.read_only == true`) or an explicit `dry_run: true` invocation—never from caller-supplied variant labels.

### 11.4 Counterfactual and anti-tautology verification

**ANAS-19.** Every mutable and read-only workflow MUST be verified with counterfactual challenges that vary controlled, per-run seeded inputs against independently expected outcomes (`axp-assess run-counterfactual`):

- **Mutable operations:** Demonstrate at least `A → B` (fresh transition), `B → C` (distinct input produces distinct semantic state), and `C → C` (legitimate already-satisfied control), plus unaffected controls and wrong-target rejection. A revision bump without semantic change MUST fail.
- **Read-only operations:** Demonstrate at least two distinguishable controlled inputs or fixture states producing distinct independently expected results while leaving state unchanged. Hardcoded constant responses or unconditionally empty projections (such as advertising a state URI that always returns `"entries": []`) MUST fail.
- **No tautological tests or mock acceptance:** Fault-injection tests MUST inject defective doubles into the real system path—never pass hardcoded literals or tuples to local helper predicates. Acceptance tests claiming production behaviour MUST execute the real compiled application binary under production grant enforcement (never an in-process mock adapter, synthetic gradient stub, or `--unsafe-disable-grants`).

### 11.5 Evidence classes and raw-observation boundaries

**ANAS-20.** Every verification artifact MUST be classified into one of four orthogonal evidence classes, derived from execution provenance and launch context (never self-declared by editing JSON), and kept separate from `E0`–`E3` assurance levels:

| Evidence class | Scope | Certification behavioural credit |
| --- | --- | --- |
| `unit_test` | Local unit or helper tests | None (`0` points) |
| `integration_mock` | In-process or mock-adapter integration tests | None (`0` points) |
| `live_production` | Real compiled candidate binary under production isolation/grants | Eligible for deterministic protocol & behavioural probes |
| `independent_challenge` | Assessor-controlled seeded counterfactual or independent external runner | Required for verified execution, blind-agent (`HI-8`), GUI/perception (`HI-4`), and co-driving credit |

Applicant-supplied booleans and aggregate counters (`--self-audit`) are **claims only** and earn zero points or invariant credit. External blind-agent, GUI/perception, and concurrency/co-driving runners MUST submit raw observations bound to the assessment manifest (`--external-evidence`) so the assessor can independently recompute every verdict. Missing raw evidence MUST remain `unverified` (`0` points); contradictions between claims and raw observations MUST emit blocking `evidence_integrity` tickets.

## 12. Make release claims defensible

**ANAS-18.** Maintain a traceable relation from operation and variant to release build, platform, mode, authority, exposure policy, test and result. Keep a sanitized record of the starting fixture, expected effect, observed effect, unchanged controls, failure cases and evidence location. Preserve failures and skipped cases alongside passes.

### 12.1 Release decisions

| Check | Blocking condition for the associated claim |
| --- | --- |
| Protocol | Required conformance failed or was never run for the candidate |
| Surface integrity | An advertised route is a stub, bypasses policy or lacks evidence for its promised behaviour |
| Coherence | A required consumer disagrees after the declared convergence bound, or recovery loses promised state |
| Mode parity | A promised mode or handoff fails, remains untested or silently changes the target |
| Product completeness | An in-scope user operation or meaningful option lacks a demonstrated equivalent |
| Certification | Required invariant, score floor, audit, evidence or provenance does not support the claimed tier or verification status |

For a failed operation, correct the implementation or remove the unsupported exposure before release. Keep the product gap visible. If the operation was promised, amend the release scope explicitly or hold that release. An authorization bypass requires fixing every reachable route. Hiding a menu entry is insufficient.

### 12.2 Continuous integration

1. Build the shipping configuration. Record commit, binary identity, dependency versions, enabled features, isolation, profile and policy. Run conformance as a blocking check where required.
2. Diff independently discovered application operations, authorized AXP discovery and the reviewed mapping. Inspect additions, deletions, aliases, exclusions and generic dispatch variants. Reject an unexplained reduction in scope.
3. Validate schemas and execute the mapped tests. Enumerate every page of discovery. Record total, exercised, passed, failed, skipped and untested cases. A truncated run must disclose the remainder.
4. Run the mode matrix, recovery suite and critical workflows. Include a realistic restricted principal. Exercise the shipped sandbox and process model where promised. A permissive development build cannot establish production behaviour.
5. Run the separate Native audit when claiming its results. Derive claims from retained evidence. Publish failures as actionable tickets with reproducer, expected and actual result, scope and severity.
6. Invalidate affected evidence when code, dependencies, permissions, fixtures, runtime configuration or scope change. Bind release evidence to the candidate. Rerun the full claimed matrix before making a full-parity claim.

Use incremental tests for development feedback. Sampling is appropriate for exploration if labelled. Never extrapolate a sampled pass to the unseen remainder. A command-line flag, registration match, call graph or self-reported zero-stub count cannot independently establish execution.

### 12.3 Report breadth and quality separately

Preserve the official Coverage classifications, denominators, confidence and rounding. Keep product roadmap progress and runtime evidence in separate columns. Conditional access qualifies as demonstrated only after the authorized path works and the prohibited path is denied. Explain exclusions and unresolved mappings. A policy violation remains a release concern even if a denominator excludes it.

For example, a release might have 80 current operations, 12 planned additions, 60 current operations mapped to AXP and 46 of those demonstrated in both modes. Report all four facts. The 14 remaining mappings need investigation. The 20 unmapped current operations and 12 future additions are distinct backlogs. These counts alone establish no tier.

Use the upstream rules for self-assessed, verified, stale and revoked status. Signed provenance must bind the actual evidence. Never advertise this draft as a new official badge.

### 12.4 Unified repository configuration (`axp.toml`) and tool conformance

**ANAS-21.** Applications SHOULD declare one unified `axp.toml` at repository root covering `[app]`, `[conformance]`, `[assessment]` (disposable fixture/counterfactual/restart plans), and compact `[coverage]` policy (`default_policy`, `expose = [...]`, `[coverage.restricted]`, `[coverage.human_only]`, `[coverage.internal]`, and compact `coverage/*.toml` inventory files).

- **Application-tool conformance (`HI-1`):** Every application exposing capabilities MUST declare a safe, side-effect-free `[conformance].tool` (and `tool_params` where needed) so `axp-conformance` exercises real application tool dispatch (`with_application_tools`). Protocol-only `--no-tools` (`protocol_only_no_tools`) is capped at `compatible` tier and is ineligible for Bronze–Platinum certification or normative calibration freeze.
- **Strict trust boundary:** `axp.toml` is developer-owned operational wiring only. It MUST NEVER carry trust roots, signing keys, expected certification digests, self-audit assertions, or verdicts. Under independent verification (`--trust-policy`), verifier-controlled CLI pins and manifests strictly supersede `axp.toml`.

## 13. Worked example for a browser

A browser has two interacting surfaces. **Browser chrome** includes windows, tabs, the address bar, menus, permissions, profiles, settings, downloads and developer tools. **Web content** includes documents, frames, forms, dynamic controls, canvas and media. Test both, then test transitions between them. A page-level click API alone cannot establish browser-wide control.

### 13.1 Create and use a tab

**Contract.** Create a tab in window W of profile P, optionally activate it and initiate navigation to a supplied destination. Completion of creation means the browser owns a usable browsing context. Navigation and load have separate outcomes. A failed load can leave a real tab displaying an error.

**Ownership.** The window manager owns membership and ordering. The engine owns the browsing context and document. The profile service owns isolation. A coordinator binds their identities and reports when the tab is usable. The strip and AXP state project this binding. Session storage persists only the restore data covered by policy.

**Execution.** Resolve P and W, check authority and revision, reserve the request identity and ask the real tab service to create the context. If context allocation fails, release provisional state and report failure. If activation fails after creation, disclose the surviving tab and recovery path. Never retry creation blindly.

**Acceptance fixture.** Prepare two controlled pages with different titles, visible markers and editable fields. Use a unique marker per run. Start with one existing tab in W and a second, isolated profile. Keep unrelated tabs unchanged.

| Step | Action | Required observation |
| --- | --- | --- |
| 1 | Preview creation | No new live context, navigation request or strip item |
| 2 | Create headlessly and repeat the request key | One new usable identity, one creation effect and the same receipt |
| 3 | Navigate that identity to the first fixture and edit its field | The document exposes the marker and retains the edit |
| 4 | Attach the graphical shell | The same tab is selected as requested. The unsaved edit remains without reload. |
| 5 | Open the tab menu and pin the tab through its actual control | The strip changes and the semantic state reflects the same pin |
| 6 | Give the person control and attempt a conflicting agent close | The close cannot displace the person or run later without revalidation |
| 7 | Close through the human interface | The agent sees removal. Old handles cannot navigate another tab. |
| 8 | Attempt access through the isolated profile | No tab content, state event, screenshot or artifact leaks |

Repeat in reverse, creating through the GUI and navigating through AXP. Separately run a complete headless workflow without attaching any window. Inject engine allocation failure in engineering tests. A metadata-only implementation should fail at step 3 even when listing and replay appear correct.

### 13.2 Capture a region

Render a fixture with a colored corner, a run-specific visible marker and a sensitive field crossing the crop boundary. Request a full frame, a region and a scaled derivative. Verify dimensions, source revision, marker placement, masking and absence of sensitive content. Scroll to a different marker and repeat. Test an expired artifact grant and a stale target.

A transparent one-pixel image can be valid for a one-pixel transparent selection. A rule banning small files would miss the underlying defect. The fixture determines what a correct image contains.

### 13.3 Extend the browser matrix

| Workflow | What makes the test meaningful |
| --- | --- |
| Download, interrupt and resume | Consume a controlled file with known contents. Verify the final bytes, cancellation and scoped destination. |
| Change a site permission | Exercise the protected feature from the intended origin and a second origin. Verify that revocation takes effect. |
| Inspect network activity | Generate a controlled request. Find the matching request, response and timing under the right tab. Check secret redaction. |
| Use a nested menu or keyboard shortcut | Verify focus, disabled actions, escape handling and the same resulting command target. |
| Operate a dynamic page | Replace a node, enter a nested frame and trigger a modal. Reject stale handles and respect the active interaction scope. |
| Print selected pages | Reopen the document and verify included and excluded markers, page order and layout. |

Keep browser control parity, web-platform compatibility and agent task success as independent claims. A fully operable browser can still have an engine compatibility bug or an agent that chooses the wrong action.

## 14. Apply the standard to other products

### Parametric CAD

An extrusion succeeds when the model accepts the feature and produces the promised geometry. Build a rectangular sketch of known area, extrude it by a known distance and compare volume within a declared tolerance. Inspect the new solid in the viewport, edit its dimension, regenerate, undo and reopen the saved model. A history-tree entry alone cannot establish success. A loft through the same kernel needs its own fixture.

### Database administration

A role change succeeds when the database's authorization layer enforces it. Use disposable users and isolated tenants. Grant a scoped permission through AXP, establish a fresh session as the affected user, exercise the permitted query and verify denial elsewhere. Revoke and repeat under the actual session invalidation policy. A dashboard toggle cannot establish enforcement.

### Headless processing service

A conversion service can prove its entire contract without a UI. Submit a known input, observe work, retrieve the artifact, reopen it and compare content. Cancel a second job, retry a lost response and test retention expiry. Exclude GUI-only checks while retaining applicable authorization, lifecycle and integrity checks.

## 15. Repair an existing implementation

1. **Preserve the baseline.** Record the shipped surface, policy, consumers, user data, existing claims and reproductions. Mark unsupported claims as under review.
2. **Trace high-consequence operations first.** Follow the real user action and AXP path separately. Write down where each commits, where each reads and which consumer proves the effect.
3. **Contain false success.** Disable unsupported registrations, alternate dispatch routes and `state://` projections backed by shadow tables. Return an honest failure to old clients. Document affected versions and supported replacements. Preserve working paths.
4. **Classify stored records.** Distinguish authoritative data, user-created drafts, projections, receipts and synthetic fixtures. Back up valuable data. Do not replay a historical intent as a new purchase, send, deletion or other live action.
5. **Reconcile safely.** Define identity mapping and conflict rules. Dry-run migration on a copy, check counts and content, test rollback and obtain the necessary authorization before destructive cleanup. Preserve unresolved records for review.
6. **Rebuild by workflow.** Choose one operation that crosses the broken boundary. Implement the authority, wire both directions, verify modes and failure paths, then restore discovery for that operation.
7. **Prevent recurrence.** Keep the original false-success reproduction as a regression test. Recompute coverage and audit results independently. Retire obsolete storage only after consumers and retained data have been accounted for.

For a browser with parallel tab registries, first establish which registry owns live contexts. Preserve legitimate bookmarks and restore information. Never turn every historical metadata row into a live tab. Restore one complete create–navigate–attach–close workflow before expanding to tab groups or bulk actions.

## 16. Templates for developers and coding agents

### 16.1 Operation record

Copy this into a design issue or repository document. It is a review template, not an AXP schema.

```markdown
## Operation and stable identifier

- User goal and completion condition
- Current product entry points and meaningful variants
- Supported builds, modes, roles and explicit exclusions
- Authority for each affected fact and existing command path
- AXP capability, variant, argument source and verification path
- Permissions, target scope, confirmation and takeover behaviour
- Preview, stale revisions, duplicate delivery and retention
- Commit boundary, partial failure, cancellation and undo
- State resources, events, freshness bound and persistence
- Fixture, independent consumer and untouched control
- Test that fails with a plausible stub
- Evidence links, known gaps and responsible maintainer
```

### 16.2 Pull request checklist (mandatory)

- [ ] I can trace each advertised action to its real authority and name the independent consumer that proves it worked.
- [ ] `axp.toml` and compact `coverage/*.toml` reflect all newly reachable controls, options, and alternate routes; every `restricted` / `human_only` / `internal` entry has a product reason.
- [ ] Schemas, `annotations.read_only`, and discovery describe only working behaviour in this build; no advertised `state://` URI returns hardcoded empty or fabricated data.
- [ ] Counterfactual tests cover `A → B`, `B → C`, legitimate `C → C` (or 2+ distinct inputs for read-only), denial, failure, and untouched controls against the real compiled binary (zero mock acceptance wrappers, zero literal-fed tautological fault-injection helpers, zero `--unsafe-disable-grants`).
- [ ] `[conformance].tool` exercises a real safe application capability (`with_application_tools`, not `--no-tools`).
- [ ] Claimed modes, handoffs, persistence, and recovery have raw-observation evidence (`--external-evidence` / `--recovery-evidence`); missing collectors remain honestly `unverified` (never rescued by self-audit booleans).
- [ ] No change to fixtures, policy, scoring, or denominators conceals an unsupported operation.

### 16.3 Mandatory instructions for developers and coding agents

Repositories targeting AXP Native MUST include the following mandate verbatim (or by direct reference to `spec/anas/ANAS.md`) in `AGENTS.md` / `CONTRIBUTING.md`:

> **ANAS Mandatory Compliance:** Follow the AXP Native Application Standard (`spec/anas/ANAS.md`) strictly. Before editing, locate the user entry point, the single owning authority (command/service/engine), every state consumer, and an independent observation path.
>
> **Forbidden shortcuts (automatic rejection):**
> - Never create a provider-only shadow store, parallel UI/shell state, or hardcoded empty `state://` projection (`"entries": []`) to make discovery or tests pass.
> - Never write tautological fault-injection tests that pass hardcoded literals to local helper predicates instead of injecting defective doubles into the real system.
> - Never pass off mock/in-process adapter tests (`InProcessTestAdapter`, synthetic pixel buffers) or `--unsafe-disable-grants` runs as production behavioural verification.
> - Never use `--no-tools`, self-audit booleans, repeated copies of one trivial step, or policy/denominator edits to inflate scores or coverage.
>
> **Required proof:** Wire GUI, headless, and AXP paths to the same authority. Verify every advertised operation through the real compiled binary with counterfactual inputs (`A → B`, `B → C`, `C → C`, or 2+ distinct read-only inputs) and untouched controls. Maintain unified `axp.toml` and compact `coverage/*.toml`. Report exact files changed, authority used, commands run, raw effects observed, failures, and open gaps—mark anything unobserved as `unverified`.

### 16.4 Evidence record example

Illustrative only. The values below describe what a reviewer should receive and are not a record of an actual run.

| Field | Example entry |
| --- | --- |
| Candidate | Commit and binary digest, Linux build, production isolation, GUI and headless enabled |
| Operation | Create a background tab in a specified profile |
| Starting state | Window W contains A, selected. A separate profile contains B. |
| Expected effect | One new navigable tab C in W. A remains selected. B remains inaccessible. |
| Independent check | Navigate C to the fixture, observe its unique marker, attach the shell and inspect selection |
| Negative control | Repeat the key and confirm no fourth tab. Force allocation failure separately. |
| Actual observations | Record identities, revisions, marker, selection and failure outcome from the run |
| Evidence | Link sanitized trace, assertions, relevant artifacts and provenance |
| Disposition | Enter passed, failed, blocked or untested, with reason and next action |

## 17. References and maintenance

- [AXP protocol repository](https://github.com/ml-rust/axp) — stable profiles, discovery, sessions, jobs and grants.
- [AXP Native 1.0 Platinum Standard](https://github.com/axp-foundation/axp-native/blob/main/spec/v1.0/PLATINUM.md) — hard invariants, audit procedure, budgets and trust rules.
- [AXP Native rubric](https://github.com/axp-foundation/axp-native/blob/main/spec/v1.0/rubric.json) — machine-readable scoring rules.
- [AXP Coverage 1.0](https://github.com/axp-foundation/axp-native/blob/main/spec/coverage/COVERAGE.md) — operation boundaries, classifications, formulas and evidence confidence.
- [AXP Native schemas](https://github.com/axp-foundation/axp-native/tree/main/spec/schemas) — official audit and profile formats.

The links identify upstream documents. For reproducible releases, record the exact upstream revisions used alongside this draft version. Maintain stable requirement identifiers when revising the guide. Describe changes to obligations, affected evidence and migration steps in the revision history. Keep application-specific examples separate from general rules.

**Revision 0.2.0** elevates ANAS to a mandatory engineering standard for developers and coding agents, adds counterfactual and anti-tautology requirements (**ANAS-19**), formalizes the four evidence classes and raw-observation external evidence boundary (**ANAS-20**), standardizes unified `axp.toml` / compact `[coverage]` and application-tool conformance (**ANAS-21**), and hardens the mandatory PR checklist and coding-agent mandate (§16.2–§16.3).

**Revision 0.1.0** introduces the implementation requirements, mode and effect checks, release decisions, migration procedure and contributor templates.
