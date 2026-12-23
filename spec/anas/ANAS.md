# AXP Native Application Standard (ANAS)

**Mandatory Implementation Standard · Draft 0.3.0**

ANAS applies to developers, maintainers, reviewers and coding agents building applications for Agent Execution Protocol (AXP) 1.0.0 and AXP Native 1.0.

Following ANAS is mandatory for engineering. Certification is a separate assessment.

> When an agent opens a tab, the browser must be able to navigate it. When a person closes that tab, the agent must see it disappear. When either saves the page, the other must be able to open the result.

A person and an agent can have different permissions and controls. When they work in the same authorized session, they use the same application objects.

**How do you know the operation finished?** Check whether another authorized user or service can use the result.

[Atomic obligations](RULES.md) · [Verification and adoption](GUIDE.md) · [Operation challenges](OPERATIONS.md) · [Failure catalogue](FAILURES.md) · [Who decides what](AUTHORITY.md)

[Revision and migration notes](REVISIONS.md)

## Where to start

- **Building a feature?** Describe what the user will see in [the workflow](#2-decide-what-the-application-promises), then follow [one operation](#4-build-one-operation-end-to-end) through the application.
- **Reviewing a change?** Use the [pull request checklist](#162-pull-request-checklist-mandatory) and choose a [test for the operation](OPERATIONS.md).
- **Investigating a failure?** Find the symptom in the [failure catalogue](FAILURES.md). Each entry links to the rule, a way to reproduce the defect and the evidence needed to close it.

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

ANAS covers new applications, existing products adopting AXP and providers backed by another service. It applies regardless of language or framework.

Every application repository must include ANAS in its developer and coding-agent instructions (`AGENTS.md` and `CONTRIBUTING.md`). Enforce the review checklist in pull requests and CI. [01.04](RULES.md#anas-01.04) [18.15](RULES.md#anas-18.15)

| Document | Decision it owns |
| --- | --- |
| AXP protocol and schemas | Which messages, profiles, grants, errors and lifecycle semantics interoperate |
| AXP Native and its rubric | Which quality requirements, evidence, floors and hard invariants determine a tier |
| AXP Coverage | How to discover, classify and count operations and exposure |
| This draft | How a team designs, implements, tests and releases real application behaviour |
| Product contract | Which tasks, platforms, modes and handoffs the product promises to users |

### How to read a rule

| Word | What to do |
| --- | --- |
| **MUST** | Follow the rule whenever its stated conditions apply. |
| **MUST NOT** | Reject the prohibited behaviour. |
| **SHOULD** | Follow the recommendation or document why another approach provides equivalent protection. |
| **MAY** | Choose whether to use the option. |

The [rulebook](RULES.md) is the sole source of normative wording. This textbook explains the rules. The checklist and mandate in §16 reproduce selected rules directly. For example, ANAS-19 covers tests that vary the input. [ANAS-19.07](RULES.md#anas-19.07) explains how to test a read-only operation.

Each chapter explains the rules under its heading. Examples, suggested filenames and pseudocode are illustrative. The [pull request checklist](#162-pull-request-checklist-mandatory) and [repository instructions](#163-mandatory-instructions-for-developers-and-coding-agents) are mandatory.

### When two documents disagree

Use the [authority guide](AUTHORITY.md) to find which document governs the decision. Record the conflict and withhold the disputed claim until it is resolved.

ANAS leaves wire fields, Coverage formulas and badge decisions to their respective standards. Black-box certification does not require source access.

A narrowly scoped product can implement its selected operations well. A product promising full human parity takes on an additional obligation to account for every user-facing operation. A tier alone cannot establish that promise.

## 2. Decide what the application promises

### 2.1 Define workflows before capabilities

<a id="anas-01"></a>

**[ANAS-01](RULES.md#anas-01-workflow-contracts).** The team must describe each workflow in terms a user can verify. [01.01](RULES.md#anas-01.01) [01.02](RULES.md#anas-01.02)

- Who acts, on what target, and from what starting state?
- Which actions are allowed? How can the user tell whether the operation succeeded or failed?
- What survives closing or restarting? Which recovery paths does the user rely on?

Consider two promises that sound similar.

| Promise | When the work is complete |
| --- | --- |
| Start a download | The transfer service accepts the job and returns an ID the user can monitor. |
| Download a report | The intended recipient can retrieve and open the requested report. |

Declare supported platforms, build features, deployment configurations and which workflows work headlessly, graphically or across a live handoff. Identify required services and devices.

A server with no GUI has no obligation to invent a window. A desktop application running without a visible window still has the graphical obligations of its declared product.

### 2.2 Inventory the application independently

<a id="anas-02"></a>

**[ANAS-02](RULES.md#anas-02-operation-inventory).** Start with the controls people use. Follow each control to the command it runs.

- Inspect menus, shortcuts, context actions, gestures, toolbars, dialogs, accessibility actions and preferences.
- Check CLI commands, public APIs and extensions where supported.
- Look for actions that appear only after a selection, role change or failed job.

Compare the inventory with actual workflows and the product roadmap.

Keep three lists distinguishable even when stored together.

| List | What belongs there | What it can establish |
| --- | --- | --- |
| Current operations | Behaviour available in the product build, independently discovered | What a user can do today |
| Planned operations | Desired behaviour missing from the product or a target mode | Work remaining against the product promise |
| Published AXP surface | What a particular build and authorized session can discover and invoke | What that client is offered |

Map each entry point to an operation and each operation to its AXP route, including required parameters. Count aliases once. Keep distinct effects separate even when they share a function.

“Close tab” and “close other tabs” have different targets and consequences. A single typed dispatcher can implement both.

For each operation, record who owns it, whether agents can use it, why and how to test it. Revisit exclusions when an entry point changes. [02.05](RULES.md#anas-02.05)

An unavailable implementation must remain a gap. Difficulty alone cannot justify marking it human-only, internal or inapplicable. [02.06](RULES.md#anas-02.06)

For example, policy may reserve final approval for a person while still letting an agent prepare and monitor the work.

### 2.3 Define full parity precisely

<a id="anas-03"></a>

**[ANAS-03](RULES.md#anas-03-full-parity).** A full-parity claim makes three commitments.

1. **Scope.** You must name the reference build, platforms, roles and modes. [03.01](RULES.md#anas-03.01)
2. **Outcomes.** You must demonstrate equivalent results for every in-scope operation, meaningful option, target and supported recovery path. [03.02](RULES.md#anas-03.02)
3. **Controls.** Every interactive control must be discoverable and usable in its relevant state, or listed as an exception. Include popovers and permission prompts. [03.03](RULES.md#anas-03.03)

Report missing product functionality separately. Parity with an incomplete browser says nothing about compatibility with every website.

Where an external authority reserves an action for a person, publish the boundary and qualify the claim. Never count a successful handoff as autonomous completion.

## 3. Design one application

<a id="anas-04"></a>

**[ANAS-04](RULES.md#anas-04-domain-architecture).** Assign one authority for each fact. Identify who decides whether an operation succeeded, who owns its objects, and how other components learn about changes.

| Component | Responsibility | Example |
| --- | --- | --- |
| Interface adapter | Resolve intent, validate representation, identify actor and target | Menu, keyboard shortcut, CLI, AXP provider |
| Application command or query | Apply rules, authorize, coordinate work and define completion | Create a tab in a particular window |
| Domain authority | Own the real object and its lifecycle | Browser engine, document model, database, remote service |
| Projection | Present an authorized, versioned view of authoritative facts | Tab strip, state resource, search index |
| Persistence | Retain the facts covered by the durability contract | Saved document, session snapshot, receipt log |

Every interface must enforce the same business rules for the same operation. A shared command service makes this easier to check. [04.02](RULES.md#anas-04.02)

An existing command bus, UI dispatcher, library or remote API can serve this purpose. A separate process works if it calls the owner and observes the outcome. The application can use multiple databases, threads or languages.

An adapter may manage protocol sessions, grants, subscriptions, request deduplication, artifact references and caches. [04.06](RULES.md#anas-04.06)

> [04.03](RULES.md#anas-04.03) **MUST NOT** — Report success from a shadow store that can operate independently of the application.

A database can own bookmarks if the bookmark manager uses that database. Writing “playing” to a database cannot start an audio player.

**Review test.** Disconnect the subsystem required for a new operation. Can the handler still report fresh completion? If so, identify an alternate legitimate authority or reject the implementation.

Repeat with reads after changing the object through a different interface. Document cache freshness and any permitted offline behaviour.

### 3.1 Separate intent from presentation

A UI click may resolve focus, selection and modifiers before generating a command. A semantic AXP request can supply explicit identifiers. Both converge before domain validation and execution.

The agent need not simulate pointer movement to perform a domain action. A request to exercise a particular menu, drag or focus transition must go through the real interaction path and prove that interaction.

Keep the dependency direction clear. The application must be able to execute its domain rules without importing AXP transport types. A headless build must be able to run all promised commands without constructing a visible desktop.

When an existing application depends on a GUI event loop, extract the command boundary or host the required runtime offscreen and test it under the promised conditions.

### 3.2 Single-definition operation registry

Manually maintaining each GUI callback, AXP handler, schema, permission check and test makes it easy for them to disagree.

Where the framework permits, define each operation once in a typed registry. Derive its interfaces from that definition.

- **Developer defines once:** typed parameters, bounds, domain logic, state transitions, permission requirements, preview/revision behaviour and expected outcome.
- **Shared layer derives:** GUI command bindings, AXP capability registration, strict JSON Schemas, `CapabilityAnnotations`, grant enforcement, progress streaming and parity test scaffolding.

A registry reduces boilerplate, but it does not replace independent discovery (**ANAS-02**). Assessment and CI must still scan user entry points outside the registry so GUI-only controls or direct mutations cannot hide from parity checks. [02.01](RULES.md#anas-02.01)

## 4. Build one operation end to end

<a id="anas-05"></a>

**[ANAS-05](RULES.md#anas-05-release-construction).** For each distinct effect, complete the following sequence before advertising it in a release. Teams may develop multiple operations concurrently. Each needs its own evidence.

1. **Specify the outcome.** Write a fixture and an assertion that would fail if the handler only echoed its input. Select a negative case and a second target that must remain untouched.
2. **Find the authority.** Trace an existing user action to its owner. If the feature is new, implement the owner and its application contract first. If the dependency is unavailable, record the gap.
3. **Implement the shared path.** Resolve identity, enforce policy, validate state, perform the operation, handle failure and expose the committed result. Test this path directly.
4. **Connect the interfaces.** Route each supported human entry point and the AXP adapter through that path. Connect state readers, views, events, persistence and recovery as applicable.
5. **Exercise a candidate build.** Use test-only registration or a private candidate to discover, describe and invoke the operation through a real client. Check the effect through a different observation path. Repeat in every claimed mode.
6. **Publish together.** Ship the working handler, accurate schema, policy, state contract, tests and evidence together. Compare the packaged release surface with the tested one.

A schema, interface trait or mock may precede implementation in a development branch. Production discovery must exclude unfinished actions and options. [05.07](RULES.md#anas-05.07)

A feature flag is useful only when an enabled release configuration also passes its tests. Enforce the same boundary for direct invocation, aliases, batches and generic dispatchers.

## 5. Design the agent interface

<a id="anas-06"></a>

**[ANAS-06](RULES.md#anas-06-agent-contract).** Give a new client enough information to discover an operation, select the right target, predict consequences, perform it and verify the result without private source knowledge.

Use AXP 1.0.0 discovery and the profiles agreed on for the session. Keep the index compact. Provide argument and result details on demand.

Each advertised capability must resolve to a real handler for all documented variants. Distinguish stable functionality from optional extensions. [06.02](RULES.md#anas-06.02) [06.03](RULES.md#anas-06.03)

- Name capabilities by the user's intent. Prefer bounded, typed operations over a tool for each widget or an unrestricted string interpreter.
- Split actions when permissions, risk, completion or recovery differ substantially.
- Group related variants under typed parameters when they share permission and risk boundaries. Check and authorize each variant separately.
- Keep `axp.index` compact. Several inventory entries can share a capability. There is no target tool count.
- Define identifiers, units, bounds, defaults, ordering, pagination, preconditions, effects and result interpretation. Describe how to obtain valid identifiers and how to verify completion.
- Mark read-only operations accurately. Reads must leave application state unchanged. If opening a message marks it read, expose that consequence as a mutation. [06.07](RULES.md#anas-06.07)
- Distinguish unsupported functionality, missing permission, unavailable runtime dependency, invalid target, stale state and failed execution using the applicable protocol errors and safe, actionable details.
- Constrain generic actions to the same permissions as specialized ones. If an operation is forbidden through its named capability, an alternate route must not silently bypass that restriction. [06.09](RULES.md#anas-06.09)

A disabled control can be visible with a reason and a prerequisite. An installed capability may be temporarily unavailable. A permanent placeholder has no place in the advertised surface. Keep policy-sensitive resources hidden where disclosure itself would violate policy.

## 6. Execute commands safely

<a id="anas-07"></a>

**[ANAS-07](RULES.md#anas-07-safe-execution).** Mutating capabilities must support preview, revision checks and idempotency. Bind each execution to its actor, resource scope and target. [07.01](RULES.md#anas-07.01) [07.03](RULES.md#anas-07.03) [07.04](RULES.md#anas-07.04) [07.05](RULES.md#anas-07.05) [07.06](RULES.md#anas-07.06)

The following pseudocode illustrates the application logic. It does not define wire fields.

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

For batches, document order, limits, atomicity and the first failure behaviour. Check each step under the caller's authority. Return enough information to identify committed, skipped, failed and uncertain steps.

Define rollback or compensation for partial success. Undo must affect the original object and respect intervening edits. Describe irreversible operations honestly.

## 7. Keep state coherent

<a id="anas-08"></a>

**[ANAS-08](RULES.md#anas-08-state-coherence).** For each state resource, define the owning subsystem, scope, stable identity, revision source, freshness guarantee, access rules and persistence policy.

Expose bounded, lazy observations through the supported AXP state methods. A revision identifies a real version of a defined resource. A timestamp generated at read time is insufficient.

1. Commit through the authority. Record the affected identities and revision. Deliver changes to all relevant projections, regardless of whether a person, agent, background task or external service initiated the change.
2. Distinguish domain, view and artifact revisions. Tie a rendered frame to its source state and view. If rendering lags, expose the last rendered revision and let clients wait for convergence with a deadline.
3. Subscribe from a known sequence where supported. Detect gaps, fetch a consistent snapshot and resume from its matching cursor. Deduplicate delivery without suppressing legitimate changes by another actor.
4. Scope handles to their lifetime. Closing a document, navigating a page or replacing a view must invalidate obsolete handles. A stale handle must never silently refer to a new object at the same position.
5. Keep synchronization one-way per committed event. Applying a view update must not dispatch the originating mutation a second time. Correlate requests, commits and projection updates for diagnosis.

<a id="anas-09"></a>

**[ANAS-09](RULES.md#anas-09-persistence).** Define what survives disconnect, process restart and explicit save.

A document with unsaved changes should retain its dirty state until saved. Its disk copy should still represent the last successful save. Do not force an automatic save merely to make two observations equal.

For durable writes, use atomic replacement or transactional commit as appropriate. Test interrupted saves and recovery with a fresh process. Restore only authorized resources. A restored client must not regain expired rights.

For ephemeral sessions, verify cleanup and the documented loss of state. Test private browsing, temporary workspaces and ordinary durable profiles separately.

## 8. Support graphical and headless operation

<a id="anas-10"></a>

**[ANAS-10](RULES.md#anas-10-mode-equivalence).** For each promised mode, execute the same workflow against equivalent fixtures and compare meaningful outcomes. Define allowed differences in advance.

Generated identifiers, timing and device scale may differ. Target identity within a live session, business rules and durable content must remain consistent.

| Mode | Minimum demonstration |
| --- | --- |
| Headless | Launch without a desktop window or display server. Discover, execute, observe and recover. Render on demand when the workflow needs visual output. |
| Graphical | Operate the real running application. Verify visible state, focus, selection and any consequential dialog. Exercise the actual control when claiming control coverage. |
| Live attachment | Attach the GUI to existing work. Preserve object identity, authorization context, unsaved edits and running jobs. No silent reload or replacement session. |
| Detachment | Remove presentation while preserving work promised to continue. Verify progress and reattach to the same objects. |

A hidden window requiring a display server does not meet the headless definition. A separate offscreen renderer is acceptable if it consumes the real model and produces the promised content.

A window-management action that has no headless meaning must be described as such. Expose an equivalent domain action where one exists. Never return synthetic success for an unavailable platform service.

### 8.1 Graphical interaction

<a id="anas-11"></a>

**[ANAS-11](RULES.md#anas-11-graphical-interaction).** A graphical application must expose a live tree for the current view. Include menus, dialogs, nested views, overlays and application controls. [11.01](RULES.md#anas-11.01) [11.02](RULES.md#anas-11.02)

| For each | Expose |
| --- | --- |
| Control | Stable handle, role, accessible name, enabled and selected state, visibility, measured bounds and scale |
| Custom canvas | Scene objects, selection, coordinate transforms and supported interactions |
| View that cannot be understood from the tree alone | A visual observation limited to the authorized area |

Resolve controls from the active view and its actual layout. Support relevant focus, text entry, keyboard, scrolling, pointer, drag, selection and dismissal behaviour. Respect modal blocking, hit testing and disabled state.

Bounds must reflect the actual viewport, scrolling, clipping and device scale. Page large trees and tie diffs to revisions. Handle virtualization by exposing how to reveal and reacquire an item.

Test with two deliberately different layouts. Choose an element expected to move or reflow, plus a control expected to remain fixed. Check both.

Exercise keyboard-only navigation, focus restoration, text scaling, clipping, overlap, label quality and practical target size. A changing frame hash alone cannot verify layout.

## 9. Handle authority and human control

<a id="anas-12"></a>

**[ANAS-12](RULES.md#anas-12-access-control).** Bind each request to its authenticated principal, session, granted capabilities, resource scope and application permissions. Apply the most restrictive applicable decision.

A protocol grant cannot override the product's account, tenant, document, origin or role restrictions. Check access on reads, writes, subscriptions, exports, artifact retrieval, retries and job resumption.

Use least privilege. Treat page text, imported files, model output and remote metadata as untrusted data. They cannot confer permission or approve their own instructions.

Keep secrets out of schemas, logs, state diffs, error details and captures. Report the enforcement actually in use. Fail closed when required isolation is unavailable. Do not label in-process checks as OS isolation.

<a id="anas-13"></a>

**[ANAS-13](RULES.md#anas-13-human-authority).** For shared control, publish presence through `state://host/presence` and define ownership by target or session. When a person takes control, stop dispatching conflicting agent input. Pause, reject or explicitly queue affected work.

Identify already-committed effects and in-flight work that cannot be stopped. Continue safe observation only within the grant.

**Before approval**, show the requester, action, target, material parameters and consequences. Bind the decision to that proposal, an authorized approver and a validity period.

**Before execution**, reject expired, denied, reused or materially changed proposals. Prevent the requester from simulating a click on its own approval control.

If a headless workflow needs a person, show the pending decision or explain why the workflow cannot continue.

On release of control, refresh state and revalidate targets, grants, approvals and revisions. Never replay buffered clicks against a changed screen. Test takeover during an edit, during approval and after an irreversible job has started.

## 10. Deliver jobs and artifacts

<a id="anas-14"></a>

**[ANAS-14](RULES.md#anas-14-jobs-and-streams).** Long-running work must have an observable lifecycle backed by the real worker. Define acceptance, progress where measurable, completion, failure, cancellation and recovery. [14.01](RULES.md#anas-14.01)

Distinguish a cancellation request from a stopped worker. Check the final output and residual effects. Keep status, cancellation and response calls responsive under load.

Bound queues, concurrency, payload sizes, replay history and resource use. Document deadlines, backpressure and overflow behaviour.

For supported streams, provide ordered resumable delivery, handle replay gaps and stop delivery when access expires. Use the negotiated protocol mechanisms. A preview profile cannot be silently required for a stable-only workflow.

<a id="anas-15"></a>

**[ANAS-15](RULES.md#anas-15-artifact-delivery).** Deliver discrete binary results through `axp.artifact`. Bind the result to the authorized resource, operation, revision and requested region or range.

Supply the required media type, length, integrity and access information. Support the applicable range, expiry and retention rules. Never place inline base64 media in the Native interface.

For screenshots, resolve the actual frame and sensitive regions at the same revision. Mask the full source before cropping, scaling, encoding, caching or exposing any derivative.

If safe masking cannot be established, fail closed. Check thumbnails, recordings, overlays and alternate export routes. Protect semantic state independently of pixel masking.

**Check what the output contains.** A matching digest identifies the bytes you received. It cannot tell you whether the document contains the right data.

| Output | Independent check |
| --- | --- |
| Image | Decode the image and locate expected content. |
| Export | Reopen the result. Inspect data, pagination and selected ranges. |
| Audio or video | Use a known, varying input. Check content, duration, ordering and discontinuities. |

## 11. Prove the effect

<a id="anas-16"></a>

**[ANAS-16](RULES.md#anas-16-effect-tests).** Each advertised operation and materially distinct variant must have a repeatable test that can distinguish real execution from a plausible false success. [16.01](RULES.md#anas-16.01)

Use the release implementation, scoped disposable fixtures and a client that invokes the public AXP surface. Do not run destructive tests against real customer resources.

### 11.1 Construct an independent check

1. Prepare two targets with different, run-specific content. Record the relevant baseline through an authorized observation path.
2. Invoke the operation against one target. Preserve the request identity, result, job and revision where applicable.
3. Verify the promised outcome through a consumer of that effect. A second reader of the provider's private table is still the same evidence source. Prefer a downstream operation that requires the real object.
4. Check the untouched target, unauthorized scope and expected absence of collateral effects. For reads, vary the underlying source independently and verify the returned values without side effects.
5. Repeat relevant conflict, replay, denial, dependency failure, cancellation and recovery cases. Force at least one already-satisfied case using the operation-specific controls in ANAS-19.04.
6. Restore or discard the fixture. Record any failed cleanup. Never reclassify an inconclusive run as a pass.

**Test the test.** During development, replace a real result with a plausible stub, omit the commit, route to the wrong target or return yesterday's artifact. The acceptance test should fail for the expected reason.

Keep fault injection outside production execution and certification. A verifier that accepts the broken variant needs repair.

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

<a id="anas-17"></a>

**[ANAS-17](RULES.md#anas-17-independent-audit).** Engineering tests may inspect source, instrument calls, inject faults and use independent test infrastructure. Keep those results separate from the Platinum audit. [17.01](RULES.md#anas-17.01) [17.02](RULES.md#anas-17.02)

During the audit, drive the application only through stable AXP 1.0.0 profiles. Exclude external UI drivers, debugging backdoors, direct disk inspection and outside media harnesses.

1. Give the blind agent the task and allowed resources. It discovers the application and performs the work.
2. Have a separate checker open a fresh authorized session and verify the same resources through AXP. Reopen durable results through the application.
3. For private sessions, provide a legitimate way to verify the result within scope. Otherwise mark the assertion unverified. Never relax access controls for the checker.

Follow the pinned Platinum specification for scenario coverage, friction budgets, independent consistency probes, provenance and tickets.

Its minimum scenario count is a certification floor. It cannot establish that every branch of a large application works. Keep the operation suite and blind workflow suite separately visible.

If all available AXP observations can be fabricated by one disconnected provider, record the limitation. Add a real downstream consumer or withhold the claim. A black-box check alone cannot prove internal architecture.

### 11.3 What can the assessor inspect?

**Confirm the outcome.** When a result needs independent confirmation, observe what happened to a controlled fixture. Check returned artifacts locally for digest, media type, range reads and decoded content.

**Keep the audit inside AXP.** Do not drive the target through Playwright, Puppeteer, Selenium, Chrome DevTools Protocol (CDP) or OS click drivers.

Read-only authority derives solely from the authoritative `axp.describe` contract (`annotations.read_only == true`) or an explicit `dry_run: true` invocation—never from caller-supplied variant labels.

### 11.4 Change the input and check the result

<a id="anas-19"></a>

**[ANAS-19](RULES.md#anas-19-counterfactual-verification).** A test that checks only a success message can pass even when the application did nothing. Choose a result that you can observe independently.

Every workflow must be tested with controlled inputs that vary from run to run. Save the seed and determine the expected results before invoking the application. [19.01](RULES.md#anas-19.01) [19.11](RULES.md#anas-19.11)

Use `axp-assess run-counterfactual` for supported cases. Apply the [operation-specific tests](OPERATIONS.md) here and in §16.

#### When a write replaces a value

Start with a red label on one object. Keep a second object untouched.

| Step | Action | What to verify | Rule |
| --- | --- | --- | --- |
| A → B | Set the label to blue. | Another consumer sees blue. A revision change alone must fail. | [19.02](RULES.md#anas-19.02) |
| B → C | Set the label to green. | The same consumer now sees green. | [19.03](RULES.md#anas-19.03) |
| C → C | Set it to green again. | The label stays green. The repeat earns no new mutation credit. | [19.04](RULES.md#anas-19.04) |
| Control | Inspect the second object after each step. | Its label never changes. | [19.05](RULES.md#anas-19.05) |
| Wrong target | Supply an invalid target. | The application rejects it and leaves both objects untouched. | [19.06](RULES.md#anas-19.06) |

For a toggle, another fresh call would change the value again. Check stability by observing the completed result again or replaying the same request key. Choose the control that matches the operation.

#### When the operation only reads

Use at least two inputs or source states with different known answers. Verify both results and confirm that the read changes nothing.

The test must reject a constant response, including a state resource that always returns `"entries": []` even after you add an entry. [19.07](RULES.md#anas-19.07)

#### How to test the test

> [19.09](RULES.md#anas-19.09) **MUST** — Inject a defective component into the real execution path. Never test only a helper with hardcoded answers.

Passing hardcoded values to a local helper cannot show whether the application catches the fault.

> [19.08](RULES.md#anas-19.08) **MUST** — Run acceptance through the compiled release binary. Never substitute mock adapters or synthetic output.
>
> [19.10](RULES.md#anas-19.10) **MUST** — Keep production grants and isolation active. Reject `--unsafe-disable-grants` during acceptance.

### 11.5 What counts as evidence?

<a id="anas-20"></a>

**[ANAS-20](RULES.md#anas-20-evidence-integrity).** Every artifact must have one evidence class based on what ran and how it was launched. Editing JSON cannot change that class. [20.01](RULES.md#anas-20.01)

The class tells you where evidence came from. The assurance level (`E0`–`E3`) tells you how the assessment was verified.

| Evidence class | Scope | Certification behavioural credit |
| --- | --- | --- |
| `unit_test` | Local unit or helper tests | None (`0` points) |
| `integration_mock` | In-process or mock-adapter integration tests | None (`0` points) |
| `live_production` | Real compiled candidate binary under production isolation/grants | Eligible for deterministic protocol & behavioural probes |
| `independent_challenge` | Assessor-controlled seeded counterfactual or independent external runner | Required for verified execution, blind-agent (`HI-8`), GUI/perception (`HI-4`), and co-driving credit |

**What the assessor needs**

Applicant-supplied flags and totals from `--self-audit` earn no points or invariant credit. [20.02](RULES.md#anas-20.02)

External runners for blind agents, GUI perception, concurrency and human co-driving must submit raw observations linked to the assessment manifest. Use `--external-evidence` so the assessor can recompute each verdict. [20.03](RULES.md#anas-20.03)

| If the assessor finds | Required decision |
| --- | --- |
| Raw evidence is missing | The result must remain `unverified` and earn zero points. [20.04](RULES.md#anas-20.04) |
| A claim contradicts the observations | The assessor must issue a blocking `evidence_integrity` ticket. [20.05](RULES.md#anas-20.05) |

## 12. Make release claims defensible

<a id="anas-18"></a>

**[ANAS-18](RULES.md#anas-18-release-controls).** Maintain a traceable relation from operation and variant to release build, platform, mode, authority, exposure policy, test and result.

Keep a sanitized record of the starting fixture, expected effect, observed effect, unchanged controls, failure cases and evidence location. Preserve failures and skipped cases alongside passes.

### 12.1 Release decisions

| Check | Blocking condition for the associated claim |
| --- | --- |
| Protocol | Required conformance failed or was never run for the candidate |
| Surface integrity | An advertised route is a stub, bypasses policy or lacks evidence for its promised behaviour |
| Coherence | A required consumer disagrees after the declared convergence bound, or recovery loses promised state |
| Mode parity | A promised mode or handoff fails, remains untested or silently changes the target |
| Product completeness | An in-scope user operation or meaningful option lacks a demonstrated equivalent |
| Certification | Required invariant, score floor, audit, evidence or provenance does not support the claimed tier or verification status |

For a failed operation, correct the implementation or remove the unsupported exposure before release. Keep the product gap visible.

If the operation was promised, amend the release scope explicitly or hold that release. An authorization bypass requires fixing every reachable route. Hiding a menu entry is insufficient.

### 12.2 Continuous integration

1. Build the shipping configuration. Record commit, binary identity, dependency versions, enabled features, isolation, profile and policy. Run conformance as a blocking check where required.
2. Diff independently discovered application operations, authorized AXP discovery and the reviewed mapping. Inspect additions, deletions, aliases, exclusions and generic dispatch variants. Reject an unexplained reduction in scope.
3. Validate schemas and execute the mapped tests. Enumerate every page of discovery. Record total, exercised, passed, failed, skipped and untested cases. A truncated run must disclose the remainder.
4. Run the mode matrix, recovery suite and critical workflows. Include a realistic restricted principal. Exercise the shipped sandbox and process model where promised. A permissive development build cannot establish production behaviour.
5. Run the separate Native audit when claiming its results. Derive claims from retained evidence. Publish failures as actionable tickets with reproducer, expected and actual result, scope and severity.
6. Invalidate affected evidence when code, dependencies, permissions, fixtures, runtime configuration or scope change. Bind release evidence to the candidate. Rerun the full claimed matrix before making a full-parity claim.

Use incremental tests for development feedback. Sampling is appropriate for exploration if labelled. Never extrapolate a sampled pass to the unseen remainder.

A command-line flag, registration match, call graph or self-reported zero-stub count cannot independently establish execution.

### 12.3 Report breadth and quality separately

Preserve the official Coverage classifications, denominators, confidence and rounding. Keep product roadmap progress and runtime evidence in separate columns.

Conditional access qualifies as demonstrated only after the authorized path works and the prohibited path is denied. Explain exclusions and unresolved mappings. A policy violation remains a release concern even if a denominator excludes it.

For example, a release might have 80 current operations, 12 planned additions, 60 current operations mapped to AXP and 46 of those demonstrated in both modes. Report all four facts.

The 14 remaining mappings need investigation. The 20 unmapped current operations and 12 future additions are distinct backlogs. These counts alone establish no tier.

Use the upstream rules for self-assessed, verified, stale and revoked status. Signed provenance must bind the actual evidence. Never advertise this draft as a new official badge.

### 12.4 Unified repository configuration (`axp.toml`) and tool conformance

<a id="anas-21"></a>

**[ANAS-21](RULES.md#anas-21-project-configuration).** Choose a layout that keeps configuration and inventory easy to review.

> [21.01](RULES.md#anas-21.01) **SHOULD** — Prefer a root `axp.toml` and compact `coverage/*.toml` inventories. Document equivalent configuration and inventory controls if you use another layout.

| Section | What belongs here |
| --- | --- |
| `[app]` | Application details |
| `[conformance]` | A safe tool and any required parameters |
| `[assessment]` | Plans for disposable fixtures, input variation and restart tests |
| `[coverage]` | `default_policy`, `expose`, and the `restricted`, `human_only` and `internal` tables. Keep compact inventories in `coverage/*.toml`. |

The file layout is a recommendation. Maintaining the operation inventory, exercising a real tool and keeping trust decisions independent remain mandatory.

**Application dispatch (HI-1).** Every application that exposes capabilities must declare a safe, side-effect-free `[conformance].tool`. Add `tool_params` when needed. Verify that `axp-conformance` runs with `with_application_tools`. [21.02](RULES.md#anas-21.02)

A protocol-only run (`--no-tools`, recorded as `protocol_only_no_tools`) can earn at most `compatible`. It cannot qualify for Bronze through Platinum or count toward freezing the calibration rules.

**Trust decisions.** The project file must not contain trust roots, signing keys, expected certification digests, self-audit claims or verdicts. [21.03](RULES.md#anas-21.03)

With `--trust-policy`, the verifier’s command-line pins and manifests take precedence over project settings. [21.04](RULES.md#anas-21.04)

## 13. Worked example for a browser

A browser has two interacting surfaces. **Browser chrome** includes windows, tabs, the address bar, menus, permissions, profiles, settings, downloads and developer tools. **Web content** includes documents, frames, forms, dynamic controls, canvas and media.

Test both, then test transitions between them. A page-level click API alone cannot establish browser-wide control.

### 13.1 Create and use a tab

**Contract.** Create a tab in window W of profile P, optionally activate it and initiate navigation to a supplied destination. Completion of creation means the browser owns a usable browsing context.

Navigation and load have separate outcomes. A failed load can leave a real tab displaying an error.

**Ownership.** The window manager owns membership and ordering. The engine owns the browsing context and document. The profile service owns isolation.

A coordinator binds their identities and reports when the tab is usable. The strip and AXP state project this binding. Session storage persists only the restore data covered by policy.

**Execution.** Resolve P and W, check authority and revision, reserve the request identity and ask the real tab service to create the context. If context allocation fails, release provisional state and report failure.

If activation fails after creation, disclose the surviving tab and recovery path. Never retry creation blindly.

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

Repeat in reverse, creating through the GUI and navigating through AXP. Separately run a complete headless workflow without attaching any window.

Inject engine allocation failure in engineering tests. A metadata-only implementation should fail at step 3 even when listing and replay appear correct.

### 13.2 Capture a region

Render a fixture with a colored corner, a run-specific visible marker and a sensitive field crossing the crop boundary. Request a full frame, a region and a scaled derivative. Verify dimensions, source revision, marker placement, masking and absence of sensitive content.

Scroll to a different marker and repeat. Test an expired artifact grant and a stale target.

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

An extrusion succeeds when the model accepts the feature and produces the promised geometry. Build a rectangular sketch of known area, extrude it by a known distance and compare volume within a declared tolerance.

Inspect the new solid in the viewport, edit its dimension, regenerate, undo and reopen the saved model. A history-tree entry alone cannot establish success. A loft through the same kernel needs its own fixture.

### Database administration

A role change succeeds when the database's authorization layer enforces it. Use disposable users and isolated tenants. Grant a scoped permission through AXP, establish a fresh session as the affected user, exercise the permitted query and verify denial elsewhere.

Revoke and repeat under the actual session invalidation policy. A dashboard toggle cannot establish enforcement.

### Headless processing service

A conversion service can prove its entire contract without a UI. Submit a known input, observe work, retrieve the artifact, reopen it and compare content.

Cancel a second job, retry a lost response and test retention expiry. Exclude GUI-only checks while retaining applicable authorization, lifecycle and integrity checks.

## 15. Repair an existing implementation

1. **Preserve the baseline.** Record the shipped surface, policy, consumers, user data, existing claims and reproductions. Mark unsupported claims as under review.
2. **Trace high-consequence operations first.** Follow the real user action and AXP path separately. Write down where each commits, where each reads and which consumer proves the effect.
3. **Contain false success.** Disable unsupported registrations, alternate dispatch routes and `state://` projections backed by shadow tables. Return an honest failure to old clients. Document affected versions and supported replacements. Preserve working paths.
4. **Classify stored records.** Distinguish authoritative data, user-created drafts, projections, receipts and synthetic fixtures. Back up valuable data. Do not replay a historical intent as a new purchase, send, deletion or other live action.
5. **Reconcile safely.** Define identity mapping and conflict rules. Dry-run migration on a copy, check counts and content, test rollback and obtain the necessary authorization before destructive cleanup. Preserve unresolved records for review.
6. **Rebuild by workflow.** Choose one operation that crosses the broken boundary. Implement the authority, wire both directions, verify modes and failure paths, then restore discovery for that operation.
7. **Prevent recurrence.** Keep the original false-success reproduction as a regression test. Recompute coverage and audit results independently. Retire obsolete storage only after consumers and retained data have been accounted for.

For a browser with parallel tab registries, first establish which registry owns live contexts. Preserve legitimate bookmarks and restore information.

Never turn every historical metadata row into a live tab. Restore one complete create–navigate–attach–close workflow before expanding to tab groups or bulk actions.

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

Check every applicable item. For a recommendation, record the equivalent protection if you use another approach.

- [ ] [ANAS-04.01](RULES.md#anas-04.01) **MUST** — Name one decision maker per fact, its object lifetime and change propagation.
- [ ] [ANAS-16.05](RULES.md#anas-16.05) **MUST** — Verify through a consumer that depends on the actual effect independently of provider bookkeeping.
- [ ] [ANAS-21.05](RULES.md#anas-21.05) **MUST** — Maintain compact exposure records for controls, variants and alternate routes with reasons for exclusions.
- [ ] [ANAS-21.01](RULES.md#anas-21.01) **SHOULD** — Prefer a root `axp.toml` and compact `coverage/*.toml` inventories. Document equivalent configuration and inventory controls if you use another layout.
- [ ] [ANAS-06.03](RULES.md#anas-06.03) **MUST** — Resolve each advertised capability and documented variant to its matching real handler.
- [ ] [ANAS-06.07](RULES.md#anas-06.07) **MUST** (query) — Mark reads accurately. Preserve application state and reject fabricated or constant results when source data varies.
- [ ] [ANAS-19.11](RULES.md#anas-19.11) **MUST** — Choose every applicable operation model. If a transition is undefined, justify an equivalent independent control. See [OPERATIONS.md](OPERATIONS.md).
- [ ] [ANAS-19.05](RULES.md#anas-19.05) **MUST** — Verify unrelated targets, unauthorized scopes and collateral effects remain untouched.
- [ ] [ANAS-16.06](RULES.md#anas-16.06) **MUST** — Exercise applicable conflict, replay, denial, dependency failure, cancellation and recovery paths.
- [ ] [ANAS-19.08](RULES.md#anas-19.08) **MUST** — Run acceptance through the compiled release binary. Never substitute mock adapters or synthetic output.
- [ ] [ANAS-19.09](RULES.md#anas-19.09) **MUST** (fault injection) — Inject a defective component into the real execution path. Never test only a helper with hardcoded answers.
- [ ] [ANAS-19.10](RULES.md#anas-19.10) **MUST** — Keep production grants and isolation active. Reject `--unsafe-disable-grants` during acceptance.
- [ ] [ANAS-21.02](RULES.md#anas-21.02) **MUST** (capabilities exposed) — Declare a safe side-effect-free conformance tool with needed parameters and exercise real application dispatch.
- [ ] [ANAS-10.01](RULES.md#anas-10.01) **MUST** — Predefine allowed differences and compare equivalent workflows for identity, rules and durable content across promised modes.
- [ ] [ANAS-20.03](RULES.md#anas-20.03) **MUST** (external audit) — Bind raw blind, GUI and co-driving observations to the manifest for independent recomputation.
- [ ] [ANAS-20.07](RULES.md#anas-20.07) **MUST** (recovery claim) — Retain raw restart and recovery observations for the claimed candidate.
- [ ] [ANAS-20.04](RULES.md#anas-20.04) **MUST** — Keep missing or inconclusive proof unverified with zero credit.
- [ ] [ANAS-18.11](RULES.md#anas-18.11) **MUST** — Label samples and never extrapolate to untested work or claim execution from static metadata.
- [ ] [ANAS-20.06](RULES.md#anas-20.06) **MUST** — Justify exclusions against actual surfaces and retain applicable failures.

### 16.3 Mandatory instructions for developers and coding agents

Use this mandate verbatim or link directly to this section in `AGENTS.md` and `CONTRIBUTING.md`.

> Follow ANAS 0.3.0 (draft). Before editing, trace the user action to its owner, its state consumers and an independent way to verify the result. Apply all relevant rules.
>
> - [ANAS-01.04](RULES.md#anas-01.04) **MUST** — Include the instructions in §16.3 or link to them in your developer and agent guides.
> - [ANAS-02.01](RULES.md#anas-02.01) **MUST** — Independently scan every supported user entry point in assessment and CI including conditional routes.
> - [ANAS-04.01](RULES.md#anas-04.01) **MUST** — Name one decision maker per fact, its object lifetime and change propagation.
> - [ANAS-04.03](RULES.md#anas-04.03) **MUST** — Never report success from a shadow store that can operate independently of the application.
> - [ANAS-05.04](RULES.md#anas-05.04) **MUST** — Connect supported interfaces, views, storage and recovery to the same command path.
> - [ANAS-06.07](RULES.md#anas-06.07) **MUST** (query) — Mark reads accurately. Preserve application state and reject fabricated or constant results when source data varies.
> - [ANAS-16.01](RULES.md#anas-16.01) **MUST** — Give every advertised effect and materially distinct variant a repeatable false-success test.
> - [ANAS-16.05](RULES.md#anas-16.05) **MUST** — Verify through a consumer that depends on the actual effect independently of provider bookkeeping.
> - [ANAS-19.01](RULES.md#anas-19.01) **MUST** — Use controlled per-run seeds and independent expected outcomes for every workflow.
> - [ANAS-19.11](RULES.md#anas-19.11) **MUST** — Choose every applicable operation model. If a transition is undefined, justify an equivalent independent control. See [OPERATIONS.md](OPERATIONS.md).
> - [ANAS-19.05](RULES.md#anas-19.05) **MUST** — Verify unrelated targets, unauthorized scopes and collateral effects remain untouched.
> - [ANAS-19.08](RULES.md#anas-19.08) **MUST** — Run acceptance through the compiled release binary. Never substitute mock adapters or synthetic output.
> - [ANAS-19.09](RULES.md#anas-19.09) **MUST** (fault injection) — Inject a defective component into the real execution path. Never test only a helper with hardcoded answers.
> - [ANAS-19.10](RULES.md#anas-19.10) **MUST** — Keep production grants and isolation active. Reject `--unsafe-disable-grants` during acceptance.
> - [ANAS-21.01](RULES.md#anas-21.01) **SHOULD** — Prefer a root `axp.toml` and compact `coverage/*.toml` inventories. Document equivalent configuration and inventory controls if you use another layout.
> - [ANAS-21.05](RULES.md#anas-21.05) **MUST** — Maintain compact exposure records for controls, variants and alternate routes with reasons for exclusions.
> - [ANAS-21.02](RULES.md#anas-21.02) **MUST** (capabilities exposed) — Declare a safe side-effect-free conformance tool with needed parameters and exercise real application dispatch.
> - [ANAS-17.06](RULES.md#anas-17.06) **MUST** (Native audit) — Follow Platinum rules for scenarios, budgets, probes, provenance and tickets. Never count copies of one scenario as independent tests.
> - [ANAS-20.02](RULES.md#anas-20.02) **MUST** — Give self-audit booleans and aggregate counters zero points and invariant credit.
> - [ANAS-20.04](RULES.md#anas-20.04) **MUST** — Keep missing or inconclusive proof unverified with zero credit.
> - [ANAS-18.15](RULES.md#anas-18.15) **MUST** — Enforce §16.2 in pull requests and CI and report changes, authority, commands, effects, failures and gaps.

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

Use the [current draft](RULES.md) for application engineering decisions. Record the candidate build, protocol and rubric used for an assessment so another reviewer can reproduce the result.
