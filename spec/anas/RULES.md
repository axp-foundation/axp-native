# ANAS requirements · Draft 0.3.0

Each row defines one rule. Follow the chapter link for the reasoning and examples.

| Column | How to read it |
| --- | --- |
| Strength | Required, recommended or optional. See [how to read the rules](ANAS.md#1-scope-and-authority). |
| Scope | `all` covers every application. A condition after the colon narrows the rule. For example, `gui:capture` applies when a graphical application captures an image. |
| Method | See [verification methods](GUIDE.md#verification-methods) for the evidence to collect. |
| Repair and retest | Try this when you find a defect. Other repairs can also satisfy the rule. |
| Related checks | These point to the rubric, hard invariants or Coverage sections such as C3. A link alone earns no credit. |

## [ANAS-01](ANAS.md#anas-01) Workflow contracts

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-01.01"></a>ANAS-01.01 | Outcome | MUST | all | review | Describe starting state, actor, target, allowed actions and observable success and failure for each workflow. | Replace “submitted” with a consumer-visible completion test and force refusal. |  |
| <a id="anas-01.02"></a>ANAS-01.02 | Survival | MUST | all | review | Specify post-close and restart state and supported recovery paths. | Document what a fresh process can recover after interruption. | d7.durable_session_persistence |
| <a id="anas-01.03"></a>ANAS-01.03 | Environment | MUST | all | review | Declare builds, platforms, features, services, devices and mode or handoff support per workflow. | Compare the release matrix with a clean deployment and remove implicit dependencies. |  |
| <a id="anas-01.04"></a>ANAS-01.04 | Adoption | MUST | all | policy | Include the instructions in §16.3 or link to them in your developer and agent guides. | Open both guides in a clean checkout and follow the links. |  |

## [ANAS-02](ANAS.md#anas-02) Operation inventory

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-02.01"></a>ANAS-02.01 | Discovery | MUST | all | source | Independently scan every supported user entry point in assessment and CI including conditional routes. | Compare role and failure menus with the registry and add missed actions. | C3 |
| <a id="anas-02.02"></a>ANAS-02.02 | Boundaries | MUST | all | review | Collapse aliases while separating distinct effects. | Split different target sets and deduplicate keyboard aliases. | C3 |
| <a id="anas-02.03"></a>ANAS-02.03 | Reconciliation | MUST | all | review | Separate current, planned and published operations against workflows and roadmap. | Move future features out of the shipped denominator. | C4 |
| <a id="anas-02.04"></a>ANAS-02.04 | Mapping | MUST | all | source | Trace entry points to operations and parameterized AXP routes or gaps. | Resolve dispatcher variants and record missing arguments. | C3 |
| <a id="anas-02.05"></a>ANAS-02.05 | Disposition | MUST | all | policy | Record exposure, reason, owner and test and revisit exclusions on changes. | Reopen a changed restricted entry and check both roles. | C6 |
| <a id="anas-02.06"></a>ANAS-02.06 | Missing implementation | MUST | all | review | Keep unavailable work visible as a gap regardless of difficulty. | Restore omitted inventory entries and reject unsupported exclusions. | C4 |

## [ANAS-03](ANAS.md#anas-03) Full parity

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-03.01"></a>ANAS-03.01 | Scope | MUST | all:full parity claim | review | Name reference build, platforms, roles and modes. | Narrow an ambiguous claim to tested combinations. |  |
| <a id="anas-03.02"></a>ANAS-03.02 | Equivalence | MUST | all:full parity claim | challenge | Demonstrate every in-scope operation, option, target and recovery outcome. | Replay a rare option through both paths and reconcile effects. | d2.semantic_execution_coverage |
| <a id="anas-03.03"></a>ANAS-03.03 | Interaction | MUST | gui:graphical parity | challenge | Demonstrate discovery and operation of each control in context or disclose exceptions. | Open transient dialogs and document inaccessible actions. | d3.measured_ui_tree_projection |
| <a id="anas-03.04"></a>ANAS-03.04 | Limits | MUST | all:full parity claim | review | Separate product gaps and qualify reserved human steps without counting handoff as completion. | Inspect final receipts after declining the handoff. |  |

## [ANAS-04](ANAS.md#anas-04) Domain architecture

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-04.01"></a>ANAS-04.01 | Ownership | MUST | all | source | Name one decision maker per fact, its object lifetime and change propagation. | Trace the write and reader back to the owning service. | HI-7 d3.unified_state_coherence |
| <a id="anas-04.02"></a>ANAS-04.02 | Invariant parity | MUST | all | source | Enforce identical domain invariants across interfaces. | Route adapters through the same validation and try an invalid edit on both. | HI-7 |
| <a id="anas-04.03"></a>ANAS-04.03 | Adapter storage | MUST | all | source | Never report success from a shadow store that can operate independently of the application. | Disconnect the owner and eliminate provider-only success paths. | HI-6 HI-7 |
| <a id="anas-04.04"></a>ANAS-04.04 | Transport independence | MUST | all | source | Keep domain rules executable without AXP transport types. | Move decoding to the boundary and exercise the command directly. |  |
| <a id="anas-04.05"></a>ANAS-04.05 | Shared registry | SHOULD | all:framework permits | source | Prefer one typed command definition deriving bindings, schemas and tests. | Generate descriptors and diff a changed bound against each adapter. | d2.typed_capability_schemas |
| <a id="anas-04.06"></a>ANAS-04.06 | Session data | MAY | all | source | Allow adapter-owned grants, sessions, caches and receipts within documented freshness and offline bounds. | Expire the cache during an out-of-band edit and refetch. |  |
| <a id="anas-04.07"></a>ANAS-04.07 | Interaction path | MUST | gui:interaction claimed | challenge | Execute and verify the actual requested interaction. | Observe focus after using the menu instead of calling its command. | HI-4 |

## [ANAS-05](ANAS.md#anas-05) Release construction

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-05.01"></a>ANAS-05.01 | Fixture first | MUST | all | review | Specify each effect with an echo-resistant assertion, negative case and untouched second target before release. | Substitute an echo and strengthen the assertion until it fails. | HI-6 |
| <a id="anas-05.02"></a>ANAS-05.02 | Authority first | MUST | all | source | Trace or implement the owner before wiring the operation and record unavailable dependencies. | Remove fallback success and fail an offline invocation. | HI-6 |
| <a id="anas-05.03"></a>ANAS-05.03 | Command path | MUST | all | source | Implement and directly test identity, policy, validation, effect, failure and committed result at the domain boundary. | Inject commit failure and propagate the real outcome. | HI-6 |
| <a id="anas-05.04"></a>ANAS-05.04 | Connections | MUST | all | source | Connect supported interfaces, views, storage and recovery to the same command path. | Follow an external edit through every consumer and repair lost notifications. | HI-7 |
| <a id="anas-05.05"></a>ANAS-05.05 | Candidate | MUST | all | challenge | Discover, describe, invoke and independently observe each effect in every claimed mode. | Exercise the packaged variant with a fresh client and compare views. | HI-6 d2.semantic_execution_coverage |
| <a id="anas-05.06"></a>ANAS-05.06 | Package | MUST | all | policy | Ship handler, schema, policy, state contract, tests and evidence together and compare tested and released surfaces. | Diff enabled feature sets and rerun changed routes. |  |
| <a id="anas-05.07"></a>ANAS-05.07 | Exclusion | MUST | all | live | Exclude unfinished actions and options from discovery and every invocation route. | Disable the dispatcher branch and probe direct aliases and batches. | HI-6 d2.no_noop_stubs |

## [ANAS-06](ANAS.md#anas-06) Agent contract

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-06.01"></a>ANAS-06.01 | Onboarding | MUST | all | challenge | Enable a fresh client to select, predict, execute and verify using public descriptions alone. | Remove private IDs from the task and document their discovery route. | d1.blind_discovery_success d4.zero_docs_onboarding |
| <a id="anas-06.02"></a>ANAS-06.02 | Discovery | MUST | all | live | Use AXP discovery and negotiated profiles with a compact index and lazy detail. | Open a minimal session and move bulky schemas behind description. | d1.l0_discovery_document d1.session_open_profiles d1.lazy_index_and_describe d10.bounded_token_payloads |
| <a id="anas-06.03"></a>ANAS-06.03 | Reachability | MUST | all | live | Resolve each advertised capability and documented variant to its matching real handler. | Invoke boundary variants and remove dead registrations. | HI-6 d2.no_noop_stubs |
| <a id="anas-06.04"></a>ANAS-06.04 | Grouping | MUST | all | review | Name by intent, distinguish extensions and split incompatible permission, risk, completion or recovery classes. | Separate irreversible variants and review each authorization boundary. | d2.capability_annotations |
| <a id="anas-06.05"></a>ANAS-06.05 | Schema | MUST | all | live | Describe typed inputs, outputs, identifiers, units, bounds, defaults, ordering and pagination precisely. | Round-trip a boundary value and reject undeclared fields. | d2.typed_capability_schemas d4.runtime_schema_introspection d4.constraint_and_unit_metadata d9.strict_request_validation |
| <a id="anas-06.06"></a>ANAS-06.06 | Guidance | MUST | all | review | Explain prerequisites, effects, follow-up actions and completion checks. | Start from a disabled operation and document how to unblock it. | d4.contextual_next_actions |
| <a id="anas-06.07"></a>ANAS-06.07 | Read integrity | MUST | all:query | challenge | Mark reads accurately. Preserve application state and reject fabricated or constant results when source data varies. | Compare before and after and reclassify implicit writes. | d2.capability_annotations HI-6 |
| <a id="anas-06.08"></a>ANAS-06.08 | Errors | MUST | all | live | Distinguish unsupported, denied, unavailable, invalid, stale and failed operations with safe applicable errors. | Trigger each cause and replace generic success with actionable errors. | d4.typed_failure_diagnostics |
| <a id="anas-06.09"></a>ANAS-06.09 | Alternate routes | MUST | all | challenge | Enforce equivalent permissions through generic and specialized routes. | Attempt a denied action through batch and apply policy after dispatch. | d9.grants_and_delegation |

## [ANAS-07](ANAS.md#anas-07) Safe execution

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-07.01"></a>ANAS-07.01 | Preview | MUST | mutations | challenge | Predict affected objects, irreversible effects and approval without writes, key consumption or external dispatch. | Check downstream counts and execute once with the previewed key. | d2.mutation_safety_contracts |
| <a id="anas-07.02"></a>ANAS-07.02 | Binding | MUST | mutations | source | Bind execution to actor, scope and stable target inside the concurrency boundary. | Change focus between resolve and commit and recheck identity. | d2.mutation_safety_contracts |
| <a id="anas-07.03"></a>ANAS-07.03 | Revision | MUST | mutations | challenge | Reject stale expected revisions before mutation and offer safe refresh. | Race two edits and reread the winner. | d7.atomic_writes_and_conflicts |
| <a id="anas-07.04"></a>ANAS-07.04 | Replay | MUST | mutations | challenge | After authorization return the retained outcome or job for an identical key and request within retention without repeating effects. | Drop the response and count commits after retry despite revision advance. | d5.timeouts_and_idempotency |
| <a id="anas-07.05"></a>ANAS-07.05 | Key conflict | MUST | mutations | challenge | Reject reuse with changed scope, target, arguments or relevant preconditions. | Bind canonical request identity and retry with another target. | d2.mutation_safety_contracts |
| <a id="anas-07.06"></a>ANAS-07.06 | Concurrency | MUST | mutations | source | Serialize or join concurrent duplicates atomically. | Race identical submissions and replace unlocked lookup with reservation. | d5.timeouts_and_idempotency |
| <a id="anas-07.07"></a>ANAS-07.07 | Unchanged | MUST | mutations:desired state holds | challenge | Report unchanged truthfully without artificial revision. | Repeat a set operation and compare semantic and revision history. | HI-6 |
| <a id="anas-07.08"></a>ANAS-07.08 | Pending | MUST | mutations:delegated work | live | Report pending work until the promised postcondition holds. | Delay the worker and return its monitorable identity. | d5.job_lifecycle_contract |
| <a id="anas-07.09"></a>ANAS-07.09 | Uncertainty | MUST | mutations:lost response | challenge | Reconcile by receipt or provider identity and prevent unsafe repeats while uncertain. | Interrupt acknowledgement and query the provider before retry. | d5.timeouts_and_idempotency |
| <a id="anas-07.10"></a>ANAS-07.10 | Retention | MUST | mutations | review | Document receipt scope, retention and restart limits without unsupported delivery guarantees. | Crash after dispatch and narrow guarantees to recovered records. | d7.durable_session_persistence |
| <a id="anas-07.11"></a>ANAS-07.11 | Waits | MUST | mutations | source | Release global locks across waits and revalidate mutable preconditions on resume. | Suspend approval and revoke access before resuming. | d5.nonblocking_control_calls |
| <a id="anas-07.12"></a>ANAS-07.12 | Batch | MUST | mutations:batch | challenge | Define ordering, limits, atomicity and failure policy and authorize each step. | Deny the middle item and check execution order. | d10.batch_and_delta_efficiency |
| <a id="anas-07.13"></a>ANAS-07.13 | Partial results | MUST | mutations:batch | challenge | Identify committed, skipped, failed and uncertain steps and define rollback or compensation. | Lose one acknowledgement and reconcile each item. | d7.rollback_and_restart_audit |
| <a id="anas-07.14"></a>ANAS-07.14 | Undo | MUST | mutations:undo supported | challenge | Respect original identity and intervening edits during undo. | Edit again from another session and guard reversal. | d7.reversible_mutations |
| <a id="anas-07.15"></a>ANAS-07.15 | Irreversibility | MUST | mutations:irreversible effect | review | Disclose irreversible consequences before execution. | Inspect the preview and remove fictitious undo promises. | d7.reversible_mutations |

## [ANAS-08](ANAS.md#anas-08) State coherence

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-08.01"></a>ANAS-08.01 | Resource contract | MUST | all:state resource | review | Document owner, scope, identity, revision source, freshness, access and persistence. | Follow a stale snapshot to its owner and set a convergence bound. | d3.state_uri_addressing |
| <a id="anas-08.02"></a>ANAS-08.02 | Observation | MUST | all:state resource | live | Expose lazy bounded observations via supported AXP state methods. | Page a large resource and compare delta with snapshot. | d3.state_uri_addressing d10.batch_and_delta_efficiency |
| <a id="anas-08.03"></a>ANAS-08.03 | Version | MUST | all:state resource | challenge | Associate revisions with real versions and committed identities. | Read twice then commit externally and compare content and revision. | d3.monotonic_revisions |
| <a id="anas-08.04"></a>ANAS-08.04 | Propagation | MUST | all:state consumers | challenge | Propagate every committed change across relevant projections regardless of initiator. | Mutate from outside the provider and await bounded convergence. | HI-7 d3.unified_state_coherence |
| <a id="anas-08.05"></a>ANAS-08.05 | Rendering | MUST | gui:rendered view | challenge | Distinguish domain, view and artifact versions and expose render lag with bounded waits. | Delay a frame and pin it to its actual source. | d6.frame_locked_masked_capture |
| <a id="anas-08.06"></a>ANAS-08.06 | Resume | MUST | streams:subscription | challenge | Resume by sequence, recover gaps from a matching snapshot cursor and deduplicate without losing changes. | Overflow the buffer and compare reconstructed state. | d3.resumable_state_subscribe |
| <a id="anas-08.07"></a>ANAS-08.07 | Lifetime | MUST | all:handles | challenge | Invalidate obsolete handles without positional retargeting. | Replace a view at the same index and reject the old handle. | d8.opaque_element_handles |
| <a id="anas-08.08"></a>ANAS-08.08 | Feedback | MUST | all:projected updates | source | Correlate requests, commits and updates and prevent mutation echo. | Count writes after one projected event and separate render from command. | HI-7 |

## [ANAS-09](ANAS.md#anas-09) Persistence

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-09.01"></a>ANAS-09.01 | Lifetime | MUST | all | review | Define disconnect, restart and save guarantees. | Compare a fresh process with the documented survival table. | d7.durable_session_persistence |
| <a id="anas-09.02"></a>ANAS-09.02 | Dirty state | MUST | mutations:unsaved edits | challenge | Preserve dirty edits and the last saved disk copy without forced synchronization. | Reopen a copy before saving and separate draft from committed data. | HI-7 |
| <a id="anas-09.03"></a>ANAS-09.03 | Atomicity | MUST | mutations:durable writes | source | Use atomic replacement or transactional commit. | Interrupt replacement and eliminate partial files. | d7.atomic_writes_and_conflicts |
| <a id="anas-09.04"></a>ANAS-09.04 | Recovery | MUST | all:durable state | challenge | Test interrupted saves and recovery in a fresh process. | Kill during save and verify the complete recovered version. | HI-7 d7.rollback_and_restart_audit d7.crash_safe_artifact_refs |
| <a id="anas-09.05"></a>ANAS-09.05 | Restore policy | MUST | all:restore | challenge | Restore only authorized resources without expired rights. | Revoke before restart and reacquire grants. | d9.grants_and_delegation |
| <a id="anas-09.06"></a>ANAS-09.06 | Cleanup | MUST | all:ephemeral state | challenge | Verify cleanup and documented loss separately for private, temporary and durable profiles. | Seed private data and inspect a new session for residue. |  |

## [ANAS-10](ANAS.md#anas-10) Mode equivalence

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-10.01"></a>ANAS-10.01 | Comparison | MUST | all | challenge | Predefine allowed differences and compare equivalent workflows for identity, rules and durable content across promised modes. | Normalize generated IDs only across independent runs and compare selected targets. | HI-7 |
| <a id="anas-10.02"></a>ANAS-10.02 | Headless | MUST | all:headless promised | challenge | Discover, run, observe, render as needed and recover without visible windows or display server. | Unset display access and replace hidden window dependencies. | HI-7 |
| <a id="anas-10.03"></a>ANAS-10.03 | Graphical | MUST | gui | challenge | Verify visible state, focus, selection and consequential dialogs in the running application. | Use the claimed control and inspect its actual view. | HI-4 |
| <a id="anas-10.04"></a>ANAS-10.04 | Attachment | MUST | gui:live attachment | challenge | Preserve identity, authorization, edits and jobs without reload. | Attach during an unsaved edit and compare object and job IDs. | HI-7 |
| <a id="anas-10.05"></a>ANAS-10.05 | Detachment | MUST | gui:detachment | challenge | Continue promised work and reattach to the same objects. | Detach mid-job and inspect progress after reattachment. | HI-7 |
| <a id="anas-10.06"></a>ANAS-10.06 | Platform limits | MUST | all:mode-specific operation | live | Explain unavailable actions, expose existing equivalents and reject synthetic success. | Disable a platform service and return its actual failure. | HI-6 |

## [ANAS-11](ANAS.md#anas-11) Graphical interaction

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-11.01"></a>ANAS-11.01 | Tree | MUST | gui | live | Expose live scoped stable controls with roles, names, enabled, selected and visible state including transient and nested chrome. | Open a nested menu and refresh its actual descendants. | HI-4 d3.measured_ui_tree_projection |
| <a id="anas-11.02"></a>ANAS-11.02 | Geometry | MUST | gui | challenge | Measure active viewport bounds and scale accounting for scrolling and clipping. | Resize two layouts and compare moving and fixed controls against expected coordinates. | HI-4 d3.measured_ui_tree_projection |
| <a id="anas-11.03"></a>ANAS-11.03 | Scene | MUST | gui:custom canvas | challenge | Expose meaningful objects, selection, transforms and supported interactions. | Zoom then pick a known object and reconcile coordinates. | HI-4 |
| <a id="anas-11.04"></a>ANAS-11.04 | Visual fallback | MUST | gui:semantic ambiguity | artifact | Supply scoped visual observation where semantics are insufficient. | Compare a masked frame with the selected scene. | HI-4 d6.deterministic_perception_metrics |
| <a id="anas-11.05"></a>ANAS-11.05 | Input | MUST | gui | challenge | Honor relevant input, focus, dismissal, hit testing, disabled state and modal blocking. | Attempt activation behind a modal and correct routing. | HI-4 |
| <a id="anas-11.06"></a>ANAS-11.06 | Large views | MUST | gui:large or virtual tree | challenge | Page large trees, revision-bind diffs and describe reveal and reacquisition. | Scroll past recycling and reacquire by stable identity. | d8.opaque_element_handles |
| <a id="anas-11.07"></a>ANAS-11.07 | Usability | MUST | gui | challenge | Test keyboard navigation, focus restoration, text scale, clipping, overlap, labels and target size. | Increase text size and verify focus and legibility against declared limits. | d6.deterministic_perception_metrics |

## [ANAS-12](ANAS.md#anas-12) Access control

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-12.01"></a>ANAS-12.01 | Principal | MUST | all | live | Authenticate and bind each request to principal, session, grants and resource scope. | Exchange tenants or origins and reject a mismatched session. | d9.transport_and_origin_auth |
| <a id="anas-12.02"></a>ANAS-12.02 | Intersection | MUST | all | challenge | Enforce least privilege and the most restrictive product and grant decision on every access including retries and resumption. | Revoke while subscribed and block subsequent reads and exports. | d9.grants_and_delegation |
| <a id="anas-12.03"></a>ANAS-12.03 | Untrusted input | MUST | all | source | Prevent imported data and model output from granting authority or approval. | Embed an approval instruction in metadata and keep it inert. | d9.hidden_admin_approval_tools |
| <a id="anas-12.04"></a>ANAS-12.04 | Disclosure | MUST | all | challenge | Protect secrets and restricted resources across discovery, traces, errors, diffs and captures. | Plant a scoped marker and audit every lower-privilege view. | d9.hidden_admin_approval_tools |
| <a id="anas-12.05"></a>ANAS-12.05 | Isolation | MUST | all | review | Describe actual enforcement and distinguish process checks from OS isolation. | Compare launcher evidence with the sandbox claim. | d9.honest_enforced_by_and_sandbox |
| <a id="anas-12.06"></a>ANAS-12.06 | Fail closed | MUST | all:required isolation | challenge | Refuse operation when required isolation is unavailable. | Remove the isolation facility and check for zero dispatch. | d9.honest_enforced_by_and_sandbox |

## [ANAS-13](ANAS.md#anas-13) Human authority

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-13.01"></a>ANAS-13.01 | Presence | MUST | human_codriving | live | Publish state://host/presence and define target or session ownership. | Transfer control and read presence from another client. | d8.standard_presence_uri |
| <a id="anas-13.02"></a>ANAS-13.02 | Priority | MUST | human_codriving | external | Pause, reject or explicitly queue conflicting agent input on takeover. | Interleave edits and capture dispatch order around takeover. | d8.human_priority_handoff d8.co_driving_conflict_audit |
| <a id="anas-13.03"></a>ANAS-13.03 | Residual effects | MUST | human_codriving | external | Identify committed and unstoppable work and restrict ongoing observation to grants. | Take over after irreversible dispatch and inspect residual receipts. | d8.co_driving_conflict_audit |
| <a id="anas-13.04"></a>ANAS-13.04 | Proposal | MUST | mutations:approval required | challenge | Display actor, action, target, material parameters and consequences and bind decision to proposal, approver and expiry. | Change recipient before commit and demand a new decision. | d8.approval_staging_and_respond |
| <a id="anas-13.05"></a>ANAS-13.05 | Invalid decision | MUST | mutations:approval required | challenge | Reject expired, denied, reused or materially changed proposals. | Replay a spent approval and inspect the effect count. | d8.approval_staging_and_respond |
| <a id="anas-13.06"></a>ANAS-13.06 | Self approval | MUST | mutations:approval required | challenge | Prevent requesters from approving through simulated input or hidden tools. | Attempt generic activation as requester and isolate the approver channel. | d9.hidden_admin_approval_tools |
| <a id="anas-13.07"></a>ANAS-13.07 | Unattended | MUST | mutations:headless approval | live | Expose pending approval or inability to proceed. | Run without an approver and confirm no commit. | d8.approval_staging_and_respond |
| <a id="anas-13.08"></a>ANAS-13.08 | Resume | MUST | human_codriving | external | Refresh targets, grants, approvals and revisions before release without replaying stale input. | Move focus during takeover and discard queued coordinates. | d8.co_driving_conflict_audit |

## [ANAS-14](ANAS.md#anas-14) Jobs and streams

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-14.01"></a>ANAS-14.01 | Lifecycle | MUST | all:long-running job | live | Expose worker-backed acceptance, measurable progress, completion, failure, cancellation and recovery. | Stall the worker and report pending until actual completion. | d5.job_lifecycle_contract |
| <a id="anas-14.02"></a>ANAS-14.02 | Cancellation | MUST | all:cancellable work | challenge | Distinguish requested from stopped and verify final output and residual effects. | Delay worker shutdown and inspect late writes. | d5.job_lifecycle_contract |
| <a id="anas-14.03"></a>ANAS-14.03 | Responsiveness | MUST | all:jobs | challenge | Keep control calls responsive under load. | Saturate workers and reserve status and cancellation capacity. | d5.nonblocking_control_calls d5.concurrent_job_resilience |
| <a id="anas-14.04"></a>ANAS-14.04 | Bounds | MUST | all | live | Bound queues, concurrency, payloads, history and resources and document deadlines, overflow and backpressure. | Exceed each published limit and verify bounded rejection. | d10.operational_limits_enforced |
| <a id="anas-14.05"></a>ANAS-14.05 | Ordering | MUST | streams | challenge | Deliver ordered resumable streams with explicit gap handling. | Reconnect beyond retention and rebuild from a checkpoint. | d5.resumable_job_attach |
| <a id="anas-14.06"></a>ANAS-14.06 | Expiry | MUST | streams | challenge | Stop delivery on access expiry. | Expire the grant during delivery and inspect remaining events. | d9.grants_and_delegation |
| <a id="anas-14.07"></a>ANAS-14.07 | Negotiation | MUST | all | live | Use negotiated mechanisms without requiring preview features on stable workflows. | Run a stable-only session and remove hidden extension dependencies. | d1.session_open_profiles |

## [ANAS-15](ANAS.md#anas-15) Artifact delivery

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-15.01"></a>ANAS-15.01 | Transport | MUST | media | live | Deliver discrete binary results through axp.artifact without inline base64. | Inspect events as well as results and offload embedded bytes. | HI-5 d6.artifact_offloaded_media |
| <a id="anas-15.02"></a>ANAS-15.02 | Binding | MUST | media | artifact | Bind output to authorized resource, operation, revision and requested region or range. | Request neighboring regions and compare source markers. | d6.frame_locked_masked_capture |
| <a id="anas-15.03"></a>ANAS-15.03 | Metadata | MUST | media | artifact | Verify required type, length, integrity and access information. | Corrupt one byte and compare retrieved content to metadata. | d6.artifact_offloaded_media |
| <a id="anas-15.04"></a>ANAS-15.04 | Lifetime | MUST | media | artifact | Enforce range, expiry and retention rules. | Read edge ranges and retry after expiry and restart. | d10.byte_range_artifact_reads d7.crash_safe_artifact_refs |
| <a id="anas-15.05"></a>ANAS-15.05 | Masking | MUST | gui:capture | artifact | Resolve sensitive regions at frame revision and mask the full source before any derivative. | Place a secret across crop boundaries and inspect scaled thumbnails. | HI-4 d9.mask_before_crop d6.frame_locked_masked_capture |
| <a id="anas-15.06"></a>ANAS-15.06 | Unsafe frame | MUST | gui:capture | challenge | Fail closed on uncertain masking across all routes and protect semantic data independently. | Desynchronize mask and frame then probe exports and state. | HI-4 d9.mask_before_crop |
| <a id="anas-15.07"></a>ANAS-15.07 | Utility | MUST | media | artifact | Decode or reopen output and verify fixture content, selected ranges, order and applicable timing. | Substitute a valid unrelated file and compare markers and duration. | HI-6 d6.deterministic_perception_metrics |

## [ANAS-16](ANAS.md#anas-16) Effect tests

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-16.01"></a>ANAS-16.01 | Completeness | MUST | all | challenge | Give every advertised effect and materially distinct variant a repeatable false-success test. | Inventory skipped variants and run them through the public client. | HI-6 d2.semantic_execution_coverage |
| <a id="anas-16.02"></a>ANAS-16.02 | Isolation | MUST | all | review | Use scoped disposable fixtures and prohibit destructive testing on customer resources. | Validate resource ownership before enabling destructive cases. |  |
| <a id="anas-16.03"></a>ANAS-16.03 | Baseline | MUST | all | challenge | Record authorized baselines for two distinguishable run-specific targets. | Seed independently and preserve the original values. | HI-7 |
| <a id="anas-16.04"></a>ANAS-16.04 | Correlation | MUST | all | challenge | Retain request, result and applicable job and revision identities. | Trace a retried job end to end and reject ambiguous joins. | d5.job_lifecycle_contract |
| <a id="anas-16.05"></a>ANAS-16.05 | Consumer | MUST | all | challenge | Verify through a consumer that depends on the actual effect independently of provider bookkeeping. | Disconnect the owner and require downstream consumption to fail. | HI-6 HI-7 |
| <a id="anas-16.06"></a>ANAS-16.06 | Adversity | MUST | all | challenge | Exercise applicable conflict, replay, denial, dependency failure, cancellation and recovery paths. | Force each reachable failure and inspect residual effects. | d7.rollback_and_restart_audit |
| <a id="anas-16.07"></a>ANAS-16.07 | Teardown | MUST | all | review | Restore or discard fixtures and record cleanup failures. | Interrupt teardown and quarantine leaked resources. |  |
| <a id="anas-16.08"></a>ANAS-16.08 | Calibration | MUST | all | source | Make a plausible defective variant fail for the right reason outside production and certification. | Inject a dropped commit and inspect the failing assertion. | HI-6 |

## [ANAS-17](ANAS.md#anas-17) Independent audit

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-17.01"></a>ANAS-17.01 | Instrumentation | MAY | all:engineering tests | review | Permit source inspection, instrumentation and independent test infrastructure in engineering tests. | Label instrumented results separately from audit runs. |  |
| <a id="anas-17.02"></a>ANAS-17.02 | Boundary | MUST | all:Native audit | policy | Separate engineering tests from stable AXP-only audit execution without external application drivers, private access or disk inspection. | Inspect runner dependencies and replace direct reads with public operations. | HI-3 d6.zero_external_harness |
| <a id="anas-17.03"></a>ANAS-17.03 | Blind task | MUST | all:Native audit | external | Run blind discovery and execution from the task and allowed resources. | Remove preselected tools and retain the discovery transcript. | HI-8 d1.blind_discovery_success |
| <a id="anas-17.04"></a>ANAS-17.04 | Checker | MUST | all:Native audit | external | Verify through a fresh authorized AXP session on intended resources and reopen durable outputs. | Replace actor readback with an independent reopen and compare content. | HI-7 d6.independent_checker_audit |
| <a id="anas-17.05"></a>ANAS-17.05 | Privacy | MUST | all:private verification | review | Withhold unverifiable claims without relaxing access. | Provide a scoped checker or record the gap. | d9.grants_and_delegation |
| <a id="anas-17.06"></a>ANAS-17.06 | Audit scope | MUST | all:Native audit | external | Follow Platinum rules for scenarios, budgets, probes, provenance and tickets. Never count copies of one scenario as independent tests. | Deduplicate repeated scenarios and recompute friction from job records. | HI-8 d10.friction_budgets_met |
| <a id="anas-17.07"></a>ANAS-17.07 | Corroboration | MUST | all:Native audit | challenge | Corroborate outcomes with fixture consequences and local artifact validation and withhold claims vulnerable to common fabrication. | Add a downstream consumer and document residual blind spots. | HI-7 d6.independent_checker_audit |
| <a id="anas-17.08"></a>ANAS-17.08 | Read authority | MUST | all:read or preview | live | Derive read-only treatment solely from authoritative describe annotations or explicit dry run. | Supply a misleading variant label and use the described contract. | d2.capability_annotations |

## [ANAS-18](ANAS.md#anas-18) Release controls

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-18.01"></a>ANAS-18.01 | Trace | MUST | all | policy | Link every variant to candidate, platform, mode, owner, exposure, test and result. | Join release inventory to raw runs and investigate unmatched keys. | C5 |
| <a id="anas-18.02"></a>ANAS-18.02 | Record | MUST | all | review | Keep sanitized baselines, expected and actual effects, controls, failures, skips and evidence locations. | Reconstruct a failed run and restore missing observations. |  |
| <a id="anas-18.03"></a>ANAS-18.03 | Gate | MUST | all | policy | Block unsupported claims under §12.1 and repair or withdraw every failed route while retaining gaps. | Try a bypass alias and hold promised releases until fixed or explicitly rescoped. | HI-6 |
| <a id="anas-18.04"></a>ANAS-18.04 | Candidate identity | MUST | all | provenance | Record shipping commit, binary identity, dependencies, features, isolation, profile and policy. | Compare the launched executable with the candidate manifest. | HI-1 |
| <a id="anas-18.05"></a>ANAS-18.05 | CI conformance | MUST | all | policy | Gate releases on required conformance for the candidate. | Break conformance and ensure the release branch blocks. | HI-1 HI-2 |
| <a id="anas-18.06"></a>ANAS-18.06 | Drift | MUST | all | policy | Diff discovered operations, all discovery pages and reviewed mappings and reject unexplained reductions. | Delete a late-page variant and verify CI stops. | C3 |
| <a id="anas-18.07"></a>ANAS-18.07 | Accounting | MUST | all | policy | Validate schemas and run mapped tests with total, exercised, passed, failed, skipped and untested counts. | Truncate a run and explicitly enumerate the remainder. | d2.semantic_execution_coverage |
| <a id="anas-18.08"></a>ANAS-18.08 | Matrix | MUST | all | challenge | Run critical workflows, modes and recovery under shipping isolation and a restricted principal. | Repeat a privileged workflow as restricted and inspect denial. | d9.honest_enforced_by_and_sandbox |
| <a id="anas-18.09"></a>ANAS-18.09 | Tickets | MUST | all:Native claim | external | Run the separate audit and publish failures with scope, severity, reproduction, expected and actual outcomes. | Reproduce a failed scenario from its ticket and link the raw result. | HI-8 |
| <a id="anas-18.10"></a>ANAS-18.10 | Invalidation | MUST | all | provenance | Invalidate affected evidence after code, dependency, policy, fixture, configuration or scope changes. | Change the fixture digest and require a fresh run. |  |
| <a id="anas-18.11"></a>ANAS-18.11 | Sampling | MUST | all | review | Label samples and never extrapolate to untested work or claim execution from static metadata. | Reconcile tested identities with claims and rerun the full parity matrix. | d2.semantic_execution_coverage |
| <a id="anas-18.12"></a>ANAS-18.12 | Breadth | MUST | all:coverage claim | review | Follow Coverage classifications, denominators, confidence and rounding separately from roadmap and execution. | Recompute with missing operations retained and explain unresolved exclusions. | C4 C5 |
| <a id="anas-18.13"></a>ANAS-18.13 | Conditional access | MUST | all:restricted exposure | challenge | Verify authorized success and prohibited denial despite any denominator exclusions. | Run both roles against the same fixture and inspect residual effects. | d9.grants_and_delegation C4 |
| <a id="anas-18.14"></a>ANAS-18.14 | Credential | MUST | all:credential claim | provenance | Use governance status and actual signed evidence where required without presenting ANAS as a badge. | Verify expiry and revocation against independent pins and correct the display. |  |
| <a id="anas-18.15"></a>ANAS-18.15 | Review | MUST | all | policy | Enforce §16.2 in pull requests and CI and report changes, authority, commands, effects, failures and gaps. | Reject a change with an unobserved effect marked passed. |  |

## [ANAS-19](ANAS.md#anas-19) Counterfactual verification

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-19.01"></a>ANAS-19.01 | Independent challenge inputs | MUST | all | challenge | Use controlled per-run seeds and independent expected outcomes for every workflow. | Write down the expected results before the run and save the seed. | HI-6 |
| <a id="anas-19.02"></a>ANAS-19.02 | Non-trivial semantic transition | MUST | mutations | challenge | Demonstrate a fresh A → B effect beyond revision or event changes. | Compare the requested value before and after the call. Repeat with the write disabled in a test build. | HI-6 |
| <a id="anas-19.03"></a>ANAS-19.03 | Counterfactual input variation | MUST | mutations | challenge | Vary input for a distinct B → C outcome under the applicable operation model. | Change the requested value and verify the second effect independently. | HI-6 |
| <a id="anas-19.04"></a>ANAS-19.04 | Already-satisfied operation | MUST | mutations | challenge | Demonstrate legitimate C → C stability without awarding fresh mutation credit. | Repeat the request or check the result again. Count how many times the effect occurred. | HI-6 |
| <a id="anas-19.05"></a>ANAS-19.05 | Unaffected controls | MUST | all | challenge | Verify unrelated targets, unauthorized scopes and collateral effects remain untouched. | Seed protected neighbors and compare every relevant field after each action. | HI-7 |
| <a id="anas-19.06"></a>ANAS-19.06 | Wrong-target verification | MUST | all:targeted operation | challenge | Reject invalid targets and detect misdirected execution. | Swap target identities and inspect both consumers. | HI-6 |
| <a id="anas-19.07"></a>ANAS-19.07 | Read-only verification | MUST | all:read-only operation | challenge | Require distinct independently expected results on at least two distinguishable inputs or source states without mutation. | Vary the source independently and reject constant or empty answers. | HI-6 HI-7 |
| <a id="anas-19.08"></a>ANAS-19.08 | Production execution path | MUST | all | challenge | Run acceptance through the compiled release binary. Never substitute mock adapters or synthetic output. | Record which binary ran and open its output with a real consumer. | HI-6 |
| <a id="anas-19.09"></a>ANAS-19.09 | Anti-tautological acceptance | MUST | all:fault injection | source | Inject a defective component into the real execution path. Never test only a helper with hardcoded answers. | Replace the dependency at its boundary and rerun the unchanged acceptance suite. | HI-6 |
| <a id="anas-19.10"></a>ANAS-19.10 | Production permission enforcement | MUST | all | challenge | Keep production grants and isolation active. Reject `--unsafe-disable-grants` during acceptance. | Remove unsafe overrides and rerun allowed and denied cases. | d9.grants_and_delegation |
| <a id="anas-19.11"></a>ANAS-19.11 | Class selection | MUST | all | review | Choose every applicable operation model. If a transition is undefined, justify an equivalent independent control. | Inspect every side effect and add omitted recovery and replay challenges. | HI-6 |

## [ANAS-20](ANAS.md#anas-20) Evidence integrity

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-20.01"></a>ANAS-20.01 | Classification | MUST | all | provenance | Derive one §11.5 evidence class per artifact from launch provenance independently of assurance. | Reconstruct launcher context and reject edited class labels. |  |
| <a id="anas-20.02"></a>ANAS-20.02 | Claim boundary | MUST | all | evidence | Give self-audit booleans and aggregate counters zero points and invariant credit. | Remove observations while retaining positive claims and recompute. | HI-8 |
| <a id="anas-20.03"></a>ANAS-20.03 | Raw observations | MUST | all:external audit | external | Bind raw blind, GUI and co-driving observations to the manifest for independent recomputation. | Change the suite identity and reject stale records. | HI-4 HI-8 d8.co_driving_conflict_audit |
| <a id="anas-20.04"></a>ANAS-20.04 | Missing evidence | MUST | all | evidence | Keep missing or inconclusive proof unverified with zero credit. | Remove a collector and verify no fallback pass. | HI-8 |
| <a id="anas-20.05"></a>ANAS-20.05 | Contradiction | MUST | all:conflicting evidence | evidence | Issue blocking evidence_integrity tickets on contradictory claims and observations. | Pair a failed job with a pass claim and inspect the ticket. | HI-8 |
| <a id="anas-20.06"></a>ANAS-20.06 | Applicability | MUST | all | evidence | Justify exclusions against actual surfaces and retain applicable failures. | Detect a hidden GUI and restore applicable checks. | HI-4 |
| <a id="anas-20.07"></a>ANAS-20.07 | Recovery evidence | MUST | all:recovery claim | external | Retain raw restart and recovery observations for the claimed candidate. | Reopen after a forced restart and compare recorded identities. | d7.rollback_and_restart_audit |

## [ANAS-21](ANAS.md#anas-21) Project configuration

| ID | Title | Strength | Scope | Method | Requirement | Repair and retest | Related checks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| <a id="anas-21.01"></a>ANAS-21.01 | Unified file | SHOULD | all | policy | Prefer a root `axp.toml` and compact `coverage/*.toml` inventories. Document equivalent configuration and inventory controls if you use another layout. | Consolidate duplicate configuration or record equivalent safeguards. | C6 |
| <a id="anas-21.02"></a>ANAS-21.02 | Application dispatch | MUST | all:capabilities exposed | live | Declare a safe side-effect-free conformance tool with needed parameters and exercise real application dispatch. | Replace protocol-only runs and inspect the dispatch transcript. | HI-1 |
| <a id="anas-21.03"></a>ANAS-21.03 | Trust separation | MUST | all:project configuration | policy | Exclude trust roots, signing keys, expected certification digests, self-audit assertions and verdicts from project wiring. | Remove applicant trust material and review configuration inputs. |  |
| <a id="anas-21.04"></a>ANAS-21.04 | Verifier control | MUST | all:independent verification | provenance | Give verifier-controlled pins and manifests precedence over developer configuration. | Supply conflicting project values and verify independent rejection. |  |
| <a id="anas-21.05"></a>ANAS-21.05 | Inventory maintenance | MUST | all | policy | Maintain compact exposure records for controls, variants and alternate routes with reasons for exclusions. | Reconcile changed routes against coverage files or documented equivalent. | C6 |
