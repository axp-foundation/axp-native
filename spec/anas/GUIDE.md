# How to check an implementation

1. Describe the [workflow](ANAS.md#anas-01) from the user's point of view.
2. Find the applicable [rules](RULES.md). Decide what you expect to see before running the test.
3. Run the working case. Then introduce a plausible fault in a test build and repeat the same test.
4. Save both results. If the test passes both times, improve the test before accepting the feature.

**Example.** Two readers can agree because they both read the same private copy of a document. To check [ANAS-04.03](RULES.md#anas-04.03), disconnect the service that saves the real document. The adapter should now report that it cannot save.

## Verification methods

| Method | Access and minimum record | Insufficient shortcut |
| --- | --- | --- |
| review | Engineering review of contract, sample and decision with rationale | Unreviewed assertion |
| source | Source and engineering review of reachable call and data paths, plus relevant engineering tests | Name match or black-box agreement |
| policy | Inspect repository or release controls and demonstrate rejection on violation | Instructions alone |
| live | Production probe with request, result and candidate context | Mock transcript |
| challenge | Independent production execution with fixture oracle, before/after and negative controls | Provider echo |
| artifact | Independent challenge with retrieved bytes, decoded comparison and provenance | Header or digest alone |
| external | Independent runner with manifest-bound raw observations | Totals or success flags |
| evidence | Recompute from applicable raw records and compare conflicting claims | Schema validation alone |
| provenance | Verify origin and bindings against independent pins where required | Applicant-supplied trust |

**Evidence class** describes how the test ran. An empty list in the registry means the rule calls for a document, source or record review.

**Assurance** describes how the assessment was verified. E0 cannot establish runtime behaviour. Even the highest assurance level cannot replace source review.

An independent challenge also needs the production binary and its normal permissions. See [ANAS-19.08](RULES.md#anas-19.08) and [ANAS-19.10](RULES.md#anas-19.10).

## Run a fresh challenge

For a setter that accepts arbitrary test strings, use a disposable target and a separate control. Omit `value_b` and `value_c` from the plan.

```sh
axp-assess run-counterfactual "$ENDPOINT" plan.json --fresh --output observations.json
```

The runner draws a seed before opening a session. It derives two values and checks the observer’s A → B → C → C sequence. The last step must leave the result unchanged. It also checks the untouched records. A server that recognizes the published sample answers fails this test.

Keep the run ID and suite digest in the assessor’s own records. When importing evidence under a trust policy, pin those values, the executable and the fixture independently. A seed in applicant JSON cannot establish who chose the inputs.

A fixed plan remains useful for replay. For typed or read-only operations, use an independent fixture and the [appropriate model](OPERATIONS.md). The fresh string test cannot establish those outcomes.

## Check production permissions

The artifact probe uploads random bytes and checks the authorized read. It then tries full and range reads with a separate session that requested no grants. Both requests must deny access. A successful range request can disclose data even when a full read returns 403.

The restart supervisor rejects a direct `--unsafe-disable-grants` argument. Review the actual launcher, wrappers, isolation and deployment separately. An endpoint cannot prove which binary the operator launched.

To investigate a failed probe, run `axp-assess explain report.json --check d9.grants_and_delegation --json`. Compare the observed responses with the expected policy. AF-015 is a lead to investigate. The response alone cannot identify the faulty code.

## Look up a rule offline

| To find | Run |
| --- | --- |
| One requirement | `axp-assess explain ANAS-19.08` |
| A chapter | `axp-assess explain ANAS-04` |
| A possible cause and repair | `axp-assess explain AF-003` |
| Rules for a graphical application | `axp-assess explain surface:gui --json` |
| Rules related to an invariant | `axp-assess explain HI-7` |
| Evidence behind a finding | `axp-assess explain report.json --check d2.no_noop_stubs --json` |

Surface searches include common rules. Check each condition and combine the results for all surfaces your application supports.

## Copyable project records

### AGENTS.md

Follow the [ANAS Draft 0.3.0 instructions for developers and coding agents](https://github.com/axp-foundation/axp-native/blob/main/spec/anas/ANAS.md#163-mandatory-instructions-for-developers-and-coding-agents).

- Before editing, find the user entry point and the component that owns the data (ANAS-02, ANAS-04).
- Prove the effect through the running application (ANAS-16, ANAS-19).
- Report changes, evidence, failures and gaps (ANAS-18, ANAS-20).

### CONTRIBUTING.md

Follow ANAS §16.3. Apply the checklist in §16.2 during review and CI. If you use an alternative to a recommendation, explain why and show how it provides equivalent protection.

### Pull request

- [ ] Complete §16.2. List changed paths, rule IDs, owner, routes and exclusions.
- [ ] Attach commands, working and defective runs, controls, raw evidence and remaining gaps.

### Feature design

- What does the user want to accomplish? Who can do it, and in which modes?
- What changes, who owns the data and when does the change take effect?
- What happens on failure? How can another consumer confirm the result?
- Which rules apply?

### Operation inventory

| Build and entry point | Effect and variants | AXP route and grant | Exposure decision and reason | Owner, test and gaps |
| --- | --- | --- | --- | --- |
| | | | | |

### Evidence collection

- **Setup** — build, configuration, seed, actor and targets
- **Result** — expected outcome, actual outcome and unaffected controls
- **Negative case** — denied action, side effects and cleanup
- **Records** — artifact, manifest, evidence class, assurance and verdict

### Release acceptance

- [ ] Record scope, conformance and CI results.
- [ ] Count tested, failed, skipped and untested cases against the full inventory.
- [ ] Review parity, recovery and open tickets.
- [ ] Record the release decision separately from certification tier and trust status.

### Repairing an existing application

- [ ] Capture the failing workflow and identify the real owner of the data.
- [ ] Back up user data, rehearse the repair on a copy and test rollback.
- [ ] Get approval before destructive cleanup.
- [ ] Repeat the failing case and attach observations from the repaired build.

## Worked paths

- **Desktop mixer.** Set channel A gain on a known tone. Sample exported amplitude at two gains while channel B remains fixed. Detach and reattach during playback. A slider moving while the amplitude stays constant fails ANAS-19.02. Bind the control to the audio engine.
- **Browser.** Follow [§13](ANAS.md#13-worked-example-for-a-browser) from creation to live navigation and revoke the old handle on close (ANAS-08.07).
- **Editor.** Rename a symbol shared across two files with a same-spelling local in a third. Compile the result and inspect references. Reject a stale buffer without partial edits. Replace textual substitution with symbol resolution and retry (ANAS-07.03).
- **CAD.** Extrude a 2 × 3 sketch by 4 then 5. Expect volumes 24 then 30 within preset tolerance, preserving a second solid. Reopen after save. A changed feature label alone fails ANAS-16.05.
- **Database.** Grant read to a disposable role in one tenant. Query from a new session, deny the neighboring tenant and revoke. Inspect actual query access after revocation (ANAS-12.02).
- **Headless CLI.** Convert two seeded CSV files without a display. Parse outputs and compare record order. Interrupt replacement and verify the previous output is intact. Use atomic replacement if truncated (ANAS-09.03).
- **Backend.** Submit a job, lose the reply and replay its key. Check one worker receipt and one downstream effect. Change the payload with that key and require rejection. Persist the request binding if duplicate work appears (ANAS-07.04–05).

## Review lab: tracing one export from design to release

This example follows an application that exports selected rows to a document. Each row gives the review question, a discriminating experiment and the decision it supports. The examples use application concepts only. The private engineering checks stay outside the certification run.

| Chapter | Why the boundary matters | Experiment and repair | Evidence and related decision |
| --- | --- | --- | --- |
| ANAS-01 | “Exported” could mean accepted or usable | Stop the worker after submission. Separate job acceptance from a readable file. | Record the promised terminal condition for ANAS-14. |
| ANAS-02 | The retry menu appears only after failure | Force a failed export and trace retry outside the command registry. Include it as a distinct effect when it changes the destination. | Keep the menu-to-command diff. A registry dump misses bypasses. |
| ANAS-03 | A toolbar demo can hide missing options | Exercise the same selected columns, order and retry in each claimed mode. Qualify parity if one omits ordering. | Keep decoded results per combination. A tier cannot fill the missing cell. |
| ANAS-04 | A preview cache can outlive the real document | Close the document during export planning. Resolve the source through its owner and reject an invalid lifetime. | Inspect dependency edges and the stale-target trace under ANAS-08. |
| ANAS-05 | Packaging can drop the exporter | Install the candidate without development plugins, then call each listed format. Withdraw routes that cannot run. | Compare packaged discovery with successful independent opens for HI-6. |
| ANAS-06 | A client may confuse row indices with stable keys | Change sort order after discovery. Document how to obtain valid keys and reject unknown ones. | Preserve descriptions, invalid input diagnostics and actual exported rows. |
| ANAS-07 | A lost reply can cause a second publication | Interrupt the first reply after commit. Join the replay to the original receipt and reject a changed destination. | Count durable publications independently under ANAS-19. |
| ANAS-08 | A preview can show a previous selection | Change the selection from another session during rendering. Bind the completed view to the revision it consumed. | Retain both revisions and the observed convergence interval for HI-7. |
| ANAS-09 | A reconnect can reuse volatile references | Terminate the process during file replacement. Recover a complete prior or new document under the declared policy. | Compare reopened content with both known versions and test revoked access. |
| ANAS-10 | Attaching a window can rebuild a session and lose work | Attach during generation, detach and reattach. Keep the worker in the application lifecycle. | Compare job identity and pending selection across each handoff. |
| ANAS-11 | A fixed hit rectangle can select a hidden row | Change scale and scroll behind a modal. Recompute coordinates and block background input. | Keep measured bounds and activated identity, including a fixed control for HI-4. |
| ANAS-12 | A download link can outlive resource access | Revoke the principal after generation. Check retrieval and range requests again against current policy. | Preserve the denial and absence of protected bytes. |
| ANAS-13 | Consent to one recipient cannot authorize another | Change recipient while a person takes over. Invalidate the proposal and require a new decision. | Bind the proposal, presence timeline and actual deliveries. |
| ANAS-14 | A cancelled label can hide continued uploads | Pause a worker mid-write, request cancellation and observe the sink until quiescence. Report irreversible effects separately. | Capture worker stop and late-write counts. |
| ANAS-15 | Valid files can contain yesterday’s data | Choose distinct markers inside and outside the selection. Reopen output and verify both inclusion and exclusion. | Preserve decoded comparison plus delivery metadata. HI-5 alone tests transport. |
| ANAS-16 | Two agreeing readers can share the same defect | In engineering, suppress the real write and leave the result untouched. Replace a passing readback test with a consumer that needs the file. | Keep healthy and defective transcripts and the assertion that distinguishes them. |
| ANAS-17 | Prior knowledge can conceal an undiscoverable operation | Give a blind client the task without the tool name. Have a second authorized client reopen the result over AXP. | Retain separate sessions and raw scenario records for HI-8. |
| ANAS-18 | An older successful run can hide a newly broken format | Change a packaging feature. Reject the old evidence and re-exercise all affected formats. | Join run identities to release and retain blocked rows. |
| ANAS-19 | One golden output can satisfy a single fixture | Vary the selected range twice, replay the last request and inspect another document. Compare with fixture-owned expected rows. | Keep ordered observations, distinct file contents and replay counts. |
| ANAS-20 | A signed claim can still lack observations | Remove the worker transcript while retaining a claimed pass. Recompute eligibility from remaining records. | Record the evidence gap and flag actual contradictions separately. |
| ANAS-21 | Project setup can accidentally become its own verifier | Exercise a safe metadata read during conformance and separately try a conflicting applicant pin. Use independent pins. | Retain application dispatch and verifier decisions. Configuration alone earns no credit. |
