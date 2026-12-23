# Who decides what?

ANAS is the current engineering draft. Use it to decide whether an application implements its promises. For a certification decision, use the Platinum standard and rubric.

| Decision | Authority | Boundary |
| --- | --- | --- |
| Wire syntax and lifecycle | [AXP 1.0.0](https://github.com/ml-rust/axp) | Native restrictions can exclude otherwise legal protocol options such as inline media. |
| Application correctness | [ANAS](ANAS.md) and its [atomic clauses](RULES.md) | Mandatory for engineering. A repository mandate alone proves no behavior. |
| Eligibility | [Platinum §§2, 7–8](../v1.0/PLATINUM.md) | Invariant failures and blocking tickets constrain tiers. |
| Formulas and thresholds | [Pinned rubric](../v1.0/rubric.json) | [Scoring](../scoring/SCORING.md) explains evidence and identifies draft models. |
| Exposure | [Coverage](../coverage/COVERAGE.md) | Optional structural measurement, independent of certification. |
| Trust and administration | [Governance](../GOVERNANCE.md) | Verifier trust, validity, correction, appeals and revocation. |
| Record format | [Audit schema](../schemas/audit-report.schema.json) and [profile](../schemas/profile.schema.json) | Structural validity alone cannot establish truth. |

## What happens when a rule fails?

Imagine a provider that keeps its own copy of a document and reports a successful save while the editor still shows the old text.

1. **Engineering review.** A second store that can report success independently violates [ANAS-04.03](RULES.md#anas-04.03). Block the save claim and route the write through the document owner.
2. **Runtime verification.** Reopen the document in a fresh authorized session. A mismatch is a failure. If no independent observation is available, record the result as unverified.
3. **Certification.** A demonstrated mismatch can fail HI-7 and block Platinum. Agreement between two sessions alone cannot prove how the application stores documents.

Certification requires neither repository access nor a Coverage report.

## Common questions

### Can several operations share a handler?

Yes. Platinum §2.2 requires a working handler for each advertised capability. That handler can dispatch several typed operations. Test each variant separately.

### Does a successful protocol run qualify the application?

Check whether the runner exercised an application tool. Under Platinum §2.1, a protocol-only run qualifies for at most `compatible`, even if the command exits successfully.

### Whose audit results count?

HI-8 and the rubric’s `self_audit` label refer to the audit workflow. The assessor recomputes results from raw observations. An applicant’s totals alone earn no credit.

### Which score determines the tier?

The rubric defines dimension rounding and tier thresholds. It leaves the total score equation unspecified.

The current verifier adds the applicable dimension scores, scales the sum to 100 and rounds halves up. The geometric model and reliability thresholds remain proposals. Refer disputed scores to governance before changing the calculation.

### Does the assessor need source code?

No. Engineers need to trace entry points and check who owns the data. They can use the optional Coverage analyzer to help. The assessor can check CI evidence without reading the application source.

### Can the checker open a returned file?

Yes. The checker can inspect bytes returned through AXP. Reading files directly from the target machine or injecting faults belongs in separate engineering tests.
