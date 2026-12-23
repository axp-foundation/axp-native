# ANAS revisions

| Engineering draft | Reference | What changed |
| --- | --- | --- |
| 0.3.0 | [Rulebook](RULES.md) | 161 child IDs, operation models, failure IDs and generated review instructions. |
| 0.2.0 | [Published predecessor](https://github.com/axp-foundation/axp-native/blob/300b91943297bb0dc100af85261f9eb4454e8236/spec/anas/ANAS.md) | Parent clauses including counterfactual verification and production evidence. |

The [unnumbered working draft](https://github.com/axp-foundation/axp-native/tree/f4f66f878679c3c8b108c7d81914e45b4d940a97/spec/anas) introduced the child IDs. All remain active. Keep existing parent references and add the applicable child IDs to new records. No ID was retired or reassigned.

For an upgrade, review the applicable operation models, repeat affected tests and retain the evidence with its original build and edition. Record retired IDs, reasons and replacements in [ids.json](ids.json). Never reuse retired IDs.

The report's optional `anas` field identifies the engineering reference. Its absence means unspecified. Protocol, certification, Coverage and report schema versions remain independent. Interpret historical reports with their pinned rubric. The previous rubric digest identifies the same scoring rules before the aggregate equation was made explicit.
