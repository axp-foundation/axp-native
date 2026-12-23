# How to test an operation

Choose the tests before you run the operation. Start with what the application promises to do. Apply every relevant row in the table, together with [ANAS-19](ANAS.md#anas-19) and the [effect tests](ANAS.md#anas-16).

**Example.** A service that exports a file in the background needs three checks. Did the job finish? Did the remote service perform the work? Does the file contain the requested data?

If the service also supports cancellation, replay or streaming, test those behaviours too. A successful denial shows that the guard worked. You still need to run an authorized case.

## What should change?

| Operation | How to test it |
| --- | --- |
| Read | Prepare two inputs with different known answers. Check both answers and confirm the read leaves the data unchanged. |
| Replace a value | Record the starting value A. Set it to B, then C. Set it to C again and verify that it stays there. |
| Add a new effect on every call | Check the existing result again or replay the same key. Then make a fresh call and verify that it adds exactly one effect. |
| Destroy or permanently change data | Use separate, equivalent disposable fixtures. Never risk customer data to prove an effect. |

Check the target and its neighbours at each step. Try an invalid target and verify rejection. A changed revision alone cannot prove that the requested change happened.

## What to observe and keep

The table describes test designs. Some require an independent runner or a separate observer. If you cannot observe the result, leave the claim unverified.

| Class | Setup and input changes | Expected result | What should stay stable | What else to check | Failure signal | Recovery | Additional evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Read-only query | Seed two totals, change one externally | Both answers follow source | Repeat fixed query without writes | Other total | Constant answer or read side effect | Restore fixture | Source values and read snapshots |
| Replacement | Seed red, set blue then green | Blue then green in consumer | Set green again | Neighbor color | Revision alone changes | Restore red | Values and revisions |
| Toggle | Off, two fresh inversions | On then off | Read off again or replay second key | Adjacent switch | Second call ignored | Reset baseline | Ordered transitions and keys |
| Create | Empty scoped collection, names X then Y | Two distinct usable objects | Replay Y with same key | Separate collection | Duplicate or unusable ID | Remove owned objects | Creation receipts and successful opens |
| Delete | Seed X and Y, delete in order | Only Y then neither | Retry absent Y per contract | Protected Z | Stale handle reaches Z | Restore isolated snapshot | Membership and failed opens |
| Append-only | Known prefix, append distinct records | Ordered suffix X then XY | Reread fixed offsets | Prior prefix | Duplicate or reordered record | Dispose namespace | Offsets and payloads |
| Idempotent replay | Fresh key then new key and input | Exactly one commit per identity | Replay second key after lost reply | Requests under other keys | Duplicate write or conflicting request accepted | Reconcile receipts | Keys, request identities and effect counts |
| Bulk mutation | Disjoint sets with sentinel, vary selections | Exact selected changes per step | Reapply final desired values | Sentinel and omitted members | Partial success hidden | Compensate committed subset | Per-item outcomes |
| Transaction | Two balances, vary transfer amount | Expected atomic pairs | Abort third transfer | Sum and unrelated accounts | Reader sees half a transfer | Roll back test database | Reader snapshots and commit log |
| Asynchronous | Empty queue, vary payload and duration | Two independently consumed outputs | Poll terminal job | Unrelated job | Acceptance counted as completion | Drain or cancel | Timed lifecycle and output |
| Cancellation | Two active workers, vary stop point | Each stops at allowed boundary | Cancel stopped job | Concurrent control worker | Late effects after confirmed stop | Quarantine partial output | Worker activity and any late writes |
| Streaming | Known cursor, emit differing chunks | Ordered prefix then extension | Resume at tail without duplicates | Other stream | Silent replay gap | Rebuild from checkpoint | Sequence and content trace |
| Artifact | Distinct source markers, vary region | Decoded content follows both requests | Reopen pinned artifact | Excluded region | Valid stale bytes | Expire test grants | Digests and decoded markers |
| Irreversible | Authorized test destination, two recipients | One receipt for each intended effect | Reconcile without resending | Third recipient | Ambiguous repeat | Stop on uncertainty and retain receipts | Independent sink ledger |
| Human approval | Two pending proposals, vary amount | Each approved effect matches its proposal | Reused decision rejected | Unapproved proposal | Changed terms accepted | Revoke pending proposals | Decision binding and effect trace |
| Permission denial | Seed protected facts, vary roles and routes | Both forbidden attempts denied, authorized counterpart works on copy | Repeated denial leaves state fixed | Jobs and exports | Deferred side effect | Revoke test credentials | Grant snapshots and downstream absence |
| Non-deterministic | Predeclare sample size, tolerance and disjoint input constraints | Results satisfy each conditional distribution or invariant | Reread recorded realization | Other population | Constant output or tolerance set after the run | Reset fixture and retain outliers | Raw samples and prespecified test |
| External service | Isolated provider account, vary request and interrupt response | Independent provider receipts for each effect | Reconcile last receipt | Other account | Local success without provider effect | Compensate once confirmed | Provider identity and reconciliation log |

## Why the third step matters

Suppose a switch starts off. Toggle it twice. The sequence is **off → on → off**. If you only check the final value, a broken switch that never moved would pass.

Record the intermediate state. To check stability, read the switch again. A third fresh toggle should turn it on, while a repeated “set to off” request should leave it off.
