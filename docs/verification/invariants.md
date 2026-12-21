# Broker invariants

Run the symbolic checks with

```sh
uv run --no-project --with 'z3-solver==4.15.4.0' python docs/verification/check_invariants.py
```

## Access Requests and Grant accounting

The model in [check_invariants.py](check_invariants.py) projects each committed transaction onto an Access Request status, a shared Grant's use count, and the relevant Audit Event counts. Integers are unbounded. The proof checks the initial state and the inductive step for every transition. It also checks that expiry, revocation, wrong Agent ownership, an out-of-scope Secret Reference, a failed fetch, and a failed commit rule out consumption. The state includes a distinguished Access Request and accounts for other Access Requests that share the Grant as aggregate uses.

| Invariant | Implementation correspondence |
| --- | --- |
| An Access Request leaves Pending through one approval, denial, or expiry decision | SQLite guards each transition on Pending and checks the deadline. The Broker records its decision and any new Grant in the same transaction. |
| Successful use decrements remaining uses by exactly one, and remaining plus committed uses equals capacity | The SQL update subtracts one only with positive remaining uses and an active Grant and Agent. SQLite serializes writers. |
| A committed redemption changes one Access Request to Consumed and appends one `grant.redeemed` Audit Event | The Broker checks Access Request and Grant ownership before fetching. `finalizeRedemption` commits both updates and the Audit Event together, with SQL guards for expiry and revocation. A failed conditional update or insert causes rollback. |
| A failed Secret Provider fetch preserves the Grant's remaining uses for retry | Fetching runs before the transaction. The model tracks redemption events. Local Secret Provider failure events can still record the rejected attempt. |
| Completion can be recorded once by the owning Agent on an Approved or Consumed Access Request | `CASMarkAccessRequestCompleted` checks ownership, status, and the unset completion timestamp. `CompleteRequest` appends the completion event in that transaction. |

The model assumes transactional SQLite and uses the Broker clock reading taken for the operation. It treats command scope, ownership, and Secret Provider success as inputs checked by the implementation. The proofs concern the transition relation. The Go tests exercise the actual SQLite and Broker implementations on generated traces, including simultaneous transactions on two independent SQLite handles.

## Audit Event persistence

The audit chain appends sequence `n+1` using the hash at sequence `n`, or Genesis for an empty chain. The insert and its derived Secret Reference index rows commit together. Verification reads the ordered chain metadata, loads the Audit Events through Ent, and checks each payload against the stored hash. A later append leaves the previously captured prefix intact. By induction, each verified row matches the stored predecessor hash and the canonical hash of that row's payload. The Ent metadata type preserves JSON number tokens, including integers above 2⁵³.

The exact Secret Reference index has one row for each distinct pair of a reference and an Audit Event. Migration 5 derives the relation from the existing events. Insertion and reference updates maintain it with triggers, and SQLite's foreign key removes pairs when an event is deleted. Glob patterns continue to use doublestar. The generated parity test compares exact filters, duplicates, ordering, totals, and pagination with an independent in-memory matcher. Audit search totals and pages use separate statements.

## Counterexamples

| Assumption | Counterexample and disposition |
| --- | --- |
| Two distinct database paths always open distinct databases | The old DSN composed names as URI text. A literal `#` was interpreted as a fragment, and `:memory:` reused one named shared database. Raw paths are escaped and unnamed memory opens use private databases. |
| Audit metadata survives appending and reading without changing the hash | The JSON integer `9007199254740993` rounded to `9007199254740992` when read as a float. SQLite audit reads now preserve JSON number tokens. |
| An interpreter Lease derived from an approved command can match only the same argument list | Splitting one argument that contains a space into two arguments produced the same display string. The Broker compares the approved argument list when matching interpreter scopes derived from the source request, and checks it again during redemption of saved matches. A custom exact scope with the same text as the derived scope follows the same rule because old Grant rows carry only the scope string. |
| A completion event implies that a Grant was redeemed | An Approved Access Request may record completion while its Grant is unspent. The symbolic model and the generated Broker trace both witness this allowed transition. |
| A valid Audit Event chain proves the newest Audit Event is still present | A valid chain prefix still verifies if its tail is absent. Verification checks stored events and reports their head. Detecting a missing tail requires an independently known head. |
