# Open questions: resolved

| Q | Decision | Record |
|---|---|---|
| Q1 Tokens, grants, initiator | RFC 8693 token exchange by a trusted host. Grant is the intersection of agent ceiling, initiator rights, task template and requested scope. Minutes-long tokens, audience = gateway. | ADR-0004 |
| Q2 SDK, tasks | v2 packages, exact pins, wrapped. Tasks extension not advertised. `airlock_action_status` is read-only, rate limited, scoped to tenant, agent and task. | ADR-0001 |
| Q3 Duplicates | Per-task dedupe by unique index. Repeats via `airlock_request_repeat`, always approved. Cross-task writes on one resource need approval. Failed retries only when non-execution is confirmed. `unknown` blocks. | ADR-0005 |
| Q4 Approval binding | Any policy change invalidates open approvals. Hash adds `initiator_id` and `task_id` (invariant 7 amended with owner approval). No self-approval, role required. | ADR-0006 |
| Q5 Checkpoints, erasure | KMS non-exportable key, S3 Object Lock in a separate account. Salted per-record HMAC commitments, per-subject encrypted sidecar, no unkeyed hashes in the ledger. | ADR-0007 |

## Follow-ups from the second round (all decided, see the ADRs)

| Item | Decision | Record |
|---|---|---|
| State-machine edges | Kept. `partial` added. `failed → compensating` dropped. `failed` means proven non-execution. `unknown → failed` needs proof. `authorized → denied` releases the budget in the same transaction. Kill-switch check and dispatch claim are atomic. | state-machine.md, ADR-0002 |
| Signed-event initiators | Rights from template only. Event actor is data. Resources are server-side links. Money and email always need approval. Replays rejected. | ADR-0004 |
| Dedupe identity | Refund: payment id. Email: ticket and recipient. Field update: unresolved-only. Different args need approval and show the earlier action. No real write tool before this lands. | ADR-0005 |
| Sender constraint | None in v1. 5-minute cap, tokens out of logs and model context, risk recorded. | ADR-0004, T3 |
| Data subject | Server-resolved, one pseudonym per person, email only to the ticket customer, no key destruction with live actions. | ADR-0007 |

## Nothing remains open for Phase 1
Items I flagged as extensions to your instructions, so you can veto them:
- `partial` is a new state, and approval-floor reasons are stored in `actions.force_reason`.
- `succeeded` compensable actions inside their compensation window also block key destruction.
- Tokens older than 300 seconds (`exp - iat`) are rejected by the gateway even if an issuer signed them.