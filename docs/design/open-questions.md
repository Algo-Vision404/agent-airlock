# Open questions: resolved

| Q | Decision | Record |
|---|---|---|
| Q1 Tokens, grants, initiator | RFC 8693 token exchange by a trusted host. Grant is the intersection of agent ceiling, initiator rights, task template and requested scope. Minutes-long tokens, audience = gateway. | ADR-0004 |
| Q2 SDK, tasks | v2 packages, exact pins, wrapped. Tasks extension not advertised. `airlock_action_status` is read-only, rate limited, scoped to tenant, agent and task. | ADR-0001 |
| Q3 Duplicates | Per-task dedupe by unique index. Repeats via `airlock_request_repeat`, always approved. Cross-task writes on one resource need approval. Failed retries only when non-execution is confirmed. `unknown` blocks. | ADR-0005 |
| Q4 Approval binding | Any policy change invalidates open approvals. Hash adds `initiator_id` and `task_id` (invariant 7 amended with owner approval). No self-approval, role required. | ADR-0006 |
| Q5 Checkpoints, erasure | KMS non-exportable key, S3 Object Lock in a separate account. Salted per-record HMAC commitments, per-subject encrypted sidecar, no unkeyed hashes in the ledger. | ADR-0007 |

## Still open (small, with defaults I will use unless you object)

1. **State-machine edges** from Phase 0 are not yet confirmed: `proposed → authorized`, `pending_approval → denied`, `authorized → denied`, `unknown → succeeded | failed`, `failed → compensating` (partial only). Default: keep them.
2. **Rights of a signed-event initiator.** A ticketing webhook event names a requester or assignee who may have no IdP identity. Default: the template maps `event_type → rights`, and such initiators can never be approvers.
3. **Dedupe identity fields.** ADR-0005 notes that dedupe on all arguments misses a varied duplicate within a task. Default: from Phase 2, each write tool declares identity fields (refund: payment id and amount), and dedupe uses those. The per-payment cap covers the gap until then.
4. **Sender-constrained tokens** (DPoP or mTLS bound to the agent key). Default: not in v1. Audience binding only.
5. **Primary subject for encryption.** Each tool declares which resource binding names the data subject whose key encrypts stored args. Default: refunds and tickets use the customer, email uses the recipient.
