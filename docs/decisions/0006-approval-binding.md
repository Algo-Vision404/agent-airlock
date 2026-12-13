# ADR-0006: Approval binding and approver rules

Status: accepted (owner decisions, Q4). This amends invariant 7 with owner approval.

## Decision
**Binding.** An approval is bound to a keyed hash of `(tenant, agent, tool, tool definition version, canonical args, policy version, initiator_id, task_id)`. The two additions are `initiator_id` and `task_id`.

**Policy version.** `policy_version` is the hash of the tenant's active policy set and schema. Any change invalidates every open approval. The requester must ask again. Simple and conservative. It can be narrowed later, once there is a need.

**Approver.** Must be an active `approvers` row that holds the role the action requires and whose `(idp_issuer, idp_subject)` differs from the task initiator's. Approvers are not agents and live in a different table, behind a separate listener and token audience. No self-approval. There is no tenant setting to allow it.

**Single use and expiry.** Consumption is a conditional update in the dispatch-claim transaction. Expiry uses database time. The hash is recomputed at dispatch from live values, so a changed tool version, policy or arguments fails the match.

## Keyed, not plain
The brief said "a hash of" the tuple. A plain SHA-256 of low-entropy arguments can be reversed by guessing, so the hash is HMAC-SHA256 under a per-tenant binding key held in the KMS. It is stored on the approval row and **never written to the ledger** (ADR-0007). This keeps the property that matters (binds the action, tamper-evident) without leaking guessable data.

## Consequences
- Approvers on the display page see the exact normalized arguments from the server and the resolved resource facts. They do not see agent-written text unless it is labelled untrusted.
- Role requirements come from the tool definition (`approval_role`) in v1. Policy-driven roles are deferred.
