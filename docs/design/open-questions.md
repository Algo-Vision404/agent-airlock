# Open questions (need your answer before Phase 1)

Each has a recommended default so you can reply "go with defaults".

## Q1. How do agents get their Airlock token, and where do `grant`, `task` and `initiator` come from?
The brief says identity comes from verified credentials, never arguments. That requires someone to mint credentials that carry or point at a grant.
- **A.** Airlock runs a small token-exchange endpoint. A customer system (orchestrator, support platform) authenticates with its own credential and requests a short-lived agent token for `(agent, initiator, task, grant)`. The token carries `grant_id`. *Recommended.*
- **B.** Accept tokens from the customer's existing IdP and map claims to grants.
- **C.** Long-lived per-agent tokens with grants looked up by task header. Weakest, since the task id would be agent-supplied.

Default: A for v1, with the verifier behind an interface so B can be added.

## Q2. Is the v2 SDK acceptable, and do we skip the tasks extension?
See ADR-0001. The `@modelcontextprotocol/sdk` 1.32.2 on npm does not implement 2026-07-28. Only `@modelcontextprotocol/server` 2.5.0 appears to. Also, the spec moved long-running work into an optional tasks extension with `tasks/update` for client input. That is an input channel from the agent's client, so I would not use it for approvals. For the pending handle I would use a plain `airlock_action_status` tool.

Default: v2 packages pinned and wrapped. No tasks extension in v1.

## Q3. What happens when an agent calls the same write twice?
Retries after a dropped connection are normal for agents. Each call becomes a new action with a new idempotency key, so two identical refunds both run, bounded only by budget and the downstream's own checks.
- **A.** Deduplicate on `(tenant, agent, task, tool, canonical args)` within a window (say 10 minutes). The second call returns the first action's handle or result. Two intentional identical refunds in one task are blocked until the window passes or the args differ. *Recommended for money and email.*
- **B.** No dedupe. Simpler, but a real duplicate-refund risk.

Default: A for `irreversible` and `compensable` tools only.

## Q4. Approval binding details
- The hash includes `policy_version`, so **any** policy change invalidates every open approval and the requester must re-ask. That is safe but noisy if policies change often. Alternative: hash only the policy rules relevant to the tool. That adds complexity and a risk of mistakes.
- Hash covers the six fields you listed. It excludes `grant_id` and `initiator`. Should it include initiator, so an approval for one customer's agent cannot be used for another's, given identical args? Tenant and agent are already in it.
- May the initiating human also approve? Separation of duties says no.

Default: whole-policy-set version, add `initiator_id` to the hash (this extends your list, so I need a yes), and forbid approver == initiator unless a tenant setting allows it.

## Q5. Where do signed checkpoints go, and how do we handle erasure of personal data?
- **Checkpoint store.** Options: S3 with Object Lock (compliance mode), a Git repo with a separate write credential, an RFC 3161 timestamp authority, or customer-operated storage. For `docker compose` I will use a separate container and volume, which only demonstrates the mechanism. Which should be the first real target?
- **Erasure.** Redaction before hashing means the ledger cannot prove what personal data it held, and a right-to-erasure request must not break the chain. My plan: replace each `pii` field with a salted commitment in the ledger and keep plaintext and salt in an erasable sidecar table. Deleting the sidecar row breaks provability for that field only. Is that acceptable, or must the ledger hold no personal-data commitments at all?

Default: Object Lock as the production target, local volume for compose, salted commitments.

---

## Smaller assumptions I made (tell me if any are wrong)

- Node 24 (current LTS). pnpm is not installed on this machine. I will use `corepack` to pin it in Phase 1.
- Postgres 16, Cedar via `@cedar-policy/cedar-wasm` (npm shows 4.15.0 at time of writing, pinned exactly when installed).
- Connectors are in-process adapters, with an MCP-upstream adapter for third-party servers. Stripe, Zendesk and email are native adapters, so their definitions are versioned in our code. The mock downstream servers are MCP servers.
- Compensation never credits budgets automatically.
- Refunds default to `irreversible`. I will verify against the current Stripe docs in Phase 4 before declaring any refund path compensable.
