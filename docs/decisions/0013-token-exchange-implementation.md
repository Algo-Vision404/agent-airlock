# ADR-0013: Token exchange implementation choices

Status: accepted (Phase 2). Implements ADR-0004.

## Decision
- **Separate process and role.** `src/sts-main.ts` listens on its own port and connects as `airlock_sts`. That role can read hosts, agents, IdPs and templates, and can insert tasks, grants and replay records. It cannot update grants, agents or templates, and cannot read actions (tested).
- **Three proofs, three keys.** The host authenticates with `private_key_jwt` (RFC 7523), with `iss = host:<tenant>/<host>`. The agent workload proves itself with `actor_token`, a JWT signed by the key registered in `agents.workload_identity`. The initiator is the `subject_token`, an IdP JWT verified against the tenant's registered issuer, audience and JWKS. Assertions may name the issuer or the token endpoint URL as audience (RFC 7523 §3). Host and actor assertions are single-use: their `jti` is burned in `sts_replay`.
- **Intersection, refused rather than trimmed.** Tools are `ceiling ∩ initiator rights ∩ template` and must contain every requested tool, otherwise `invalid_scope`. Limits are the minimum across operands. A key missing from any operand is absent, which the gateway treats as zero. Initiator rights are the union over the initiator's roles as the template maps them.
- **Idempotent per task.** `(tenant, host, airlock_task_ref)` identifies a task. A repeat exchange returns the same task and grant, refuses a wider scope, and refuses a different initiator, agent or template.
- **Lifetimes.** The grant expires at the earliest of the template maximum and the IdP token's `exp`. The issued token lives at most 300 s and never outlives its grant.
- **Pseudonyms.** The initiator is `initiator_<hmac>` in the token, the task, the grant and the ledger. The raw IdP issuer and subject are kept only in `tasks.initiator_issuer` and `tasks.initiator_subject`, for the approver-is-not-initiator check in Phase 3.
- **Non-standard parameters.** `airlock_template` and `airlock_task_ref` are form parameters. RFC 8693 allows extension parameters.

## Not built (stated plainly)
- **Signed system events as initiators** (ticketing webhooks, ADR-0004 "event-initiated tasks"). Requests with any other `subject_token_type` are refused with `invalid_request`.
- **Per-token narrowing.** A re-exchange that asks for fewer tools still gets a token for the whole grant. The grant, not the token, is what the gateway enforces.
- **Resource scope intersection.** `resource_scope` is stored as `{}`. Tenant scoping is enforced by the gateway's ownership check. Narrower scopes, such as "only tickets assigned to the initiator", are not implemented.
- **KMS-held signing key.** The dev token service reads its private key from the environment and refuses to start with `AIRLOCK_ENV=production`.
