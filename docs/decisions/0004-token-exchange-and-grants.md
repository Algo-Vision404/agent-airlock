# ADR-0004: Token exchange (RFC 8693) mints task-scoped agent tokens and grants

Status: accepted (owner decision, Q1)

## Context
Identity, initiator, task and grant must come from verified credentials and never from agent arguments (invariant 5).

## Decision

**Parties**
- **Agent workload**: authenticates with its own asymmetric key or platform identity (JWK or SPIFFE-style). Registered in `agents.workload_identity`.
- **Host / orchestrator**: a trusted process that creates the task and calls the exchange endpoint. Registered in `hosts`, with the agents and templates it may use. The model never sees or chooses task id, initiator or scope.
- **Initiator**: the human or event the agent works for. Proven by one of:
  - an IdP-issued token (OIDC), verified against the tenant's configured issuer, or
  - a signed event from a `registered_systems` entry (for example the ticketing webhook), checked for signature, allowed event type and replay (`system_event_nonces`).

**Exchange request** (RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange`)
- Client authentication: the host.
- `actor_token`: the agent workload assertion.
- `subject_token`: the initiator proof (IdP token or signed event).
- `audience`: this gateway.
- Requested scope: tools and resource scope, plus the grant template id and the host's external task reference.

**Issued token**
- `sub` = initiator pseudonymous id. `act.sub` = agent id (RFC 8693 actor claim). `aud` = gateway. `exp - iat` is at most **300 seconds**, enforced by the gateway verifier regardless of what the issuer signed. `jti`. `tenant`, `task`, `grant` ids.
- Verified on every call. Gateway state (agent status, task status, grant revoked or expired) is also read on every call, so revoking takes effect before token expiry.

**Grant = intersection of four operands**, computed once at exchange and stored with its inputs for audit:
1. the agent's **ceiling**,
2. the **initiator's rights**, mapped from IdP roles or event type through the template,
3. the **task template** (admin-defined),
4. the **requested scope**.

For sets (tools, resource scopes) the result is the set intersection. For numeric limits it is the minimum. Expiry is the minimum of the template maximum, the initiator session where known, and the task. An empty intersection means the exchange is refused. A request for more than the intersection is refused, not trimmed silently, so the host learns of the mismatch.

## Consequences
- Initiator rights are evaluated at exchange time. If the initiator loses a role mid-task, the grant stays until revoked or expired (minutes). Revocation is an event that sets `grants.revoked_at`.
- The exchange endpoint and the signing key for issued tokens are among the most sensitive components. They live in a separate module with separate key material.
- **Partial guarantee: shared process.** If the host and agent run in one process, the agent code can in principle call the exchange itself or read the initiator proof. Initiator binding is then only as strong as that process boundary. The runbook and the docs for integrators must say so. The recommended deployment separates host and agent into different processes with different credentials.
- **No sender constraint in v1** (decided). A stolen token works against the gateway from anywhere until it expires, within its grant and budgets. Mitigations: 5-minute cap, the token is passed by the host into the MCP transport and never into prompts or tool arguments, the gateway never echoes it in results or errors, and logging redacts the `Authorization` header. A canary-token test checks logs and responses. Whether the model's context stays clean is up to the host and is **not** something the gateway can verify.
- Task creation is idempotent on `(host, external_ref)`.

## Event-initiated tasks (decided)
A signed event from a registered system (for example a ticketing webhook) can start a task. Anyone who can open a ticket may be able to trigger one, so these limits apply:

1. **Rights come from the template only.** The requester or assignee named in the event is recorded as data (`tasks.event_actor_pseudonym`) and grants nothing. It never selects a template or widens scope.
2. **Resources are limited to server-side links.** The gateway reads the ticket with its own credentials and writes `task_resource_links` (the ticket, its customer, the payments it references). The event-initiated grant's resource scope is exactly those links. Fields in the event body never name resources.
3. **Money and email always need approval** for event-initiated tasks (`force_reason = event_initiated`, a floor in code, based on the tool's `category`).
4. **Replays are rejected.** Event ids are inserted into `system_event_nonces` in the same transaction as task creation. A duplicate rejects the exchange. Events outside a freshness window are rejected on timestamp. A replay therefore cannot create a second task and escape per-task dedupe.
5. **Renewal does not need the event again.** A host holding an open event-initiated task can request a new token for that task id. The grant is unchanged, cannot widen, and ends at its original expiry.
6. **Rate limits** apply per registered system and per ticket requester, since opening a ticket is cheap for an attacker.
7. Event-initiated initiators can never be approvers.
