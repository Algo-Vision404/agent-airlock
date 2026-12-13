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
- `sub` = initiator pseudonymous id. `act.sub` = agent id (RFC 8693 actor claim). `aud` = gateway. Short `exp` (minutes). `jti`. `tenant`, `task`, `grant` ids.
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
- Not decided: sender-constraining issued tokens to the agent key (DPoP or mTLS). Audience binding is required. Sender-constraint is a candidate hardening step. Flagged, not assumed.
- Task creation is idempotent on `(host, external_ref)`.
