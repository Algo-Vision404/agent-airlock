# Request pipeline

Fixed order. Each step may only deny, never skip.

```
authenticate → resolve tool (pinned) → validate args → load resource facts → policy
  → reserve budget → approval gate → write intent → dispatch (idempotency key) → record outcome → commit/release
```

## Steps

| # | Step | Reads | Writes | On failure |
|---|---|---|---|---|
| 1 | Validate transport | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, body `_meta` | none | 400 `HeaderMismatch` / `UnsupportedProtocolVersion` |
| 2 | Authenticate | Bearer token (signature, `aud`, `exp`), `agents` row | none | 401 |
| 3 | Resolve tool | `tool_definitions` accepted version for the tool name. Quarantined or unknown means deny. | none | `TOOL_UNKNOWN`, `TOOL_QUARANTINED` |
| 4 | Validate args | Zod strict schema of the pinned version. Produces the canonical (JCS) normalized args. | none | `ARGS_INVALID` |
| 5 | Load resource facts | Server-side lookups declared by the tool's `resource_bindings`, using per-tenant downstream credentials | none | `RESOURCE_UNAVAILABLE` (uniform for not-found and not-yours) |
| 6 | Policy | Cedar, active policy set for the tenant. Evaluated for two actions (see ADR-0003). | none | `POLICY_DENIED`, `POLICY_ERROR` |
| 7 | Reserve budget | `budget_accounts` rows `FOR UPDATE` in id order. Agent and tenant status read in the same transaction. | `budget_reservations`, `actions`, ledger `action.decided` | `BUDGET_EXCEEDED`, `AGENT_DISABLED` |
| 8 | Approval gate | If `approval_required`: create approval bound to the hash, return the pending handle | `approvals`, ledger `approval.requested` | n/a |
| 9 | Write intent | Dispatch claim (see state machine). Re-checks happen here. | `actions.state=dispatched`, ledger `action.intent` | `LEDGER_UNAVAILABLE`, or any re-check code |
| 10 | Dispatch | Connector call with the idempotency key and gateway credentials | none | timeout after send means `unknown` |
| 11 | Record outcome | | `actions.state`, ledger `action.outcome` | retried by the recovery worker |
| 12 | Settle budget | | reservation `committed` or `released` | same transaction as 11 |

Steps 7 to 8 for a permit, and steps 9 for a permit without approval, can share one transaction (reserve, decide, authorize, claim). That saves a commit and does not change the ordering guarantee, because nothing is dispatched until the commit returns.

## Approval handling

`approval_required` returns at once with a pending handle. The tool result for the agent is an ordinary `complete` result:

```
{ decision: "approval_required", pending_action_id: "act_…", status_tool: "airlock_action_status", expires_at: … }
```

The agent polls `airlock_action_status` (a gateway tool, read class, scoped to the caller's own agent and tenant). The gateway never returns `resultType: "input_required"` for approval and never calls elicitation, since the agent's client could answer those.

After approval, a dispatcher job claims the action. It re-runs steps 3, 5, 6, 7 (reservation still valid) and recomputes the approval hash. Any mismatch means `denied` with `APPROVAL_STALE`.

## Fail-closed matrix

| Failure | Result | Downstream called? |
|---|---|---|
| Unknown tool, quarantined tool | deny | no |
| Token invalid, agent killed | deny | no |
| Args fail schema or contain unknown keys | deny | no |
| Resource lookup fails or times out | deny | no |
| Cedar error, bad policy, policy missing | deny | no |
| Decision-path deadline exceeded (before intent commit) | deny | no |
| Postgres unavailable at any step up to intent | deny | no |
| Intent commit fails | deny, no call | no |
| Timeout or crash **after** intent commit | `unknown` | maybe |
| Outcome commit fails after downstream success | action stays `dispatched`, recovery job moves it to `unknown` then reconciles | already yes |

## Latency budget (target p99 < 50 ms added, excluding downstream and human time)

To be measured in Phase 5, not assumed. The budget is spent as follows:

- Token verification with cached JWKS: sub-millisecond.
- Tool definition, grant, policy: in-process cache keyed by version, validated by one indexed read inside the reserve transaction. The kill-switch check is never served from cache.
- Cedar evaluation: in-process wasm call.
- Resource facts: a downstream read. **Counted as downstream time** and reported separately, but it is on the critical path, so we report both numbers.
- Postgres: two commits per call (reserve+decide, then intent), a third for outcome. Outcome is after dispatch, so it is not added latency to the downstream call. Commit latency depends on `synchronous_commit`. We keep it `on`. Weakening it would break write-ahead.

## MCP transport (2026-07-28)

- Stateless. No `initialize`, no `Mcp-Session-Id`. Every request carries `_meta` protocol version and client info.
- `server/discover` must be implemented.
- `tools/list` returns `ttlMs` and `cacheScope`. It is deterministic and shows only tools the grant allows. Listing is convenience and is never relied on for enforcement.
- Cross-call state (the pending handle) is a server-minted handle passed as a tool argument, matching the spec's guidance.
- The optional tasks extension (`io.modelcontextprotocol/tasks`) is not used in v1 (Q2).
