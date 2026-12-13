# ADR-0008: Runtime role writes the ledger and takes authority locks only through SECURITY DEFINER functions

Status: accepted (Phase 1)

## Context
The gateway runs as `airlock_app`. It must append ledger events and take `FOR SHARE` locks on tenant, agent, task and grant rows, so that the kill switch and the dispatch claim cannot interleave. Postgres requires `UPDATE` privilege for row locks, and direct `INSERT` on `ledger_events` would let a compromised gateway forge `seq`, `prev_hash` and `hash`.

## Decision
- `airlock_app` has `SELECT` only on `ledger_events` and `ledger_heads`. Its only write path is `ledger_append(tenant, action, type, payload)`, owned by the owner role, `SECURITY DEFINER`, with a pinned `search_path`. It takes the per-tenant head lock and computes sequence, timestamp and hash in SQL.
- `airlock_app` has no `UPDATE` on `tenants`, `agents`, `tasks` or `grants`. `authority_lock(tenant, agent, task, grant)` is `SECURITY DEFINER` and takes the share locks inside the caller's transaction.
- `airlock_app` may `UPDATE` only `actions(state, deny_code, needs_human)` and `tool_definitions(status)`. Triggers enforce the transition table, immutable identity columns, no deletes, and that only the owner role can activate a tool version.
- Triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on the ledger for every role, including the owner.

## Consequences
- A compromised gateway can append false events. It cannot edit, reorder or delete existing ones, and it cannot widen its own grants or accept a tool.
- A superuser can still disable triggers and rewrite the chain. Tests show the bare chain then verifies. A signed external checkpoint catches it (ADR-0007, built in Phase 5).
- The TypeScript verifier recomputes hashes independently of the SQL. A test asserts the SQL and TypeScript hash functions agree.
