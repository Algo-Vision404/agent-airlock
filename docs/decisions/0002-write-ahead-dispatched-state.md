# ADR-0002: `dispatched` means "intent committed", not "call made"

Status: proposed

## Context
Invariant 4 requires the intent and decision to be committed before the downstream call. A crash can happen between that commit and the call, or between the call and the outcome commit. From the database those two cases look identical.

## Decision
`dispatched` is set in a transaction that also appends `action.intent` and carries the idempotency key. The call happens only after that commit returns. Recovery treats every `dispatched` row without an outcome older than a threshold as `unknown`, then reconciles. It never assumes the call did or did not happen.

## Reconciliation order
1. Read downstream state using the idempotency key or the resource id. If the full effect is present, `succeeded`. If part of it is, `partial` with the applied effect recorded.
2. If the connector declares `idempotency_support = by_key`, retry with the same key. The downstream dedupes, so a late original and the retry cannot both apply.
3. `failed` requires **proof of non-execution** (state-machine.md): an explicit no-effect rejection for this key, a consistent key lookup after the in-flight horizon, or a fence that makes a late arrival harmless. "Nothing found while the request may still be in flight" is not proof, and the action stays `unknown`.
4. If none of this is possible, stay `unknown`, keep the reservation, set `needs_human`.

`failed` therefore always means nothing happened. Retries (ADR-0005) depend on that. `partial` is a separate state for proven partial effects, and it is the only non-success state that can lead to compensation.

## Consequences
- No duplicate side effect for connectors with idempotency or readable state.
- Some actions will be `unknown` for longer than anyone likes. That is the honest outcome.
- The extra commit before dispatch adds latency (measured in Phase 5).
