# ADR-0002: `dispatched` means "intent committed", not "call made"

Status: proposed

## Context
Invariant 4 requires the intent and decision to be committed before the downstream call. A crash can happen between that commit and the call, or between the call and the outcome commit. From the database those two cases look identical.

## Decision
`dispatched` is set in a transaction that also appends `action.intent` and carries the idempotency key. The call happens only after that commit returns. Recovery treats every `dispatched` row without an outcome older than a threshold as `unknown`, then reconciles. It never assumes the call did or did not happen.

## Reconciliation order
1. Read downstream state using the idempotency key or the resource id. If the effect is present, `succeeded`. If it is provably absent and the connector declares `by_key` or `read_to_verify`, retry with the same key.
2. If the connector is `none` and state cannot be read, stay `unknown`, keep the reservation, set `needs_human`.

## Consequences
- No duplicate side effect for connectors with idempotency or readable state.
- Some actions will be `unknown` for longer than anyone likes. That is the honest outcome.
- The extra commit before dispatch adds latency (measured in Phase 5).
