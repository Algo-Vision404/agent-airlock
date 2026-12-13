# ADR-0012: Shadow mode records would-be decisions for writes and never dispatches them

Status: accepted (Phase 2)

## Context
The brief asks for "shadow mode (log the would-be decision; non-production only)". Two readings exist:
1. *Monitor mode*: enforcement is off, calls go through, denials are only logged.
2. *Dry run*: the full decision runs and is recorded, nothing is dispatched.

Reading 1 turns the gateway into a logger in front of real money and email. Restricting it to non-production does not make it safe, because non-production systems often reach real sandboxes with real side effects.

## Decision
Reading 2, per tenant (`tenants.mode = 'shadow'`):
- Writes run the whole pipeline, including facts, code floors, Cedar, dedupe and approval floors. The would-be decision (`permit`, `deny` with its code, `approval_required` with the floor reason) and the amount are recorded as `action.shadow` in the ledger. The action row is `denied` with code `SHADOW`. **No budget is reserved and nothing is dispatched.** The agent gets `decision: "shadow"`.
- Reads are enforced and served as normal. A read has no side effect, and an agent in shadow mode still needs data to reach its next decision.
- `setTenantMode(..., 'shadow')` is refused when the gateway environment is `production`. The gateway also refuses to start in production for now (no KMS-backed key service yet).

## Consequences
- Operators can trial a policy or a new agent against live data and see what it would have done, with no side effects.
- Shadow actions never hold dedupe slots, so the same refund in shadow mode is evaluated every time.
- Budget headroom is not simulated. A shadow `permit` might have been `BUDGET_EXCEEDED` in enforce mode. That is a stated limit, not a guarantee.
