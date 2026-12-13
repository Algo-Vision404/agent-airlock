# ADR-0016: Compensation as its own action; email through a held outbox

Status: accepted (Phase 4). Implements invariant 10.

## Compensation
- A compensable tool declares a recovery spec: the compensating tool, a typed argument mapping from the original's arguments, its before-snapshot (`before:`), its result (`result:`) and what was actually applied (`applied:`), live preconditions, a time window, and residual effects. The spec is checked with Zod when used.
- `Compensator.compensate(actionId, by)` is an **operator action** (`pnpm compensate <id> <name>`). Agents cannot reach it: there is no MCP tool.
  1. It moves the original to `compensating` and records who asked.
  2. It maps the arguments and validates them against the compensating tool's strict contract.
  3. It **reads live state** and checks the preconditions. For tickets the precondition is "unchanged since our write": the live `updated_at` must equal the one our write returned.
  4. If a precondition fails, it **stops and escalates**: `compensation_failed` with `needs_human`, and nothing is written downstream.
  5. Otherwise it creates a **child action** (`parent_action_id`) with its own idempotency key. The child goes through the same dispatch path and ledger, with a version fence from the live read.
  6. When the child succeeds, the original becomes `compensated`, and the residual effects are recorded in `compensation.completed`. If the child's outcome is unknown, the original stays `compensating` until the reconciler resolves the child.
- **Partial effects.** A connector that declares `reports_partial` reports a proven partial effect as a structured error with `applied`. That action becomes `partial` with `needs_human`. Its compensation reverts only the applied fields.
- **Refunds are irreversible**, so compensation is refused. "Undo" appears nowhere in code, API, ledger or UI.

## Email
- `email_send` has **no recipient argument**. The gateway reads the ticket and sends only to its requester (ADR-0007). A subject containing CR or LF is refused, so headers cannot be injected.
- "Dispatching" an email means queueing it in `email_outbox`. The message is encrypted under the recipient's subject key and held for `AIRLOCK_EMAIL_HOLD_SECONDS` (default 300). The action succeeds when it is queued.
- **During the hold** compensation cancels it (`held → cancelled`) and the action becomes `compensated`, with residual effect "none". **After sending** compensation fails (`already_sent`) and a human is told. Once sent, an email is irreversible.
- The `OutboxWorker` sends due messages only if the action is still `succeeded` (not compensating) and the agent and tenant are active. A killed agent's held mail stays held. A send that times out is `unknown` with `needs_human`. It is retried with the same Message-ID only if the relay declares it dedupes. Most SMTP providers do not, so a blind resend could deliver twice.

## Not built (stated plainly)
- **No real mail provider.** Development uses a relay that logs only the message id. In production the outbox worker is not started, so messages stay held. Which provider (SES, Postmark, SMTP) is an open question.
- **Compensation is not evaluated by Cedar**, and the operator is identified only by the name passed to the CLI. Access to the CLI is access to the gateway's database role and keys. Routing compensation requests through the approver service (authenticated, ledgered) is the better next step.
- **Compensation ignores the agent's kill switch on purpose.** It is cleanup requested by a human. It does respect a tenant halt.
