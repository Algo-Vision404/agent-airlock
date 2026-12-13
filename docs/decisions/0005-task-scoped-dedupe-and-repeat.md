# ADR-0005: Deduplicate writes per task on identity fields

Status: accepted (owner decisions, Q3 and follow-up). This corrects the first version, which keyed on all arguments.

## Why not all arguments
A refund keyed on all arguments is bypassed by changing one cent. The thing that must not happen twice is "a refund against this payment", not "this exact payload".

## Decision

**Identity fields.** Every non-read tool declares `identity_fields` (JSON pointers into the validated args, or into server-resolved facts) and a `dedupe_mode`. A tool without both cannot be registered. `identity_key = HMAC(tenant identity key, JCS(identity values))`, kept in `actions`, never in the ledger.

| Tool class | Identity fields | `dedupe_mode` |
|---|---|---|
| Refund | `payment_id` | `effect`: slot held in every state except `denied`, `rejected`, `expired`, `failed` |
| Customer email | `ticket_id`, resolved recipient (pseudonymous customer id) | `effect` |
| Reversible field update (status, priority) | `ticket_id`, field name | `unresolved`: slot held only until `succeeded` |

`unknown`, `partial` and `compensating` always hold the slot.

**Rules, evaluated under the `action_identities` row lock so racing calls serialize:**
1. Same identity, **same arguments** (equal `args_fingerprint`): return the original action's handle or result. Dispatch nothing.
2. Same identity, **different arguments**, original `succeeded` (effect mode): create a new action at `generation + 1` with `force_reason = differs_from_earlier`. It always needs human approval, and the approver sees the earlier action (amount, time, outcome). A refund that differs by one cent takes this path.
3. Same identity, different arguments, original unresolved: deny with `ACTION_UNRESOLVED`. Nothing queues behind an unresolved action.
4. Reversible field updates: while one is unresolved, an identical call returns it. Once it is `succeeded` the slot is free, so open → pending → open runs the last step instead of being skipped. A different value while unresolved is denied with `ACTION_UNRESOLVED`.
5. `failed` may be retried as a new action with a new idempotency key. `failed` means proven non-execution (state machine), so this is safe. `unknown` and `partial` stay blocked.
6. `airlock_request_repeat(action_id)` copies arguments from the stored original (never from the agent), creates `generation + 1`, and always needs approval.
7. A write on a resource already written by another task needs approval (`force_reason = cross_task_resource`). Cumulative caps per payment apply across tasks through `resource` budget accounts.
8. Approval floors (3 and 7, repeat, differing arguments, event-initiated money and email) are enforced in code. Tenant policy can add approvals and deny, and cannot remove a floor.

**Hard gate.** The payment cap bounds loss and does not prevent duplicates. Therefore:
- the `tool_definitions` CHECK constraint rejects any write tool without identity fields, dedupe mode and a reconciliation spec;
- the unique index `one_write_per_identity` and the row-locked decision above are the first thing built in Phase 2, before budgets and before any connector that holds credentials;
- connector configuration refuses to load real credentials for a write tool unless its dedupe suite is green in CI;
- until then, write tools exist only as mocks.

## Consequences
- Agent retries after dropped connections are safe by construction.
- Under the email rule, a second email to the same customer on the same ticket within a task, with a different body, always needs approval. That is deliberate, and it will annoy support teams who send several follow-ups in one task. Tenants can raise it with the owner as a policy question later. It cannot become a silent permit.
- Identity fields for a new tool are a design decision at registration time, reviewed like a schema change.
- Remaining gap: an agent can bypass dedupe on a tool whose identity fields are chosen too narrowly. The per-payment cap and the cross-task approval remain the backstops. Each tool's identity fields get a test that tries to vary every other argument.
