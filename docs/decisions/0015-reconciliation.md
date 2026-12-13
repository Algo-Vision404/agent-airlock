# ADR-0015: Reconciling unknown outcomes

Status: accepted (Phase 4). Implements invariant 9 and ADR-0002.

## Decision
The `Reconciler` runs in the gateway process (every 2 s) and handles two kinds of unresolved action.
- **Stuck `dispatched`.** An action is stuck when its intent committed more than `stuckAfterMs` ago and no outcome was written, for example because the process crashed or the outcome write failed. It becomes `unknown`. The threshold must exceed the dispatch timeout: production uses 2 × the timeout + 30 s.
- **`unknown`.** It is claimed with a lease (`next_reconcile_at` pushed out, with `FOR UPDATE SKIP LOCKED`), then resolved only by one of these, in order:
  1. **Same-key retry.** Used only while the tool's `key_retention_seconds` has not passed. The downstream dedupes, so a late original and the retry cannot both apply. A retry that never left the process (`before_send`) proves nothing about the original and is ignored.
  2. **Verifying read** (`contract.verify`). Refunds are looked up by idempotency key (`refund_lookup`, which at Stripe is a list by payment_intent matched on `metadata[airlock_action_id]`). Ticket updates read the ticket.
  3. **Proof of non-execution.** "Not found" counts only after `horizon_seconds` has passed, and only if the tool declares `key_lookup_after_horizon` or `fenced`. Before then a late arrival is still possible, so the action waits.
  4. Otherwise it backs off exponentially (capped at 5 minutes). After `maxAttempts` it sets `needs_human`, and the action **stays `unknown` with its budget reserved**.
- **The proof is recorded** in `actions.outcome_proof` and in the `action.reconciled` event. A trigger refuses `unknown → failed` without a proof, for every role.
- **Late answers.** If the original call returns after the reconciler marked it `unknown`, its answer is used as evidence (`outcome_proof = 'late_response'`). An action that is already resolved is left alone. Before this was fixed, a late answer would have appended a second outcome event and settled the budget twice.

## Why same-key retries stop at a window
Stripe (v1) keeps idempotency keys for at least 24 hours and then forgets them. After that, the same key creates a new refund. The connector test shows this against the mock. So refunds declare `key_retention_seconds = 82 800` (23 h). After that window the reconciler only reads.

## Consequences
- Crash between dispatch and outcome (A5): recovered with one side effect, tested with a real SIGKILL of a child gateway process in two cases. In the first the refund executed and the outcome was lost. In the second the intent committed and nothing was sent.
- A downstream with neither idempotency nor readable state cannot be reconciled. Its unknowns go to a human. No current tool is like that.
- Retries are not blind, but they do happen. A same-key retry within the window sends the request again; that is safe only because the downstream dedupes on the key.
