# ADR-0005: Deduplicate writes per task, repeats need approval

Status: accepted (owner decision, Q3)

## Decision
1. An identical write in the same task returns the original action and dispatches nothing. Enforced by the unique index `one_write_per_task` on `(tenant, task, tool_key, args_fingerprint, generation)`, not by application checks alone.
2. `args_fingerprint` is a keyed HMAC of the canonical arguments. It is not a plain hash, so it cannot be guessed from a database dump.
3. A deliberate repeat uses `airlock_request_repeat(action_id)`. Arguments are copied from the stored original. The repeat is a new action at `generation + 1`, linked by `repeat_of`, and always needs human approval. Policy can still deny it.
4. A write on a resource that another task already wrote to requires approval. Cumulative caps per payment across tasks use `resource` budget accounts.
5. A `failed` action can be retried only if non-execution is confirmed (`effect_absent = true`). `unknown` stays blocked.
6. The approval requirement in 3 and 4 is a **floor enforced in code**. A permissive tenant policy cannot lower it.

## Consequences
- Agent retries after dropped connections are safe by construction.
- Slightly varied arguments (different note text on the same refund) produce a different fingerprint. The cross-task rule and per-payment cap cover cross-task variants. Within one task, a varied duplicate is caught by the per-payment cap but not by dedupe. That is a **partial** guarantee. A later option is dedupe on the declared "identity fields" of each tool (for refunds: payment id and amount) instead of all arguments. I propose we do that from Phase 2, per tool, and I will raise it then.
- "Similar" is defined as: same tool family and same primary resource id. Amount is not part of similarity.
