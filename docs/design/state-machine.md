# Action state machine

An action is one attempt by an agent to call one tool. A compensation is a separate action whose `parent_action_id` points at the original.

```mermaid
stateDiagram-v2
    [*] --> proposed
    proposed --> denied
    proposed --> pending_approval
    proposed --> authorized
    pending_approval --> authorized
    pending_approval --> rejected
    pending_approval --> expired
    pending_approval --> denied
    authorized --> dispatched
    authorized --> expired
    authorized --> denied
    dispatched --> succeeded
    dispatched --> failed
    dispatched --> partial
    dispatched --> unknown
    unknown --> succeeded
    unknown --> failed
    unknown --> partial
    succeeded --> compensating
    partial --> compensating
    compensating --> compensated
    compensating --> compensation_failed
    denied --> [*]
    rejected --> [*]
    expired --> [*]
    succeeded --> [*]
    failed --> [*]
    partial --> [*]
    compensated --> [*]
    compensation_failed --> [*]
```

## Meaning of each state

| State | Meaning |
|---|---|
| `proposed` | Request authenticated and validated. Decision not yet made. Exists only inside one request, then moves on. |
| `denied` | Refused. Carries a stable `deny_code`. Terminal. Also reached when a re-check before dispatch fails, or when the kill switch fires. |
| `pending_approval` | Policy or a gateway floor said `approval_required`. Budget is reserved. A bound approval request is open. |
| `rejected` | An approver said no. Terminal. |
| `expired` | Approval or authorization TTL passed before dispatch. Terminal. |
| `authorized` | Permitted (by policy or by a consumed approval). Not yet dispatched. |
| `dispatched` | **The intent is durably committed.** The downstream call may or may not have happened. This is the write-ahead state. |
| `succeeded` | Outcome recorded as success. Budget committed. |
| `failed` | **Proven that nothing happened.** The downstream rejected the request before any effect, or reconciliation proved non-execution. Never used for "it errored, probably nothing happened". Budget released. Retry is allowed because of this guarantee. |
| `partial` | **Proven that some, not all, of the effect happened.** The recorded effect is described in the outcome event. Budget committed for the proven effect, remainder released. Not retried. Goes to compensation or a human. |
| `unknown` | Timeout, crash or ambiguous response after dispatch. We cannot say whether anything happened. Budget stays reserved. Needs reconciliation. |
| `compensating` | A compensation action has been created and is in flight. |
| `compensated` | The compensation action succeeded. Residual effects still apply and are recorded. |
| `compensation_failed` | Compensation could not run or failed. A human owns it. |

Anything ambiguous goes to `unknown`, never to `failed`.

## Transition table

Every transition is one database transaction that also appends a ledger event. A database trigger rejects any transition not listed here.

| From → To | Guard | Ledger event | Budget effect |
|---|---|---|---|
| ∅ → `proposed` | Token valid, tool resolved, args valid | `action.proposed` | none |
| `proposed` → `denied` | Any pipeline step denies, or error or timeout | `action.denied` (code) | release if reserved, in the same transaction |
| `proposed` → `pending_approval` | Approval required (policy or floor), reservation succeeded | `action.decided`, `approval.requested` | reserve |
| `proposed` → `authorized` | Policy `permit`, reservation succeeded (or read tool with no budget) | `action.decided` | reserve |
| `pending_approval` → `authorized` | Approval consumed: hash matches (includes initiator and task), unexpired, unused, approver is active, holds the required role, is not the agent and is not the initiator | `approval.consumed`, `action.authorized` | none |
| `pending_approval` → `rejected` | Approver rejects | `approval.rejected` | release |
| `pending_approval` → `expired` | `approvals.expires_at <= now()` | `approval.expired` | release |
| `pending_approval` → `denied` | Kill switch, policy, tool quarantine or approver-role change at check time | `action.denied` | release, same transaction |
| `authorized` → `dispatched` | Dispatch claim (see below): kill switch and status re-read under lock, policy re-evaluated and still permits, tool version still accepted, resource facts re-read and still permit, budget reservation still held, lease taken | `action.intent` (carries idempotency key) | none |
| `authorized` → `expired` | `authorized_until <= now()` | `action.expired` | release |
| `authorized` → `denied` | Any re-check fails, or kill switch | `action.denied` | **release, in the same transaction as the state change** |
| `dispatched` → `succeeded` | Downstream confirms | `action.outcome` | commit |
| `dispatched` → `failed` | Downstream rejected before any effect, with a documented no-side-effect guarantee for that error class (connector-declared) | `action.outcome` (with proof kind) | release |
| `dispatched` → `partial` | Downstream reports a partial effect, or the connector can state exactly which parts were applied | `action.outcome` (with applied effect) | commit proven amount, release remainder |
| `dispatched` → `unknown` | Timeout after send, connection reset after send, crash recovery finds no outcome, or any ambiguous response | `action.unknown` | keep reserved |
| `unknown` → `succeeded` | Reconciliation proves the full effect, or same-key retry returns success | `action.reconciled` | commit |
| `unknown` → `failed` | **Proof of non-execution** (see below) | `action.reconciled` (with proof) | release |
| `unknown` → `partial` | Reconciliation proves a partial effect | `action.reconciled` (with applied effect) | commit proven amount, release remainder |
| `succeeded` or `partial` → `compensating` | Tool is `compensable`, inside its time window, preconditions read live | `compensation.started` | none |
| `compensating` → `compensated` | Child compensation action reached `succeeded` | `compensation.completed` (with residual effects) | none |
| `compensating` → `compensation_failed` | Preconditions failed, child failed, or window passed | `compensation.failed` | none |

`failed → compensating` does not exist. `failed` means nothing happened, so there is nothing to compensate.

`unknown` has no timeout transition. It leaves only by reconciliation. It is flagged `needs_human` after a configurable age, which is a column, not a state. `partial` with a non-compensable tool stays `partial` and is flagged `needs_human`.

## Atomic dispatch claim

The kill switch check and the move to `dispatched` are one transaction with these steps, in this lock order (the same order everywhere, to avoid deadlocks): tenant, agent, grant, task, action, budget accounts by id.

1. `SELECT ... FROM tenants ... FOR SHARE`, then `agents ... FOR SHARE`, then the grant and task rows `FOR SHARE`. Any of these not `active`, revoked or expired means the claim turns into `authorized → denied` with release, in this same transaction.
2. `SELECT ... FROM actions WHERE id=$1 FOR UPDATE`, confirm `state='authorized'` and the version.
3. Re-evaluate policy and re-read facts. Facts are read before the transaction opens. If the facts read is older than a short bound, the claim aborts and retries. Policy is evaluated in-process against that read.
4. Consume the approval (conditional update), confirm the reservation is `reserved`.
5. Update the action to `dispatched`, append `action.intent`, commit.

The kill switch writes with `UPDATE agents SET status='killed'`, which needs `FOR UPDATE`-strength on the agent row. `FOR SHARE` and that update conflict. So either the claim commits first, which is the in-flight case documented in the threat model, or the kill commits first and the claim sees `killed` and denies. There is no interleaving where a claim succeeds on stale status. A separate sweeper also moves `pending_approval` and `authorized` actions of a killed agent to `denied` and releases their budget, so nothing sits in limbo.

## Proof of non-execution

`unknown → failed` needs proof that the call did not and cannot take effect. These are not proof:

- No record found while the request may still be in flight. A slow downstream can apply the call after our read.
- A timeout, a connection reset, or a 5xx without a documented no-side-effect guarantee.
- Our own log showing we did not get a response.

Each connector declares a `non_execution_proof` kind in its reconciliation spec. Accepted kinds:

| Kind | Proof |
|---|---|
| `explicit_rejection` | The downstream returned a rejection for this exact idempotency key whose error class is documented as having no effect. |
| `key_lookup_after_horizon` | A consistent read by idempotency key finds nothing, **and** the in-flight horizon has passed. The horizon is `last_send_time + request_timeout + downstream_max_processing + clock_skew_margin`. Only the connector can declare it. |
| `fenced` | The connector applies a fence that makes a late arrival harmless, for example an expected-version precondition on a ticket, plus a read showing the version unchanged. A late call then fails the precondition. |
| `none` | No proof is possible. The action stays `unknown` and goes to a human. |

The `action.reconciled` event records the proof kind, the read timestamp and the horizon used. If the horizon has not passed, reconciliation does nothing and tries again later.

## Retry and duplicate rules (ADR-0005)

- Dedupe identity is declared per tool as **identity fields**, not "all arguments". See ADR-0005 for the rules by tool class.
- A write holds its identity slot while `slot_held` is true. For money and email tools that is every state except `denied`, `rejected`, `expired` and `failed`. For reversible field updates it is only the unresolved states, before `succeeded`. `unknown`, `partial`, `compensating` always hold the slot.
- A call with the same identity and the **same arguments** returns the original action. Nothing is dispatched.
- A call with the same identity and **different arguments** is allowed only when the original is `succeeded`. It becomes a new action at `generation + 1`, always needs approval, and the approver sees the earlier action. If the original is unresolved (`pending_approval`, `authorized`, `dispatched`, `unknown`, `partial`, `compensating`), the call is denied with `ACTION_UNRESOLVED`.
- `failed` frees the slot. A retry is a new action with a new id and a new idempotency key. That is safe only because `failed` means proven non-execution.
- `airlock_request_repeat(action_id)` copies arguments from the stored original, never from the agent, creates `generation + 1`, and always requires approval.
- A write on a resource already written by another task needs approval. Per-payment budget accounts cap the cumulative total across tasks.
- Read tools are never deduplicated.

## Rules

1. **`dispatched` is written before the call, in a transaction that commits first.** If the commit fails, no call is made.
2. **The idempotency key is `action_id`.** It never changes across retries of the same action. A compensation has its own action id and key.
3. **Claiming is a compare-and-set** inside the atomic claim above. Zero rows updated means someone else holds it, and we do nothing.
4. **Same-key retries happen only from `unknown`**, and only if the connector declares `idempotency_support = by_key`. Otherwise the only way out is a proof of what happened. If none is possible the action stays `unknown`.
5. **Terminal states never reopen.** A human retrying a failed compensation creates a new compensation action.
6. **Read tools** follow the same states but skip the budget and approval branches. They still write intent and outcome.

## Edges added to the brief (all confirmed)

- `proposed → authorized`, a permit with no approval.
- `pending_approval → denied` and `authorized → denied`, with budget release in the same transaction.
- `unknown → succeeded | failed | partial`, `failed` only with proof.
- `dispatched → partial` and `partial → compensating`. `partial` is a new state. `failed → compensating` was dropped.
