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
    dispatched --> unknown
    unknown --> succeeded
    unknown --> failed
    succeeded --> compensating
    failed --> compensating
    compensating --> compensated
    compensating --> compensation_failed
    denied --> [*]
    rejected --> [*]
    expired --> [*]
    succeeded --> [*]
    failed --> [*]
    compensated --> [*]
    compensation_failed --> [*]
```

## Meaning of each state

| State | Meaning |
|---|---|
| `proposed` | Request authenticated and validated. Decision not yet made. Exists only inside one request, then moves on. |
| `denied` | Refused. Carries a stable `deny_code`. Terminal. Also reached when a re-check before dispatch fails, or when the kill switch fires. |
| `pending_approval` | Policy said `approval_required`. Budget is reserved. A bound approval request is open. |
| `rejected` | An approver said no. Terminal. |
| `expired` | Approval or authorization TTL passed before dispatch. Terminal. |
| `authorized` | Permitted (by policy or by a consumed approval). Not yet dispatched. |
| `dispatched` | **The intent is durably committed.** The downstream call may or may not have happened. This is the write-ahead state. |
| `succeeded` | Outcome recorded as success. Budget committed. |
| `failed` | Outcome recorded as definite failure. Budget released, or committed for the known partial effect. |
| `unknown` | Timeout or crash after dispatch, or an ambiguous response. Budget stays reserved. Needs reconciliation. |
| `compensating` | A compensation action has been created and is in flight. |
| `compensated` | The compensation action succeeded. Residual effects still apply and are recorded. |
| `compensation_failed` | Compensation could not run or failed. A human owns it. |

## Transition table

Every transition is one database transaction that also appends a ledger event. A database trigger rejects any transition not listed here.

| From → To | Guard | Ledger event | Budget effect |
|---|---|---|---|
| ∅ → `proposed` | Token valid, tool resolved, args valid | `action.proposed` | none |
| `proposed` → `denied` | Any pipeline step denies, or error or timeout | `action.denied` (code) | release if reserved |
| `proposed` → `pending_approval` | Policy `approval_required`, reservation succeeded | `action.decided`, `approval.requested` | reserve |
| `proposed` → `authorized` | Policy `permit`, reservation succeeded (or read tool with no budget) | `action.decided` | reserve |
| `pending_approval` → `authorized` | Approval consumed: hash matches (includes initiator and task), unexpired, unused, approver is active, holds the required role, is not the agent and is not the initiator | `approval.consumed`, `action.authorized` | none |
| `pending_approval` → `rejected` | Approver rejects | `approval.rejected` | release |
| `pending_approval` → `expired` | `approvals.expires_at <= now()` | `approval.expired` | release |
| `pending_approval` → `denied` | Kill switch, policy or tool quarantine at check time | `action.denied` | release |
| `authorized` → `dispatched` | Dispatch claim: agent/tenant active, policy re-evaluated and still permits, tool version still accepted, resource facts re-read and still permit, budget reservation still held, lease taken | `action.intent` (carries idempotency key) | none |
| `authorized` → `expired` | `authorized_until <= now()` | `action.expired` | release |
| `authorized` → `denied` | Any re-check fails or kill switch | `action.denied` | release |
| `dispatched` → `succeeded` | Downstream confirms | `action.outcome` | commit |
| `dispatched` → `failed` | Downstream definitively rejects. `effect_absent` is set only if non-execution is confirmed. | `action.outcome` | release if `effect_absent`. Otherwise keep reserved and set `needs_human`. |
| `dispatched` → `unknown` | Timeout after send, connection reset after send, crash recovery finds no outcome, or ambiguous response | `action.unknown` | keep reserved |
| `unknown` → `succeeded` | Reconciliation read proves the effect, or same-key retry returns success | `action.reconciled` | commit |
| `unknown` → `failed` | Reconciliation read proves no effect (`effect_absent = true`), or same-key retry returns definite failure | `action.reconciled` | release |
| `succeeded` or `failed` → `compensating` | Tool is `compensable`, inside its time window, preconditions read live. For `failed`, only when `partial_effects = true`. | `compensation.started` | none |
| `compensating` → `compensated` | Child compensation action reached `succeeded` | `compensation.completed` (with residual effects) | none |
| `compensating` → `compensation_failed` | Preconditions failed, child failed, or window passed | `compensation.failed` | none |

`unknown` has no timeout transition. It leaves only by reconciliation. It is flagged `needs_human` after a configurable age, which is a column, not a state.

## Retry and duplicate rules (ADR-0005)

- A write in a task holds a unique slot `(tenant, task, tool, keyed args fingerprint, generation)` while its action is in any state except `denied`, `rejected`, `expired`, or `failed` with `effect_absent = true`.
- An identical call in the same task returns the original action's handle or result and dispatches nothing. That includes `unknown`.
- `effect_absent` becomes true only when non-execution is confirmed: the downstream rejected the request before any effect (for example a validation error with a documented no-side-effect guarantee), or reconciliation read proves the effect is absent. A timeout never sets it.
- After `effect_absent`, an identical call is a new action with a new id and new idempotency key.
- A deliberate repeat of a `succeeded` action goes through `airlock_request_repeat(action_id)`. The gateway copies the args from the stored original, never from the agent, creates a new action at `generation + 1` with `repeat_of` set, and **always** requires human approval. Policy may still deny it.
- A call that touches a resource already touched by a write action from a different task needs approval. Cumulative caps per payment apply across tasks through `resource` budget accounts.
- Dedupe and the repeat floor apply to write tools. Read tools are never deduplicated.

## Rules

1. **`dispatched` is written before the call, in a transaction that commits first.** If the commit fails, no call is made.
2. **The idempotency key is `action_id`.** It never changes across retries of the same action. A compensation has its own action id and key.
3. **Claiming is a compare-and-set.** `UPDATE actions SET state='dispatched', version=version+1 WHERE id=$1 AND state='authorized' AND version=$2`. Zero rows updated means someone else holds it, and we do nothing.
4. **Retries only happen from `unknown`**, only with the same key, and only if the tool's recovery spec says the connector is `idempotent_by_key`. Otherwise the only way out is reading downstream state. If neither is possible the action stays `unknown`.
5. **Terminal states never reopen.** A human retrying a failed compensation creates a new compensation action.
6. **Read tools** follow the same states but skip the budget and approval branches. They still write intent and outcome.

## Differences from the brief

The brief lists the main path plus `expired` and `rejected`. This design adds these edges, which need your confirmation:

- `proposed → authorized` (a permit with no approval).
- `pending_approval → denied` and `authorized → denied` (re-check failure and kill switch). The alternative is a new `cancelled` state. I chose `denied` with a distinct code to keep your state list unchanged.
- `unknown → succeeded | failed` (reconciliation).
- `failed → compensating` for partial failures only.
