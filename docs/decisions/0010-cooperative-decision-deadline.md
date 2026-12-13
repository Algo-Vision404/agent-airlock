# ADR-0010: The decision deadline is checked inside the decision, last inside the intent transaction

Status: accepted (Phase 1)

## Context
The first version raced the decision against a timer. On timeout the agent got a denial while the decision kept running in the background, and could still commit a `dispatched` intent for a call that would never be made. The ledger would then claim an intent the agent was told was denied.

## Decision
`decide()` owns a `Deadline`. Each downstream wait gets the remaining time as its timeout. Database statements get it as `statement_timeout`. `deadline.check()` runs after each step and once more inside the intent transaction, just before `COMMIT`. A check that fails rolls the intent back. The caller always awaits the decision, so there is no background work after a denial.

## Consequences
- A timeout denial never leaves an orphan `authorized` or `dispatched` row (test: "rolls back the intent when the deadline passes during the decision").
- The real time to a denial can exceed the deadline by at most one statement timeout or one downstream timeout, both bounded by the remaining time.
- A commit that succeeds just as the deadline passes is a dispatch, not a denial. The check is before `COMMIT`, so the agent's answer and the ledger agree.
