# ADR-0020: Added latency, measured
Status: accepted (Phase 5). The 50 ms p99 target is **not met**.
## Context
The brief asks for p99 added latency under 50 ms, measured rather than claimed. "Added" means the time the
gateway spends on a call, minus the time waiting on the downstream system.
## What was changed in Phase 5
- `BEGIN` and `SET LOCAL statement_timeout` go in one round trip.
- After a drift check that did not sync, the tool is not resolved again.
- The outcome update is one statement: state, proof, kept result, flags and reconcile schedule.
- The active policy row is read in parallel with the downstream facts read. It is still read fresh for every call.
- **Fix found on the way:** `SET LOCAL statement_timeout` could be set above the pool's client-side
  `query_timeout`. When it was, the client gave up first and left the statement running on the server.
  It is now capped at the pool ceiling (2 s), so the server cancels (57014) and releases locks.
## Measured
Windows laptop, Docker Desktop, Postgres in a container.

Sequential, one call at a time (`test/latency.test.ts`, run alone):

| | p50 | p99 |
|---|---|---|
| read (`ticket_get`), Phase 4 | 31 ms | 75 ms |
| read, Phase 5 | 26.6 ms | 69.1 ms |
| refund, Phase 4 | 46 ms | 136 ms |
| refund, Phase 5 | 43.1 ms | 91.0 ms |

During a full parallel test run the same test gives p99 83–162 ms for reads and 90–313 ms for refunds,
because the machine is shared with the other test files.

Under load (`pnpm load`, compose stack, one tenant), as measured by the gateway:

| Agents | Calls/s | read p50 / p99 | refund p50 / p99 |
|---|---|---|---|
| 5 | 57.8 | 53 / 150 ms | 80 / 172 ms |
| 20 | 53.8 | 119 / 538 ms | 1,019 / 3,438 ms |
## Why it is slow, and what would fix it
- **Round trips.** A write is about ten sequential round trips: authority locks, subject, dedupe locks,
  action insert, budget, ledger append, dispatch mark, commit, then the outcome transaction. Each costs
  2–5 ms here, and more under the Docker Desktop network.
- **One queue per tenant.** Throughput does not grow with concurrency. Every call, reads included,
  appends to its tenant's chain, so every call in a tenant queues on that tenant's `ledger_heads` row
  from its first append until commit. Refunds also queue on the shared budget row. At 20 agents,
  statements waited past the 2 s ceiling:
  - 30 refunds were denied before dispatch (fail closed);
  - 13 were sent, but their outcome write timed out. They stayed `dispatched` and the reconciler settled
    all 13 as `succeeded` by same-key retry, with no duplicate refund and exact budget accounting.
- **Options, not done:**
  1. Append all of a transaction's events in one statement just before commit. This shortens the time
     the head lock is held.
  2. Write a read's events asynchronously. This would break write-ahead for reads, so it needs a decision.
  3. Shard a tenant's chain, with several heads per tenant, each checkpointed.
  4. Run Postgres and the gateway on the same host or network as in production, then measure again.
     These numbers include Docker Desktop's network.

  Options 2 and 3 change an invariant or the ledger format, so they need a ruling first.
