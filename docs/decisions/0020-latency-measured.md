# ADR-0020: Added latency, measured
Status: accepted (Phase 5), batched appends added after a ruling. The 50 ms p99 target is **not met**.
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

## Ruling and follow-up: batched appends (option 1)
Ruled: batch the ledger writes. The intent still commits before dispatch, and the outcome after it.
Reads are not logged after the fact, and the chain is not split in v1.

**Built:**
- `appendEvent` buffers a transaction's events. Migration 007 adds `ledger_append_many`, which writes them
  in one call just before COMMIT. The head lock is held for that statement and the commit only. When a
  transaction touches several chains, they are written in tenant-id order, so two transactions cannot
  deadlock on heads.
- The buffer belongs to the transaction, not to the pooled connection. The first version keyed it by
  connection, so after a rollback the next transaction on that connection inherited the stale buffer
  and committed without its events. A test reuses a single connection to cover this.
- In the write path, the budget is now reserved last: insert, then mark dispatched, then reserve, then
  flush and commit. The facts snapshot goes in the insert instead of a separate UPDATE.
- **Overload is `busy`, not a decision.** It covers statement or lock timeout, serialization failure,
  deadlock, or the decision deadline passing inside the intent transaction. The transaction rolled back,
  so nothing was dispatched, reserved or recorded. A retry with the same arguments is therefore not a
  duplicate. The agent sees `decision: "busy", retryable: true, retry_after_ms`.
- **Measurement.** `airlock_ledger_lock_wait_seconds` is the time each call waited for the head lock,
  measured inside the database. `airlock_budget_seconds` is the time in the reserve and commit statements.

**Measured afterwards** (same laptop; the machine was slower that day than in the first measurement):

| | p50 | p99 |
|---|---|---|
| read, sequential, before batching, same day | 45–46 ms | 87–106 ms |
| read, sequential, after batching | 43.2–43.9 ms | 87–91 ms |
| refund, sequential, before batching, same day | 73–85 ms | 111–275 ms |
| refund, sequential, after batching | 68–71 ms | 107–112 ms |

Load runs used `pnpm load`, a fresh stack per level and one tenant. Every load agent shares **one agent
identity and one budget account**, which is a worst case for the budget row. Times are measured by the
gateway, in ms.

| Agents | Calls/s | read p50 / p99 | refund p50 / p99 | head-lock wait, refund p50 / p99 | head-lock wait, read p99 | budget time, refund p50 / p99 | busy | unrecorded outcomes |
|---|---|---|---|---|---|---|---|---|
| 1 | 14.7 | 28 / 75 | 43 / 354 | 0.1 / 3 | 0.7 | 4 / 17 | 0 | 0 |
| 5 | 41.9 | 57 / 165 | 89 / 224 | 8 / 92 | 103 | 8 / 75 | 0 | 0 |
| 10 | 41.9 | 123 / 370 | 260 / 678 | 43 / 182 | 274 | 97 / 480 | 0 | 0 |
| 20 | 43.7 | 142 / 649 | 914 / 3,247 | 47 / 286 | 480 | 704 / 3,032 | 2 | 4 |
| 40 | 43.6 | 424 / 1,222 | 1,385 / 3,556 | 49 / 374 | 798 | 912 / 2,919 | 13 | 13 |

Every unrecorded outcome stayed `dispatched` and was left for the reconciler. A4 now ends exactly at the
cap after retrying `busy`: 0 busy responses in 3 runs alone, and 2–5 in 3 full-suite runs. One run
right after a load sweep had 52; all of them were retried, and the cap was still exact.

**Where the time goes.** Saturation comes at about 42 calls/s, from 5 agents up.
- The head-lock wait is real but not dominant: refund p50 below 50 ms at every level.
- The gateway process was the limit. During a 10-agent run it used 111% CPU, Postgres about one core of
  twelve, and the mocks 68%. That is about 25 ms of gateway CPU per call.
- A CPU profile of the gateway puts most of that in I/O and protocol work: socket writes, the HTTP and
  MCP client for downstream calls, `pg` result parsing, Zod and GC. Cedar, the ledger code and the
  crypto are small by comparison. While the event loop is saturated, a transaction holding the head waits
  in the gateway's queue before it can send its next statement, which stretches the lock waits above.
- **Experiment, not committed:** three gateway processes sharing the port raised throughput to
  60–64 calls/s, 45% more. At that point refunds were bound by the one shared budget row: budget time
  p50 385 ms at 20 agents and 1,506 ms at 40, while the head-lock wait stayed at p50 21–30 ms.

**Result: the target is still missed.** Group commit (below) would remove most of the head-lock wait and
one commit per call. The measurements say it is not the first limit on this machine.

## Proposal: group commit (not built; needs a ruling)
Calls for the same tenant that reach the intent step at about the same time share one transaction.
Each call waits for that transaction's COMMIT before it dispatches, so write-ahead is unchanged.
- **Batching.** One batcher per tenant per gateway process. Each window collects up to N calls, for
  example 2 ms or 32 calls. Each call's statements run inside its own SAVEPOINT. A call that is denied
  (budget, dedupe, kill switch) rolls back to its savepoint without affecting the others. Then there is
  one `ledger_append_many` for every surviving call's events and one COMMIT, and every call in the batch
  is released together.
- **What it saves.** One head-lock acquisition and one commit (WAL flush) per batch instead of per call.
- **What it costs.**
  - Head-of-line delay of up to one window.
  - A failed COMMIT fails the whole batch. That is safe, since every call gets `busy` and nothing was
    dispatched, but the blast radius is larger.
  - Less isolation between calls in the same session.
- **The hard part.** Postgres advisory and row locks taken by the same session never block each other.
  Two calls in one batch with the same identity would both get the per-identity lock, so per-identity
  serialization would no longer hold inside a batch. The batcher would have to put calls with the same
  identity, resource or subject in different batches. The unique index `one_write_per_identity`
  remains the backstop. The budget check stays correct, because the reservations run one after another
  in the session.
- **Better first steps, in order:**
  1. Run several gateway processes; measured above at 45% more.
  2. Cut per-call I/O: keep downstream MCP sessions open, and merge the intent transaction's remaining
     statements.
  3. Load-test with a realistic agent and budget mix, and against the expected peak.
  4. Measure on Linux, next to Postgres as in production.
  5. Then decide on group commit, if the head-lock wait is the largest share.
