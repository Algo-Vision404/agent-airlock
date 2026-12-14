# Agent Airlock runbook

For the people on call. Each section says what you see, what it means and what to do. Commands assume
the repository checkout with `.env` (dev) or the equivalent production secrets loaded. SQL is run as the
database owner unless it says otherwise.

What this runbook cannot do for you: it never offers "undo". A refund that went out stays out; a
compensation is a new action with its own outcome (ADR-0016).

## 1. Processes

| Process | Role | Listens | If it is down |
|---|---|---|---|
| gateway (`src/main.ts`) | `airlock_app` | 8080 MCP, 9464 metrics | Agents get connection errors. Nothing is executed. The reconciler (inside the gateway) pauses. |
| token service (`src/sts-main.ts`) | `airlock_sts` | 8081 | No new tokens. Tokens already issued work until they expire (5 minutes at most). |
| approver service (`src/approver-main.ts`) | `airlock_approver` | 8082 | Approvals wait and then expire (15 minutes). Timeline pages are unavailable. |
| checkpointer (`src/checkpointer-main.ts`) | `airlock_signer` | none | No new signed heads. Events after the last checkpoint are protected by the hash chain only (section 7). |
| Postgres | owner | 5432 | Every call is denied (`LEDGER_UNAVAILABLE`), no downstream call is made (A6). |

## 2. Metrics and alerts

Metrics are on a separate port (`AIRLOCK_METRICS_PORT`, default 9464, bound to `127.0.0.1` in compose).
They carry no tenant labels and no credentials, but they still show traffic volume: keep the port
internal. A gauge that could not be read shows `NaN`, never 0; alert on `NaN` too.

Suggested alerts. The thresholds are starting points, not measured from production.

| Alert | Expression | Why |
|---|---|---|
| Outcome unknown | `airlock_oldest_unknown_seconds > 900` | Money or a message may have moved and nobody knows. Budget stays held. Section 3. |
| Stuck dispatched | `airlock_stuck_dispatched > 0` for 5 min | The reconciler is not running, or a dispatch is hanging. |
| Needs a human | `airlock_needs_human > 0` | Section 3. |
| Checkpoints stopped | no `checkpoints_published` log line from the checkpointer for 5 min, or `checkpoint_error` lines (it has no metrics port) | Section 7. |
| Gauges unreadable | `airlock_unknown_actions` is `NaN` | Database access from the gateway is broken. |
| Busy | rate of `airlock_tool_calls_total{outcome="busy"}` | Overload: the intent transaction rolled back (lock or statement timeout, or the deadline passed while waiting). Nothing was sent or recorded; agents retry after `retry_after_ms`. Sustained busy means capacity (section 9). Check `airlock_ledger_lock_wait_seconds` and `airlock_budget_seconds`. |
| Denial spike | rate of `airlock_tool_calls_total{outcome="denied"}` by `code` | `LEDGER_UNAVAILABLE`: the database is unreachable or failing. `TOOL_UNVERIFIED`: a tool was quarantined (section 6). `AGENT_DISABLED`: someone pulled the kill switch. |
| Auth failures | rate of `airlock_auth_failures_total` | Token misuse or a broken issuer key. |
| Latency | `airlock_added_latency_seconds` p99 per tool | Gateway overhead with the downstream wait excluded. Section 9 has measured values. |

`airlock_added_latency_seconds_window_quantile` gives exact quantiles over the last samples in this
process; the histogram buckets are for aggregation across processes.

## 3. Things that need a human

Open the attention page on the approver service: `/attention` (sign in as an approver). Each row links to
`/actions/<id>`, which shows the action, its state, the proof that settled it, and every ledger event.
The same list from SQL: `SELECT * FROM attention_queue('<tenant>');`

| Reason | Meaning | What to do |
|---|---|---|
| `outcome unknown, budget held` | The request may have reached the downstream system and the reconciler could not prove what happened: no same-key retry left (Stripe keeps keys about 24 hours, we use 23), no verify read, or "not found" before the horizon. | Look in the downstream system (Stripe dashboard: search metadata `airlock_action_id`, or the refund list for the payment). Record what you find through the operator path below. Do **not** ask the agent to retry: dedupe blocks it while the action is `unknown`, and that is intended. |
| `partial effect` | The downstream call did part of the job (for example a multi-field update applied some fields). | Decide with the ticket owner. If it must be reverted, run a compensation (section 4). |
| `compensation failed` | A compensation ran and did not succeed. | The original effect is still in place. Fix the cause and run the compensation again, or handle it by hand in the downstream system. |
| `email unknown` / `email failed` | The outbox could not confirm sending. A send that timed out after it left is `unknown`, never `failed`. | Check the provider for the message id (the action id). In v1 no provider is wired in: without a relay, `email_send` is not offered and is denied with `TOOL_UNAVAILABLE`. So these appear only in development. |

Settling an `unknown`: `settle` (never hand-written SQL). It takes downstream evidence only and records
the operator who settled it.

```sh
# an ID token from your approver IdP, minted for the operator audience (dev: pnpm -s dev:approver-token --operator)
export AIRLOCK_OPERATOR_ID_TOKEN=...
docker compose run --rm --no-deps -e AIRLOCK_OPERATOR_ID_TOKEN gateway pnpm exec tsx src/cli/settle.ts <action-id>         # show the evidence
docker compose run --rm --no-deps -e AIRLOCK_OPERATOR_ID_TOKEN gateway pnpm exec tsx src/cli/settle.ts <action-id> --yes   # settle
```

- **Who can settle.** You must be a registered approver of the action's tenant with the role
  `operator`. The token is used once: get a new one for each settlement. It is read from the environment
  or stdin, never from the command line. `-e NAME` without a value passes it without printing it.
- **Evidence.** The CLI runs the tool's verifying read now. For refunds that is a lookup by
  idempotency key; for ticket updates it is a read of the ticket. Nothing is sent downstream again.
  - Found: `succeeded`, budget committed.
  - Not found, after the in-flight horizon, for a tool whose absence proves non-execution: `failed`,
    budget released.
  - Anything else is refused, and the action stays `unknown` with its budget held. Refusals include an
    unreachable downstream, absence within the horizon (the reason says how many seconds are left), a
    ticket changed by someone else, and a tool with no verifying read.
- **Record.** The state change, the budget, the token's single use and the `action.reconciled` event
  (with `operator` and `proof`) commit together.
- **If it keeps refusing.** No CLI path takes a person's word for it. If you have evidence the tool
  cannot read, for example from a provider's dashboard, the action stays `unknown` until the tool gains
  a read for it. That is an open item; record your finding in the incident.

## 4. Compensation

```sh
docker compose run --rm --no-deps gateway pnpm exec tsx src/cli/compensate.ts <action-id> "<operator name>"
```

Not yet authenticated: the operator name is free text. Making it use the same operator sign-in as
`settle`, and the normal pipeline, is the next item (ruling 4).

- It runs the compensation declared in the tool's contract as a **new child action** (`parent_action_id`).
  The child goes through the same pipeline steps (live facts, budget, ledger) and has its own outcome.
- Refunds are irreversible: there is no compensation for `refund_create`.
- A ticket field update is compensated by writing back the earlier value. The live record is read first:
  if anyone changed the field since our write, it fails (`precondition_failed`) rather than overwriting
  their edit. It is refused after the tool's declared window (`window_passed`).
- Access to this CLI means access to the gateway database role and keys. Give it only to people who may run compensations.

## 5. Kill switch and tenant halt

Stop one agent. This denies its new calls and sweeps its `pending_approval` and `authorized` actions to
`denied` with `AGENT_DISABLED`, invalidating their approvals and releasing their budget, in one transaction:

```sql
SELECT set_agent_status('<tenant>', '<agent>', 'killed', '<your name>');     -- or 'suspended'
SELECT set_agent_status('<tenant>', '<agent>', 'active', '<your name>');     -- to restore
```

Stop a whole tenant:

```sql
SELECT set_tenant_status('<tenant>', 'halted', '<your name>');
SELECT set_tenant_status('<tenant>', 'active', '<your name>');
```

From code: `setAgentStatus` / `setTenantStatus` in `src/admin.ts`.

What the kill switch does **not** stop: an action already `dispatched` (the request is on the wire). The
check is atomic with the claim, so nothing is dispatched after the switch commits (A10). Actions already
`dispatched` finish or become `unknown`; check `/attention` afterwards. Tokens stay valid until expiry,
but every call re-reads the agent and tenant status, so a killed agent's token does nothing.

## 6. A tool was quarantined

Calls fail with `TOOL_UNVERIFIED`. The upstream definition (description, schema) changed since a human
accepted it (A8). Compare the new definition with the accepted one (`tool_definitions`), and accept it
only if the change is understood: `acceptVersion` in `src/registry.ts`. A description that suddenly tells
the model to do something is the attack this guards against.

## 7. Ledger verification

```sh
pnpm verify [tenant ...]               # host, with .env
docker compose run --rm verify         # in the stack
```

One JSON report per tenant; exit code 0 means every tenant is fine, 1 means a problem, 2 is a usage or
configuration error. Run it on a schedule (hourly) and alert on exit code 1.

| Report says | Meaning | What to do |
|---|---|---|
| `chain.failure.kind = hash_mismatch` / `prev_hash_mismatch` / `gap` | A row was edited, inserted or deleted inside the chain. | Treat as an incident. Preserve the database (snapshot) before anything else. Compare with the latest signed checkpoints and the backups. |
| `payload_not_canonical` | A payload is not canonical JSON. Either an edit, or a writer bug (migration 006 fixed one: events written from SQL before it are not canonical). | If the row predates migration 006 and is an `agent.status_changed`, `tenant.status_changed` or `approval.*` event, it is the known bug. Otherwise treat as tampering. |
| `checkpoints.problems` contains a bad signature | A checkpoint file was not signed by the signer key. | Someone wrote to checkpoint storage. In production that storage is write-once in a separate account, so this should not be possible: escalate. |
| a checkpoint's hash differs from the chain at that sequence | The chain was rewritten after the checkpoint was signed, including by someone with database superuser. | Incident. The checkpoint is the evidence. |
| `truncated` / checkpoint beyond the head | Events that a checkpoint covered are gone (deleted tail, or a restore from an old backup). | If you just restored a backup, expected (section 8). Otherwise incident. |
| `unanchored_events > 0` and growing | Events newer than the last checkpoint. A few are normal (interval 10 s in compose). | If it keeps growing, the checkpointer is down. Until it is back, a superuser rewrite of these events would go undetected. |
| `projections.mismatches` | An `actions` row disagrees with what the ledger says happened (A7, T26). | The ledger is the record. Find who changed the row; fix the projection from the ledger. |

## 8. Backup and restore

Postgres is the system of record (actions, budgets, ledger). Back it up with the usual tooling
(continuous WAL archiving gives point-in-time recovery). Checkpoints live outside the database and are
not part of the backup, which is the point.

After any restore or failover, writes are fenced automatically (ADR-0022). Agents get `WRITES_FENCED`;
the dispatcher, the outbox and same-key retries pause; reads keep working. The fence is raised when the
Postgres cluster identity or timeline changed (immediately, on the first write) or when signed checkpoints
are ahead of the ledger (gateway start, then every 30 s). The `_system` ledger records
`system.writes_fenced` with the reason.

To reconcile and resume, as a platform operator (role `operator` in the `_system` tenant):

```sh
export AIRLOCK_OPERATOR_ID_TOKEN=...   # dev: pnpm -s dev:approver-token --operator root@local
docker compose run --rm --no-deps -e AIRLOCK_OPERATOR_ID_TOKEN gateway pnpm exec tsx src/cli/restore-reconcile.ts           # plan
docker compose run --rm --no-deps -e AIRLOCK_OPERATOR_ID_TOKEN gateway pnpm exec tsx src/cli/restore-reconcile.ts --yes     # apply, open the fence
```

1. Read the plan.
   - `blockers` must be empty. Expect `wait_Ns` right after the fence (the in-flight horizon, 120 s for
     refunds). `effects_incomplete` or `target_unavailable` means a downstream could not list its
     effects: fix that first.
   - `found` lists actions open here that happened downstream. They will be settled.
   - `lost` lists effects from the lost window. They will be recorded, so the same write again needs
     approval.
   - `closed_but_found` will be flagged for you.
   - `foreign` lists effects not made by Airlock.
   - `not_enumerable` lists tools whose lost-window effects cannot be listed (ticket updates, email). Check
     those systems by hand if the window matters.
2. Pass `--since <backup time minus a margin>` if you know when the backup was taken. By default the
   window starts one hour before the newest event the database had.
3. Apply with `--yes`. Each token is used once: get a new one for each run.
4. Run `verify`. A restore that lost checkpointed events shows under `restores` with your name, and those
   checkpoints are no longer reported as problems.
5. Look at `/attention` for anything flagged.

Each token is single use. Dry runs do not spend it.

## 9. Capacity and the measured latency

From `pnpm load` against the compose stack on a Windows laptop with Docker Desktop (one tenant, all load
agents share one agent identity and its budget):

| Agents | Calls/s | `ticket_get` added p50 / p99 | `refund_create` added p50 / p99 | Refund denials |
|---|---|---|---|---|
| 5 | 57.8 | 53 / 150 ms | 80 / 172 ms | none |
| 20 | 53.8 | 119 / 538 ms | 1,019 / 3,438 ms | 30 `LEDGER_UNAVAILABLE`, 13 `OUTCOME_NOT_RECORDED` |

Throughput does not grow with concurrency. Every call appends to its tenant's hash chain, so all calls of
one tenant queue on that chain's head row; refunds also queue on the shared budget row. Under queueing,
statements hit the 2 s statement ceiling:

- before dispatch, the call is denied (`LEDGER_UNAVAILABLE`), nothing is sent;
- after dispatch, the outcome write fails, the action stays `dispatched`, and the reconciler settles it.
  In the 20-agent run all 13 settled as `succeeded` by same-key retry, with no duplicate refund and exact
  budget accounting.

So: one tenant can do roughly 50–60 gateway calls per second on this hardware.

After batched appends (ADR-0020), one gateway process saturates at about 42 calls/s on a slower day for
this machine. The limit is the gateway's CPU, mostly I/O work, not the ledger lock. Overload now returns
`busy` (retryable, nothing recorded) instead of a denial. Three gateway processes reached 60–64 calls/s
in an experiment; the next limit was a single budget row shared by every agent.

## 10. Keys

| Key | Rotation in v1 |
|---|---|
| Token service signing key (`AIRLOCK_STS_SIGNING_JWK`, gateway verifies with `AIRLOCK_TOKEN_PUBLIC_JWK`) | One key at a time. Rotating means a short outage of new tokens: deploy the new public key and the new signing key together; old tokens fail at the gateway (they live 5 minutes at most). |
| Checkpoint signing key | **Not supported.** `verify` takes one public key, so checkpoints signed with an older key would fail. Keep the key; multi-key verification by `key_id` is an open item. |
| Pseudonym / HMAC key (`AIRLOCK_PSEUDONYM_KEY`) | **Do not rotate.** Dedupe identities, subject pseudonyms and approval bindings are keyed with it; a new key would make existing actions invisible to dedupe. |
| Subject data keys | Per person, wrapped by the KMS key (`AIRLOCK_LOCAL_WRAP_KEY` in development). Destroying one is the erasure mechanism, refused while that person has unresolved actions. The erasure procedure itself is not built. |
| Downstream credentials (`AIRLOCK_SECRET_*`) | Swap the secret and restart the gateway. Same-key retries to Stripe keep working: the idempotency key is the action id, not the credential. |

## 11. Production start refusals

With `AIRLOCK_ENV=production` (the default when unset) every service refuses to start: the gateway and
the approver service have no production key service (KMS), the token service will not use a signing key
held in the environment, and the checkpointer has no KMS signer. This is intended. KMS and write-once
storage are not built yet. Shadow mode cannot be enabled for a tenant in production.
