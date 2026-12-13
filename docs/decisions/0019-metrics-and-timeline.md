# ADR-0019: Metrics and the action timeline
Status: accepted (Phase 5)
## Context
On-call people need to see what the gateway is doing and what needs them, without reading the database
and without a new place where tenant data leaks.
## Decision
- **Metrics.** Prometheus text format, served on its own port (`AIRLOCK_METRICS_PORT`, 9464, bound to
  127.0.0.1 in compose). It is never on the MCP port.
  - Counters: `airlock_tool_calls_total{tool,outcome,code}`, `airlock_auth_failures_total`,
    `airlock_reconciled_total`, `airlock_outbox_total`.
  - Histograms: `airlock_added_latency_seconds{tool}` (gateway time with downstream waits subtracted) and
    `airlock_downstream_seconds{tool}`, plus exact p50/p99 over a recent window as `_window_quantile` gauges.
  - State gauges are read from `ops_gauges()` at scrape time: unknown actions, stuck dispatched, needs
    human, pending approvals, oldest unknown age, emails held, total reserved. A failed read shows `NaN`,
    not 0, so a broken database looks broken.
- **No tenant labels.** No tenant, agent, task, resource or subject goes into a label. A tool name that is
  not a plain identifier becomes `other`, so a caller cannot create series or inject label text.
- **Timeline.** It lives on the approver service: `/actions`, `/actions/:id` and `/attention`. It uses
  the same login, session, CSRF and CSP as approvals. It reads only through `SECURITY DEFINER` functions
  scoped to the session's tenant: `action_timeline`, `action_summary`, `attention_queue` and
  `recent_actions`. The gateway has no UI.
## Consequences
- The metrics port needs no credentials. It reveals traffic volume per tool, so it must stay internal.
- The checkpointer has no metrics port. Its health shows in its log lines and in `verify`'s
  `unanchored_events`.
- The timeline shows ledger payloads, which hold pseudonyms and codes but no raw arguments (ADR-0007).
  Decrypted arguments appear only on approval pages, as before.
## Tested
`test/operate.test.ts`:
- counts and latency are recorded, with no tenant data in the output;
- a hostile tool name maps to `other`;
- the timeline shows every event, including a compensation child;
- the attention list is tenant-scoped and needs a session.
