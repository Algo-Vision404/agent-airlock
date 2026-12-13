# Agent Airlock

Runtime authority gateway between AI agents and the tools they call.

Status: **Phase 5 (operate) complete, awaiting review.** Signed ledger checkpoints and a verification CLI, Prometheus metrics, an action timeline and attention list for humans, a load test, and a [runbook](docs/RUNBOOK.md). Added latency is measured and **above the 50 ms p99 target** ([ADR-0020](docs/decisions/0020-latency-measured.md)).

## Run it

Requires Node 24, Docker, and pnpm through corepack (`corepack enable`).

```sh
pnpm install
pnpm dev:env          # writes .env with throwaway keys (gitignored, never committed)
docker compose up -d --build --wait
pnpm smoke            # real token exchange, then reads, refunds, duplicate, approval and limit cases
pnpm test             # Testcontainers starts its own Postgres
pnpm load 20 30       # 20 agents for 30 s; client and gateway-measured latency per tool
docker compose run --rm verify   # verify every tenant's chain, checkpoints and projections
```

The gateway listens on `127.0.0.1:8080/mcp` (MCP 2026-07-28, stateless Streamable HTTP). The token service listens on `127.0.0.1:8081/oauth/token`, the approver web page on `127.0.0.1:8082/approvals` (timeline at `/actions`, things that need a human at `/attention`), metrics on `127.0.0.1:9464/metrics`. `pnpm dev:exchange a support_lead <task-ref>` plays the trusted host and prints a gateway token. `pnpm dev:token a` signs one directly, skipping the exchange (dev only).

## Design

- [THREAT_MODEL.md](THREAT_MODEL.md)
- [Action state machine](docs/design/state-machine.md)
- [Request pipeline and fail-closed matrix](docs/design/pipeline.md)
- [Schema](docs/design/schema.md)
- [Open questions](docs/design/open-questions.md)
- [Runbook](docs/RUNBOOK.md)
- Decision records: [docs/decisions](docs/decisions)

## Layout

| Path | What |
|---|---|
| `migrations/001_init.sql` | Schema, roles, ledger append function, state-machine and immutability triggers |
| `src/http.ts` | HTTP edge: authentication, body screening, then the SDK |
| `src/mcp.ts` | MCP server surface (`tools/list`, `tools/call` only) |
| `src/pipeline.ts` | The fixed pipeline: resolve, validate, facts, policy, intent, dispatch, outcome |
| `src/registry.ts` | Pinned tool definitions, drift detection and quarantine, human acceptance |
| `src/ledger.ts` | Append and chain verification |
| `src/policy.ts` | Cedar schema generation, activation checks, evaluation (errors deny) |
| `src/contracts.ts` | Strict argument contracts, server-side facts, costs, preconditions |
| `src/sts.ts` | Token exchange (RFC 8693) and grant intersection |
| `src/approvals.ts` | Binding hash, display snapshot, dispatcher with re-checks, status and repeat tools |
| `src/approver.ts` | Approver service: web page and Slack interactions |
| `src/slack.ts` | Slack message blocks, notifier, request signature verification |
| `src/recovery.ts` | Reconciler, compensator, email outbox connector and worker |
| `src/connectors/` | Stripe and Zendesk REST connectors, endpoint router |
| `src/admin.ts` | Control plane: policy activation, kill switch, tenant halt, shadow mode, budgets |
| `src/mocks/` | Mock ticketing and billing MCP servers with fault injection |
| `src/checkpoints.ts`, `src/checkpointer-main.ts` | Checkpoint signing and storage (local stand-ins), the signer process, tenant verification |
| `src/metrics.ts` | Counters, histograms and database gauges; the separate metrics listener |
| `src/cli/` | Migrate, seed, dev tokens, smoke, load, verify, compensate |
