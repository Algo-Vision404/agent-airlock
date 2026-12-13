# Agent Airlock

Runtime authority gateway between AI agents and the tools they call.

Status: **Phase 4 (recovery) complete, awaiting review.** Outcome reconciliation with recorded proofs, compensation as its own action, email through a held outbox, and native Stripe and Zendesk connectors (tested against mocks of their documented APIs; live sandbox tests exist but need credentials).

## Run it

Requires Node 24, Docker, and pnpm through corepack (`corepack enable`).

```sh
pnpm install
pnpm dev:env          # writes .env with throwaway keys (gitignored, never committed)
docker compose up -d --build --wait
pnpm smoke            # real token exchange, then reads, refunds, duplicate, approval and limit cases
pnpm test             # Testcontainers starts its own Postgres
```

The gateway listens on `127.0.0.1:8080/mcp` (MCP 2026-07-28, stateless Streamable HTTP). The token service listens on `127.0.0.1:8081/oauth/token`, the approver web page on `127.0.0.1:8082/approvals`. `pnpm dev:exchange a support_lead <task-ref>` plays the trusted host and prints a gateway token. `pnpm dev:token a` signs one directly, skipping the exchange (dev only).

## Design

- [THREAT_MODEL.md](THREAT_MODEL.md)
- [Action state machine](docs/design/state-machine.md)
- [Request pipeline and fail-closed matrix](docs/design/pipeline.md)
- [Schema](docs/design/schema.md)
- [Open questions](docs/design/open-questions.md)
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
