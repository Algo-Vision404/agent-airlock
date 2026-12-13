# Agent Airlock

Runtime authority gateway between AI agents and the tools they call.

Status: **Phase 1 (walking skeleton) complete, awaiting review.** One read tool (`ticket_get`) runs end to end. Every write is denied.

## Run it

Requires Node 24, Docker, and pnpm through corepack (`corepack enable`).

```sh
pnpm install
pnpm dev:env          # writes .env with throwaway keys (gitignored, never committed)
docker compose up -d --build --wait
pnpm smoke            # own ticket permitted, other tenant's ticket and invented args denied
pnpm test             # Testcontainers starts its own Postgres
```

The gateway listens on `127.0.0.1:8080/mcp` (MCP 2026-07-28, stateless Streamable HTTP). `pnpm dev:token a` prints a 2-minute agent token for tenant A. It stands in for the token exchange endpoint, which is not built yet.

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
| `src/mocks/ticketing.ts` | Mock downstream MCP server with fault injection |
