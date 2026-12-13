# ADR-0001: Use the v2 MCP TypeScript SDK packages

Status: accepted (owner decision, Q2). The tasks extension is not advertised and tasks/* returns -32601, because tasks/update gives the agent's client an input channel.

## Context
The brief requires spec 2026-07-28 and "the official MCP TypeScript SDK". On 2026-10 the npm `latest` tag of `@modelcontextprotocol/sdk` is 1.32.2. Its `LATEST_PROTOCOL_VERSION` is `2025-11-25` and it contains no `2026-07-28` string, so it still speaks the initialize handshake and sessions. A separate package `@modelcontextprotocol/server` 2.5.0 (Node >=20) does contain `2026-07-28` and a `createMcpHandler`. I have not yet read its API docs or tested it. That happens at the start of Phase 1, before protocol code.

## Decision
Target `@modelcontextprotocol/server` and its matching client package, exact-pinned, behind a thin `Transport` interface in our code so that an SDK change does not touch the pipeline.

## Consequences
- Matches the stateless spec.
- The SDK is young. We wrap it, pin it, and cover the protocol surface (headers, `server/discover`, `UnsupportedProtocolVersion`) with our own tests.
- If the v2 client package cannot do what the upstream proxy needs, we fall back to a small hand-written client for the upstream side only, and tell you.

## Sources
- https://modelcontextprotocol.io/specification/2026-07-28/changelog
- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
