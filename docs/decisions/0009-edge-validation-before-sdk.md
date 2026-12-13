# ADR-0009: Parse and screen request bodies before the MCP SDK

Status: accepted (Phase 1)

## Context
Tests found one SDK behaviour and one gap of ours (`@modelcontextprotocol/server` 2.5.0):
1. A body with an own `__proto__` key inside `arguments` reaches the tool handler with that key removed. The argument contract never sees the invented field, so the call would be permitted. That conflicts with "an extra or invented argument is denied".
2. A `tools/call` carrying `params.task` (the tasks extension, which we do not offer) first appeared to stall. The cause was ours: an early 413 left a keep-alive connection with unread body bytes. I did not re-test how the SDK alone treats `params.task`. We reject it at the edge so the answer does not depend on SDK behaviour.

## Decision
The HTTP layer authenticates, then reads the body itself (64 KiB limit), parses it with a reviver that rejects any `__proto__` key, rejects task-augmented requests with `-32602`, and passes the parsed body to the SDK. Early rejections close the connection.

## Consequences
- The edge, not the SDK, defines what reaches the pipeline. SDK upgrades cannot silently loosen it, and the tests pin it.
- Two parsers see the body (ours, then the SDK's validation of the parsed value). The SDK no longer parses raw bytes.
