import { createMcpHandler, Server, type McpHttpHandler } from '@modelcontextprotocol/server';
import type { Principal } from './authn.js';
import { DENY_HINTS, handleToolCall, type CallOutcome, type PipelineDeps } from './pipeline.js';

export const SERVER_INFO = { name: 'agent-airlock', version: '0.1.0' } as const;

/** Where the HTTP layer stores the authenticated principal for the SDK to pass through. */
export const PRINCIPAL_KEY = 'airlockPrincipal';

function principalFrom(ctx: { http?: { authInfo?: { extra?: Record<string, unknown> } } }): Principal | undefined {
  const p = ctx.http?.authInfo?.extra?.[PRINCIPAL_KEY];
  return p && typeof p === 'object' ? (p as Principal) : undefined;
}

function toToolResult(o: CallOutcome) {
  if (o.kind === 'ok') {
    return {
      content: o.content as { type: 'text'; text: string }[],
      ...(o.structured !== undefined ? { structuredContent: o.structured as Record<string, unknown> } : {}),
      _meta: { 'airlock/action-id': o.actionId },
    };
  }
  const decision = o.kind === 'denied' ? 'deny' : 'failed';
  const body = {
    decision,
    code: o.code,
    hint: DENY_HINTS[o.code],
    ...(o.actionId ? { action_id: o.actionId } : {}),
  };
  return {
    isError: true,
    content: [{ type: 'text' as const, text: JSON.stringify(body) }],
    structuredContent: body,
  };
}

/**
 * The MCP front door. Stateless (spec 2026-07-28): a fresh low-level Server per request, no session.
 * Only `tools/list` and `tools/call` are served. `tasks`, resources, prompts, sampling, elicitation
 * and input_required are never offered. The tasks extension is not advertised (ADR-0001).
 */
export function createGatewayHandler(deps: PipelineDeps): McpHttpHandler {
  return createMcpHandler(
    () => {
      const server = new Server(SERVER_INFO, { capabilities: { tools: {} } });

      server.setRequestHandler('tools/list', async (_req, ctx) => {
        const principal = principalFrom(ctx);
        if (!principal) return { tools: [] };
        const rows = await deps.registry.listFor(principal.allowedTools);
        return {
          tools: rows.map((r) => ({
            name: r.gatewayName,
            description: r.description,
            inputSchema: r.inputSchema as { type: 'object' },
          })),
        };
      });

      server.setRequestHandler('tools/call', async (req, ctx) => {
        const principal = principalFrom(ctx);
        if (!principal) {
          return toToolResult({ kind: 'denied', code: 'DECISION_ERROR' });
        }
        if ((req.params as { task?: unknown }).task !== undefined) {
          // Task-augmented calls belong to the tasks extension, which this gateway does not offer.
          return toToolResult({ kind: 'denied', code: 'ARGS_INVALID' });
        }
        const outcome = await handleToolCall(deps, principal, req.params.name, req.params.arguments);
        return toToolResult(outcome);
      });

      return server;
    },
    { legacy: 'reject', responseMode: 'json', maxRequestBodySize: 64 * 1024 },
  );
}
