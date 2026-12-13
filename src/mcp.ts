import { createMcpHandler, Server, type McpHttpHandler } from '@modelcontextprotocol/server';
import { actionStatus, RateLimiter, requestRepeat } from './approvals.js';
import type { Principal } from './authn.js';
import { DENY_HINTS, handleToolCall, isEmailTool, type CallOutcome, type PipelineDeps } from './pipeline.js';

export const SERVER_INFO = { name: 'agent-airlock', version: '0.1.0' } as const;

/** Where the HTTP layer stores the authenticated principal for the SDK to pass through. */
export const PRINCIPAL_KEY = 'airlockPrincipal';

/** Gateway-owned tools. Not downstream tools, never in the registry, cannot be shadowed by an upstream. */
export const STATUS_TOOL = 'airlock_action_status';
export const REPEAT_TOOL = 'airlock_request_repeat';
const ACTION_ARG = {
  type: 'object' as const,
  properties: { action_id: { type: 'string', pattern: '^[0-9a-f-]{36}$' } },
  required: ['action_id'],
  additionalProperties: false,
};
const GATEWAY_TOOLS = [
  {
    name: STATUS_TOOL,
    description: 'Read the state of an action you requested in this task (for example one waiting for human approval). Read-only.',
    inputSchema: ACTION_ARG,
    annotations: { readOnlyHint: true },
  },
  {
    name: REPEAT_TOOL,
    description: 'Ask to repeat a write that already succeeded in this task, with the same arguments. Always needs human approval.',
    inputSchema: ACTION_ARG,
  },
];

function principalFrom(ctx: { http?: { authInfo?: { extra?: Record<string, unknown> } } }): Principal | undefined {
  const p = ctx.http?.authInfo?.extra?.[PRINCIPAL_KEY];
  return p && typeof p === 'object' ? (p as Principal) : undefined;
}

function result(body: Record<string, unknown>, isError: boolean) {
  return {
    ...(isError ? { isError: true } : {}),
    content: [{ type: 'text' as const, text: JSON.stringify(body) }],
    structuredContent: body,
  };
}

export function toToolResult(o: CallOutcome) {
  switch (o.kind) {
    case 'ok':
      return {
        content: o.content as { type: 'text'; text: string }[],
        ...(o.structured !== undefined ? { structuredContent: o.structured as Record<string, unknown> } : {}),
        _meta: { 'airlock/action-id': o.actionId },
      };
    case 'duplicate':
      // Not an error: the same call in this task already happened (or is in progress). Nothing was re-sent.
      return result({ decision: 'duplicate', action_id: o.actionId, state: o.state, hint: 'This exact action was already requested in this task. It was not sent again.' }, false);
    case 'pending':
      // Returned at once; the connection is not held. Approval happens out of band, never through this client.
      return result({
        decision: 'approval_required', action_id: o.actionId, expires_at: o.expiresAt, status_tool: STATUS_TOOL,
        hint: 'A human must approve this. Check progress with airlock_action_status. Do not retry.',
      }, false);
    case 'shadow':
      return result({ decision: 'shadow', would_be: o.wouldBe, ...(o.code ? { code: o.code } : {}), action_id: o.actionId, hint: 'Shadow mode: nothing was executed.' }, false);
    case 'unknown':
      return result({ decision: 'unknown', code: 'OUTCOME_UNKNOWN', hint: DENY_HINTS.OUTCOME_UNKNOWN, action_id: o.actionId }, true);
    case 'busy':
      // Overload, not a policy decision. Nothing was recorded against the request, so a retry is not a duplicate.
      return result({ decision: 'busy', code: o.code, retryable: true, retry_after_ms: o.retryAfterMs, hint: DENY_HINTS.BUSY }, true);
    case 'denied':
    case 'failed':
      return result({ decision: o.kind === 'denied' ? 'deny' : 'failed', code: o.code, hint: DENY_HINTS[o.code], ...(o.actionId ? { action_id: o.actionId } : {}) }, true);
  }
}

/**
 * The MCP front door. Stateless (spec 2026-07-28): a fresh low-level Server per request, no session.
 * Only `tools/list` and `tools/call` are served. Tasks, resources, prompts, sampling, elicitation and
 * input_required are never offered: approval is out of band (invariant 6).
 */
export function createGatewayHandler(deps: PipelineDeps, limiter = new RateLimiter(5, 20)): McpHttpHandler {
  return createMcpHandler(
    () => {
      const server = new Server(SERVER_INFO, { capabilities: { tools: {} } });

      server.setRequestHandler('tools/list', async (_req, ctx) => {
        const principal = principalFrom(ctx);
        if (!principal) return { tools: [] };
        const rows = (await deps.registry.listFor(principal.allowedTools)).filter((r) => deps.config.emailEnabled || !isEmailTool(r));
        return {
          tools: [
            ...rows.map((r) => ({ name: r.gatewayName, description: r.description, inputSchema: r.inputSchema as { type: 'object' } })),
            ...GATEWAY_TOOLS,
          ],
        };
      });

      server.setRequestHandler('tools/call', async (req, ctx) => {
        const principal = principalFrom(ctx);
        if (!principal) return toToolResult({ kind: 'denied', code: 'DECISION_ERROR' });
        const name = req.params.name;
        const args = (req.params.arguments ?? {}) as Record<string, unknown>;
        if (name === STATUS_TOOL || name === REPEAT_TOOL) {
          if (!limiter.take(`${principal.tenantId}/${principal.agentId}`)) return toToolResult({ kind: 'denied', code: 'RATE_LIMITED' });
          const keys = Object.keys(args);
          if (keys.length !== 1 || keys[0] !== 'action_id') return toToolResult({ kind: 'denied', code: 'ARGS_INVALID' });
          if (name === REPEAT_TOOL) return toToolResult(await requestRepeat(deps, principal, args['action_id']));
          const s = await actionStatus(deps, principal, args['action_id']);
          if (!s.found) return toToolResult({ kind: 'denied', code: 'ACTION_NOT_FOUND' });
          return result({ ...s, found: undefined }, false);
        }
        return toToolResult(await handleToolCall(deps, principal, name, req.params.arguments));
      });

      return server;
    },
    { legacy: 'reject', responseMode: 'json', maxRequestBodySize: 64 * 1024 },
  );
}
