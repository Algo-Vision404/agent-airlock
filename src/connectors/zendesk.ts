/**
 * Zendesk connector (native REST), checked against developer.zendesk.com (Tickets API):
 *  - GET /api/v2/tickets/{id}.json, GET /api/v2/users/{id}.json for the requester's email.
 *  - PUT /api/v2/tickets/{id}.json with { ticket: { status, priority, safe_update: true, updated_stamp } }.
 *    With safe_update and updated_stamp Zendesk refuses the update with 409 if the ticket changed since:
 *    that is our version fence. A single-ticket update applies its fields together, so no partial effects.
 *  - Authentication: API token, "{email}/token:{token}" as HTTP Basic.
 *
 * Tenant ownership: tickets do not name their account. The connector reports the subdomain the
 * credential is used against as `account`; downstream_accounts must hold the same subdomain.
 */
import { ConnectorError, type Connector, type ConnectorCall, type ConnectorResult, type UpstreamTool } from '../connector.js';
import { send } from './http.js';

export const ZENDESK_TOOLS: UpstreamTool[] = [
  { name: 'ticket_get', description: 'Fetch one support ticket by id (Zendesk).', inputSchema: { type: 'object', properties: { ticket_id: { type: 'string' } }, required: ['ticket_id'] } },
  {
    name: 'ticket_update',
    description: 'Update status and/or priority of a ticket if unchanged since updated_stamp (Zendesk safe_update).',
    inputSchema: { type: 'object', properties: { ticket_id: { type: 'string' }, status: { type: 'string' }, priority: { type: 'string' }, expected_updated_at: { type: 'string' } }, required: ['ticket_id', 'expected_updated_at'] },
  },
];

function ok(structured: Record<string, unknown>): ConnectorResult {
  return { kind: 'ok', content: [{ type: 'text', text: JSON.stringify(structured) }], structured };
}
function rejected(structured: Record<string, unknown>): ConnectorResult {
  return { kind: 'tool_error', content: [{ type: 'text', text: JSON.stringify(structured) }], structured };
}

export class ZendeskConnector implements Connector {
  async listTools(): Promise<UpstreamTool[]> {
    return ZENDESK_TOOLS;
  }

  async call(input: ConnectorCall): Promise<ConnectorResult> {
    const base = input.endpoint.replace(/^native:zendesk:/, '').replace(/\/$/, '');
    let host: string;
    try {
      host = new URL(base).host;
    } catch {
      throw new ConnectorError('before_send', 'bad zendesk endpoint');
    }
    if (!/^[^:\s]+\/token:[^\s]+$/.test(input.credential)) throw new ConnectorError('before_send', 'bad zendesk credential format');
    const headers = { authorization: `Basic ${Buffer.from(input.credential).toString('base64')}`, accept: 'application/json' };
    const id = String(input.args['ticket_id'] ?? '');
    if (!/^[0-9]{1,12}$/.test(id)) return rejected({ error: 'invalid_id' });
    const status = (s: number) => {
      if (s >= 500) throw new ConnectorError('after_send', `zendesk ${s}`);
    };

    if (input.toolName === 'ticket_get') {
      const r = await send(`${base}/api/v2/tickets/${id}.json`, { headers }, input.timeoutMs);
      status(r.status);
      if (r.status !== 200) return rejected({ error: `http_${r.status}` });
      const t = (r.body as { ticket: { id: number; subject: string; description: string; status: string; priority: string | null; requester_id: number; updated_at: string } }).ticket;
      const u = await send(`${base}/api/v2/users/${t.requester_id}.json`, { headers }, input.timeoutMs);
      status(u.status);
      const email = u.status === 200 ? (u.body as { user?: { email?: string } }).user?.email ?? '' : '';
      return ok({ id: String(t.id), account: host, subject: t.subject, body: t.description, status: t.status, priority: t.priority ?? 'normal', requester_email: email, updated_at: t.updated_at });
    }
    if (input.toolName === 'ticket_update') {
      const ticket: Record<string, unknown> = { safe_update: true, updated_stamp: input.args['expected_updated_at'] };
      for (const k of ['status', 'priority'] as const) if (input.args[k] !== undefined) ticket[k] = input.args[k];
      const r = await send(`${base}/api/v2/tickets/${id}.json`, {
        method: 'PUT', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify({ ticket }),
      }, input.timeoutMs);
      status(r.status);
      if (r.status === 409) return rejected({ conflict: true }); // the fence held: nothing applied
      if (r.status !== 200) return rejected({ error: `http_${r.status}` }); // 404, 422, 429: not applied
      const t = (r.body as { ticket: { status: string; priority: string | null; updated_at: string } }).ticket;
      const applied: Record<string, unknown> = {};
      for (const k of ['status', 'priority'] as const) if (input.args[k] !== undefined) applied[k] = t[k];
      return ok({ ticket_id: id, applied, updated_at: t.updated_at });
    }
    return rejected({ error: 'unknown_tool' });
  }
}
