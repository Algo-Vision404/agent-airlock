/**
 * Smoke test against a running stack (docker compose). Gets a gateway token through a real RFC 8693
 * exchange, then exercises reads, a cross-tenant id, an invented argument, a small refund, its duplicate,
 * a refund that needs approval, and a refund over the per-call limit. Prints each decision.
 * Usage: pnpm smoke
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const url = process.env['AIRLOCK_URL'] ?? 'http://127.0.0.1:8080/mcp';
const token = execFileSync(process.execPath, ['--import', 'tsx', '--env-file=.env', 'src/cli/dev-exchange.ts', 'a', 'support_lead', `smoke-${randomUUID()}`], {
  encoding: 'utf8',
}).trim();

async function call(name: string, args: Record<string, unknown>) {
  const client = new Client({ name: 'smoke', version: '1' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; structuredContent?: Record<string, unknown> };
    const s = r.structuredContent ?? {};
    return s['decision'] ? { decision: s['decision'], ...(s['code'] ? { code: s['code'] } : {}) } : { decision: 'permit' };
  } finally {
    await client.close();
  }
}
const refund = (amount_minor: number) => ({ payment_id: 'pay_a1', amount_minor, currency: 'USD', reason: 'requested_by_customer' });

const results = {
  own_ticket: await call('ticket_get', { ticket_id: '1' }),
  other_tenant_ticket: await call('ticket_get', { ticket_id: '2' }),
  invented_argument: await call('ticket_get', { ticket_id: '1', tenant_id: 't-b' }),
  refund_1500: await call('refund_create', refund(1500)),
  same_refund_again: await call('refund_create', refund(1500)),
  refund_1501_same_payment: await call('refund_create', refund(1501)),
  refund_over_lead_limit: await call('refund_create', { ...refund(3500), payment_id: 'pay_a1' }),
};
console.log(JSON.stringify(results, null, 2));
const expected: Record<keyof typeof results, string> = {
  own_ticket: 'permit',
  other_tenant_ticket: 'RESOURCE_UNAVAILABLE',
  invented_argument: 'ARGS_INVALID',
  refund_1500: 'permit',
  same_refund_again: 'duplicate',
  refund_1501_same_payment: 'APPROVAL_UNSUPPORTED',
  refund_over_lead_limit: 'LIMIT_EXCEEDED',
};
const bad = Object.entries(expected).filter(([k, v]) => {
  const r = results[k as keyof typeof results] as { decision: string; code?: string };
  return r.code !== v && r.decision !== v;
});
if (bad.length) console.error('unexpected:', bad.map(([k]) => k).join(', '));
process.exit(bad.length ? 1 : 0);
