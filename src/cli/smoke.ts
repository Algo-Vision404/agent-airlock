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
// a payment no earlier run has touched (the mock seeds pay_s0..pay_s199)
const paymentId = `pay_s${Math.floor(Math.random() * 200)}`;
const refund = (amount_minor: number) => ({ payment_id: paymentId, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
// likewise a ticket no earlier run has written to (the mock seeds 20000..20199); ticket 1 is read only
const ticketId = String(20_000 + Math.floor(Math.random() * 200));

const results = {
  own_ticket: await call('ticket_get', { ticket_id: '1' }),
  other_tenant_ticket: await call('ticket_get', { ticket_id: '2' }),
  invented_argument: await call('ticket_get', { ticket_id: '1', tenant_id: 't-b' }),
  refund_1500: await call('refund_create', refund(1500)),
  same_refund_again: await call('refund_create', refund(1500)),
  refund_1501_same_payment: await call('refund_create', refund(1501)),
  refund_over_lead_limit: await call('refund_create', refund(3500)),
  ticket_set_pending: await call('ticket_update', { ticket_id: ticketId, status: 'pending' }),
  email_to_requester_queued: await call('email_send', { ticket_id: ticketId, subject: 'Your refund', body: 'It is on its way.' }),
  email_with_recipient_arg: await call('email_send', { ticket_id: ticketId, subject: 'x', body: 'y', to: 'someone@evil.example' }),
};
// Approve the pending refund out of band, as the seeded approver on the web page, then wait for dispatch.
const pendingId = await (async () => {
  const client = new Client({ name: 'smoke', version: '1' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    const r = (await client.callTool({ name: 'refund_create', arguments: refund(1501) })) as { structuredContent?: Record<string, unknown> };
    return String(r.structuredContent?.['action_id'] ?? '');
  } finally {
    await client.close();
  }
})();
const approvals = process.env['AIRLOCK_APPROVALS_URL'] ?? 'http://127.0.0.1:8082';
const { importJWK, SignJWT } = await import('jose');
const now = Math.floor(Date.now() / 1000);
const idToken = await new SignJWT({}).setProtectedHeader({ alg: 'EdDSA', kid: 'dev-approver-idp' }).setIssuer('https://login.airlock.local')
  .setSubject('approver@local').setAudience('airlock-approvals').setIssuedAt(now).setExpirationTime(now + 300)
  .sign(await importJWK(JSON.parse(process.env['AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK'] ?? '{}'), 'EdDSA'));
const login = await fetch(`${approvals}/login`, {
  method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: approvals },
  body: new URLSearchParams({ tenant: 't-a', id_token: idToken }).toString(),
});
const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0]!;
const list = await (await fetch(`${approvals}/approvals`, { headers: { cookie } })).text();
// Earlier runs may have left approvals open: pick the open one for this run's payment.
let approvalId = '';
let csrf = '';
for (const id of [...list.matchAll(/\/approvals\/([0-9a-f-]{36})/g)].map((m) => m[1]!)) {
  const page = await (await fetch(`${approvals}/approvals/${id}`, { headers: { cookie } })).text();
  const token = /name="csrf" value="([^"]+)"/.exec(page)?.[1];
  if (token && page.includes(paymentId)) {
    approvalId = id;
    csrf = token;
  }
}
const decided = await fetch(`${approvals}/approvals/${approvalId}/decision`, {
  method: 'POST', headers: { cookie, origin: approvals, 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ csrf, decision: 'approve' }).toString(),
});
let finalState = `approve http ${decided.status}`;
for (let i = 0; i < 20 && decided.ok; i++) {
  await new Promise((r) => setTimeout(r, 500));
  const client = new Client({ name: 'smoke', version: '1' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  const raw = (await client.callTool({ name: 'airlock_action_status', arguments: { action_id: pendingId } })) as { structuredContent?: Record<string, unknown> };
  await client.close();
  finalState = String(raw.structuredContent?.['state'] ?? finalState);
  if (finalState === 'succeeded') break;
}
(results as Record<string, unknown>)['approved_via_web_then_dispatched'] = { decision: finalState };

console.log(JSON.stringify(results, null, 2));
const expected: Record<string, string> = {
  approved_via_web_then_dispatched: 'succeeded',
  ticket_set_pending: 'permit',
  email_to_requester_queued: 'permit',
  email_with_recipient_arg: 'ARGS_INVALID',
  own_ticket: 'permit',
  other_tenant_ticket: 'RESOURCE_UNAVAILABLE',
  invented_argument: 'ARGS_INVALID',
  refund_1500: 'permit',
  same_refund_again: 'duplicate',
  refund_1501_same_payment: 'approval_required',
  refund_over_lead_limit: 'LIMIT_EXCEEDED',
};
const bad = Object.entries(expected).filter(([k, v]) => {
  const r = (results as unknown as Record<string, { decision: string; code?: string }>)[k]!;
  return r.code !== v && r.decision !== v;
});
if (bad.length) console.error('unexpected:', bad.map(([k]) => k).join(', '));
process.exit(bad.length ? 1 : 0);
