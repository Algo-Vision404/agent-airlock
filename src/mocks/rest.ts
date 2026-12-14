/**
 * REST mocks shaped like the parts of the Stripe and Zendesk APIs the connectors use, for tests and
 * compose. They implement the behaviour the connectors rely on, as documented:
 *  - Stripe: Bearer key auth, form-encoded POST /v1/refunds, Idempotency-Key replays the saved response
 *    (including 500s) until the key is forgotten (`keyRetentionMs`, 24 h at Stripe), metadata, list by
 *    payment_intent, expand[]=latest_charge, GET /v1/account. Refunds over the refundable amount are 400.
 *  - Zendesk: Basic auth, tickets and users, PUT with safe_update + updated_stamp returning 409 on collision.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

interface StripePI { id: string; amount: number; currency: string; email: string; refunded: number }
interface StripeRefund { id: string; amount: number; currency: string; status: string; payment_intent: string; metadata: Record<string, string>; created: number }

export interface StripeMock {
  url: string;
  account: string;
  key: string;
  payments: Map<string, StripePI>;
  refunds: StripeRefund[];
  keyRetentionMs: number;
  faults: { fail500Once: boolean; hangMs: number; forceRefundStatus?: string };
  requests: { method: string; path: string; idempotencyKey?: string }[];
  close(): Promise<void>;
}

export async function startStripeMock(key = 'sk_test_mockkey123', account = 'acct_mock_a'): Promise<StripeMock> {
  const payments = new Map<string, StripePI>();
  const refunds: StripeRefund[] = [];
  const saved = new Map<string, { at: number; status: number; body: unknown; params: string }>();
  const m: StripeMock = {
    url: '', account, key, payments, refunds, keyRetentionMs: 24 * 3600_000,
    faults: { fail500Once: false, hangMs: 0 }, requests: [],
    close: async () => {},
  };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      const url = new URL(req.url ?? '/', 'http://x');
      const reply = (status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      const idem = req.headers['idempotency-key'] as string | undefined;
      m.requests.push({ method: req.method ?? '', path: url.pathname, ...(idem ? { idempotencyKey: idem } : {}) });
      if (req.headers['authorization'] !== `Bearer ${key}`) return reply(401, { error: { type: 'invalid_request_error', code: 'api_key_invalid' } });
      if (url.pathname === '/v1/account') return reply(200, { id: account, object: 'account' });
      let mp = /^\/v1\/payment_intents\/([A-Za-z0-9_]+)$/.exec(url.pathname);
      if (req.method === 'GET' && mp) {
        const pi = payments.get(mp[1]!);
        if (!pi) return reply(404, { error: { type: 'invalid_request_error', code: 'resource_missing' } });
        return reply(200, { id: pi.id, object: 'payment_intent', amount: pi.amount, amount_received: pi.amount, currency: pi.currency, receipt_email: null,
          latest_charge: { id: `ch_${pi.id}`, amount_captured: pi.amount, amount_refunded: pi.refunded, billing_details: { email: pi.email } } });
      }
      if (req.method === 'GET' && url.pathname === '/v1/refunds') {
        const pi = url.searchParams.get('payment_intent');
        const gte = url.searchParams.get('created[gte]');
        const after = url.searchParams.get('starting_after');
        const limit = Number(url.searchParams.get('limit') ?? 10);
        let list = refunds
          .filter((r) => (pi === null || r.payment_intent === pi) && (gte === null || r.created >= Number(gte)))
          .sort((a, b) => b.created - a.created);
        if (after) list = list.slice(list.findIndex((r) => r.id === after) + 1);
        return reply(200, { object: 'list', data: list.slice(0, limit), has_more: list.length > limit });
      }
      if (req.method === 'POST' && url.pathname === '/v1/refunds') {
        const params = Buffer.concat(chunks).toString('utf8');
        if (idem) {
          const s = saved.get(idem);
          if (s && Date.now() - s.at < m.keyRetentionMs) {
            if (s.params !== params) return reply(400, { error: { type: 'idempotency_error', code: 'idempotency_key_in_use' } });
            return reply(s.status, s.body);
          }
        }
        const f = new URLSearchParams(params);
        const pi = payments.get(f.get('payment_intent') ?? '');
        const amount = Number(f.get('amount'));
        let status: number;
        let body: unknown;
        if (!pi) [status, body] = [404, { error: { type: 'invalid_request_error', code: 'resource_missing' } }];
        else if (!(amount > 0) || pi.refunded + amount > pi.amount) [status, body] = [400, { error: { type: 'invalid_request_error', code: 'charge_already_refunded' } }];
        else {
          pi.refunded += amount;
          const r: StripeRefund = { id: `re_${refunds.length + 1}`, amount, currency: pi.currency, status: m.faults.forceRefundStatus ?? 'succeeded', payment_intent: pi.id,
            metadata: { airlock_action_id: f.get('metadata[airlock_action_id]') ?? '' }, created: Date.now() + refunds.length };
          refunds.push(r);
          [status, body] = [200, { ...r, object: 'refund' }];
          if (m.faults.fail500Once) {
            m.faults.fail500Once = false;
            [status, body] = [500, { error: { type: 'api_error' } }]; // executed, but the client sees 500 (saved for the key)
          }
        }
        // Stripe saves results once execution began; validation failures are not saved. Our 400 here is post-validation.
        if (idem && status !== 404) saved.set(idem, { at: Date.now(), status, body, params });
        if (m.faults.hangMs) await new Promise((r) => setTimeout(r, m.faults.hangMs));
        return reply(status, body);
      }
      mp = null;
      return reply(404, { error: { type: 'invalid_request_error' } });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  m.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  m.close = () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); });
  return m;
}

interface ZdTicket { id: number; subject: string; description: string; status: string; priority: string | null; requester_id: number; updated_at: string }

export interface ZendeskMock {
  url: string;
  credential: string;
  tickets: Map<number, ZdTicket>;
  users: Map<number, { id: number; email: string }>;
  updates: { id: number; ticket: Record<string, unknown> }[];
  touch(id: number): void;
  close(): Promise<void>;
}

export async function startZendeskMock(credential = 'agent@corp.example/token:zdtesttoken'): Promise<ZendeskMock> {
  const tickets = new Map<number, ZdTicket>();
  const users = new Map<number, { id: number; email: string }>();
  const updates: ZendeskMock['updates'] = [];
  let clock = Date.parse('2026-02-01T00:00:00Z');
  const stamp = () => new Date((clock += 1000)).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const m: ZendeskMock = {
    url: '', credential, tickets, users, updates,
    touch: (id) => { const t = tickets.get(id); if (t) t.updated_at = stamp(); },
    close: async () => {},
  };
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const reply = (status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      if (req.headers['authorization'] !== `Basic ${Buffer.from(credential).toString('base64')}`) return reply(401, { error: 'Couldn\'t authenticate you' });
      const url = new URL(req.url ?? '/', 'http://x');
      const mt = /^\/api\/v2\/tickets\/(\d+)\.json$/.exec(url.pathname);
      const mu = /^\/api\/v2\/users\/(\d+)\.json$/.exec(url.pathname);
      if (req.method === 'GET' && mu) {
        const u = users.get(Number(mu[1]));
        return u ? reply(200, { user: u }) : reply(404, null);
      }
      if (mt) {
        const t = tickets.get(Number(mt[1]));
        if (!t) return reply(404, null);
        if (req.method === 'GET') return reply(200, { ticket: t });
        if (req.method === 'PUT') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as { ticket?: Record<string, unknown> };
          const u = body.ticket ?? {};
          if ('safe_update' in u && u['updated_stamp'] !== t.updated_at) return reply(409, null);
          for (const k of ['status', 'priority'] as const) if (typeof u[k] === 'string') (t as unknown as Record<string, unknown>)[k] = u[k];
          t.updated_at = stamp();
          updates.push({ id: t.id, ticket: u });
          return reply(200, { ticket: t });
        }
      }
      return reply(404, null);
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  m.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  m.close = () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); });
  // seed stamp
  m.touch(0);
  return m;
}
