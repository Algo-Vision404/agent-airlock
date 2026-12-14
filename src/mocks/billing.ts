/**
 * Mock billing server (an MCP server) shaped after a card processor's refund API. Not Stripe: the real
 * Stripe connector is Phase 4 and will be checked against current Stripe docs.
 *
 * Behaviour that matters for the gateway:
 * - Refunds honour the idempotency key in `_meta["airlock/idempotency-key"]`: the same key returns the
 *   same refund and never refunds twice (like Stripe's Idempotency-Key header).
 * - A refund over the remaining amount, in the wrong currency, or on a payment of another account is
 *   rejected with no effect.
 * - `refunds` records every refund actually made, so tests can count real side effects.
 */
import * as z from 'zod';
import { serveMock, type MockBase } from './serve.js';

export interface MockPayment {
  id: string;
  account: string;
  customer_email: string;
  amount_minor: number;
  currency: string;
  refunded_minor: number;
}

export interface MockRefund {
  id: string;
  payment_id: string;
  amount_minor: number;
  currency: string;
  idempotency_key: string | undefined;
  created_at?: string;
}

export interface MockBilling extends MockBase {
  payments: Map<string, MockPayment>;
  refunds: MockRefund[];
}

export async function startMockBilling(opts: { port?: number; host?: string } = {}): Promise<MockBilling> {
  const payments = new Map<string, MockPayment>();
  const refunds: MockRefund[] = [];
  const byKey = new Map<string, MockRefund>();

  const base = await serveMock(
    'mock-billing',
    (server, ctx) => {
      server.registerTool(
        'payment_get',
        {
          description: 'Fetch one payment by id.',
          inputSchema: z.object({ payment_id: z.string() }),
          outputSchema: z.object({
            id: z.string(),
            account: z.string(),
            customer_email: z.string(),
            amount_minor: z.number(),
            currency: z.string(),
            refunded_minor: z.number(),
          }),
        },
        async ({ payment_id }) => {
          const c = ctx();
          const p = payments.get(payment_id);
          await c.settle();
          if (!p || (!c.faults.permissive && p.account !== c.account))
            return { isError: true, content: [{ type: 'text', text: 'payment not found' }] };
          return { content: [{ type: 'text', text: JSON.stringify(p) }], structuredContent: { ...p } };
        },
      );
      server.registerTool(
        'refund_lookup',
        {
          description: 'Find the refund created with an idempotency key, if any.',
          inputSchema: z.object({ payment_id: z.string(), idempotency_key: z.string() }),
        },
        async ({ payment_id, idempotency_key }) => {
          const c = ctx();
          const p = payments.get(payment_id);
          if (!p || p.account !== c.account) return { isError: true, content: [{ type: 'text', text: 'payment not found' }] };
          const r = refunds.find((x) => x.payment_id === payment_id && x.idempotency_key === idempotency_key);
          const out = r ? { found: true, refund: { id: r.id, payment_id, amount_minor: r.amount_minor, currency: r.currency } } : { found: false };
          return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
        },
      );
      server.registerTool(
        'refund_list',
        {
          description: 'Refunds of this account created at or after a time, with the idempotency key each was made with.',
          inputSchema: z.object({ created_after: z.string() }),
        },
        async ({ created_after }) => {
          const c = ctx();
          const since = Date.parse(created_after);
          if (!Number.isFinite(since)) return { isError: true, content: [{ type: 'text', text: 'bad time' }] };
          const mine = refunds.filter((r) => payments.get(r.payment_id)?.account === c.account && Date.parse(r.created_at ?? '') >= since);
          const out = { refunds: mine.map((r) => ({ id: r.id, payment_id: r.payment_id, amount_minor: r.amount_minor, currency: r.currency, idempotency_key: r.idempotency_key ?? null, created_at: r.created_at })) };
          return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
        },
      );
      server.registerTool(
        'refund_create',
        {
          description: 'Refund part or all of a payment.',
          inputSchema: z.object({
            payment_id: z.string(),
            amount_minor: z.number().int(),
            currency: z.string(),
            reason: z.string(),
          }),
          outputSchema: z.object({ id: z.string(), payment_id: z.string(), amount_minor: z.number(), currency: z.string() }),
        },
        async ({ payment_id, amount_minor, currency }) => {
          const c = ctx();
          const once = () => refundOnce(c, payment_id, amount_minor, currency);
          const first = once();
          if (c.faults.duplicateDelivery) once(); // the same request again: the idempotency key must absorb it
          await c.settle(); // a hang here is "timeout after success": the refund exists
          return first;
        },
      );
    },
    opts,
  );

  type ToolOut = { isError?: boolean; content: { type: 'text'; text: string }[]; structuredContent?: Record<string, unknown> };
  function refundOnce(c: { account: string; idempotencyKey: string | undefined }, payment_id: string, amount_minor: number, currency: string): ToolOut {
          const prior = c.idempotencyKey ? byKey.get(c.idempotencyKey) : undefined;
          if (prior) {
            const { idempotency_key: _p, ...again } = prior;
            return { content: [{ type: 'text', text: JSON.stringify(again) }], structuredContent: again };
          }
          const p = payments.get(payment_id);
          const reject = (why: string) => ({ isError: true, content: [{ type: 'text' as const, text: why }] });
          if (!p || p.account !== c.account) return reject('payment not found');
          if (currency !== p.currency) return reject('currency mismatch');
          if (amount_minor <= 0 || p.refunded_minor + amount_minor > p.amount_minor) return reject('amount exceeds refundable');
          p.refunded_minor += amount_minor;
          const r: MockRefund = {
            id: `re_${refunds.length + 1}`,
            payment_id,
            amount_minor,
            currency,
            idempotency_key: c.idempotencyKey,
            created_at: new Date().toISOString(),
          };
          refunds.push(r);
          if (c.idempotencyKey) byKey.set(c.idempotencyKey, r);
          const { idempotency_key: _k, created_at: _t, ...out } = r;
          return { content: [{ type: 'text' as const, text: JSON.stringify(out) }], structuredContent: out };
  }
  return { ...base, payments, refunds };
}
