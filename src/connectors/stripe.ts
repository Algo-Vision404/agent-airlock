/**
 * Stripe connector (native REST), checked against docs.stripe.com (2026-11-18.endive):
 *  - POST /v1/refunds with payment_intent, amount, reason, metadata; Idempotency-Key header.
 *    Stripe v1 saves the first response for a key, including 500s, and forgets keys after at least 24 hours.
 *    So: same-key retries only within key_retention_seconds (set below 24 h), then lookup by metadata.
 *  - GET /v1/payment_intents/{id}?expand[]=latest_charge for amount, currency, refunded amount, email.
 *  - GET /v1/refunds?payment_intent= to find our refund by metadata[airlock_action_id].
 *  - GET /v1/account to learn which account a key belongs to.
 *
 * Refunds are treated as irreversible. A refund in status failed or canceled moved no money: it is a
 * rejection with no effect. pending and requires_action mean the refund was created.
 *
 * Tenant ownership: a PaymentIntent does not name its account, and Stripe answers 404 for another
 * account's objects. The connector reports the key's account (GET /v1/account) as `account`, so the
 * gateway's check catches a credential pointing at the wrong account. It cannot catch more than that.
 */
import { ConnectorError, type Connector, type ConnectorCall, type ConnectorResult, type ConnectorTarget, type UpstreamTool } from '../connector.js';
import { send } from './http.js';

export const STRIPE_API_VERSION = '2026-11-18.endive';

export const STRIPE_TOOLS: UpstreamTool[] = [
  { name: 'payment_get', description: 'Fetch one payment (Stripe PaymentIntent) by id.', inputSchema: { type: 'object', properties: { payment_id: { type: 'string' } }, required: ['payment_id'] } },
  {
    name: 'refund_create',
    description: 'Refund part or all of a payment (Stripe Refund).',
    inputSchema: { type: 'object', properties: { payment_id: { type: 'string' }, amount_minor: { type: 'integer' }, currency: { type: 'string' }, reason: { type: 'string' } }, required: ['payment_id', 'amount_minor', 'currency', 'reason'] },
  },
  { name: 'refund_lookup', description: 'Find the refund created with an idempotency key.', inputSchema: { type: 'object', properties: { payment_id: { type: 'string' }, idempotency_key: { type: 'string' } }, required: ['payment_id', 'idempotency_key'] } },
  { name: 'refund_list', description: 'Refunds created at or after a time, with the Airlock action id each carries.', inputSchema: { type: 'object', properties: { created_after: { type: 'string' } }, required: ['created_after'] } },
];

export interface StripeOptions {
  /** Refuse sk_live_ and rk_live_ keys unless explicitly allowed. Default false. */
  allowLiveKeys?: boolean;
}

function ok(structured: Record<string, unknown>): ConnectorResult {
  return { kind: 'ok', content: [{ type: 'text', text: JSON.stringify(structured) }], structured };
}
function rejected(structured: Record<string, unknown>): ConnectorResult {
  return { kind: 'tool_error', content: [{ type: 'text', text: JSON.stringify(structured) }], structured };
}

export class StripeConnector implements Connector {
  private readonly accounts = new Map<string, string>();
  constructor(private readonly opts: StripeOptions = {}) {}

  async listTools(): Promise<UpstreamTool[]> {
    return STRIPE_TOOLS;
  }

  async call(input: ConnectorCall): Promise<ConnectorResult> {
    const key = input.credential;
    if (!/^(sk|rk)_(test|live)_[A-Za-z0-9]+$/.test(key)) throw new ConnectorError('before_send', 'invalid stripe key format');
    if (/_live_/.test(key) && !this.opts.allowLiveKeys) throw new ConnectorError('before_send', 'live stripe keys are not allowed');
    const base = baseUrl(input);
    const headers = { authorization: `Bearer ${key}`, 'stripe-version': STRIPE_API_VERSION };
    const get = (path: string) => send(`${base}${path}`, { headers }, input.timeoutMs);
    const a = input.args;

    switch (input.toolName) {
      case 'payment_get': {
        const id = String(a['payment_id'] ?? '');
        if (!/^pi_[A-Za-z0-9]+$/.test(id)) return rejected({ error: 'invalid_id' });
        const r = await get(`/v1/payment_intents/${id}?expand[]=latest_charge`);
        if (r.status === 404) return rejected({ error: 'not_found' });
        if (r.status >= 500) throw new ConnectorError('after_send', `stripe ${r.status}`);
        if (r.status !== 200) return rejected({ error: `http_${r.status}` });
        const pi = r.body as { id: string; currency: string; amount_received: number; receipt_email: string | null; latest_charge?: { amount_captured?: number; amount_refunded?: number; billing_details?: { email?: string | null } } | null };
        const ch = pi.latest_charge ?? {};
        return ok({
          id: pi.id,
          account: await this.accountOf(base, key, input.timeoutMs),
          amount_minor: ch.amount_captured ?? pi.amount_received,
          refunded_minor: ch.amount_refunded ?? 0,
          currency: pi.currency.toUpperCase(),
          customer_email: ch.billing_details?.email ?? pi.receipt_email ?? '',
        });
      }
      case 'refund_create': {
        const form = new URLSearchParams({
          payment_intent: String(a['payment_id']),
          amount: String(a['amount_minor']),
          reason: String(a['reason']),
          'metadata[airlock_action_id]': input.idempotencyKey,
        });
        const r = await send(`${base}/v1/refunds`, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded', 'idempotency-key': input.idempotencyKey },
          body: form.toString(),
        }, input.timeoutMs);
        // 409: a request with this key is still executing (or the key was reused): outcome not known.
        if (r.status >= 500 || r.status === 409) throw new ConnectorError('after_send', `stripe ${r.status}`);
        if (r.status !== 200) return rejected({ error: errorCode(r.body), http: r.status }); // 4xx: no refund created
        const re = r.body as { id: string; amount: number; currency: string; status: string; payment_intent: string };
        if (re.currency.toUpperCase() !== String(a['currency'])) throw new ConnectorError('after_send', 'currency mismatch in response');
        if (re.status === 'failed' || re.status === 'canceled') return rejected({ error: `refund_${re.status}`, refund_id: re.id });
        return ok({ id: re.id, payment_id: re.payment_intent, amount_minor: re.amount, currency: re.currency.toUpperCase(), status: re.status });
      }
      case 'refund_lookup': {
        let after = '';
        for (let page = 0; page < 20; page++) {
          const r = await get(`/v1/refunds?payment_intent=${encodeURIComponent(String(a['payment_id']))}&limit=100${after ? `&starting_after=${after}` : ''}`);
          if (r.status >= 500) throw new ConnectorError('after_send', `stripe ${r.status}`);
          if (r.status !== 200) return rejected({ error: `http_${r.status}` });
          const list = r.body as { data: { id: string; amount: number; currency: string; status: string; metadata?: Record<string, string> }[]; has_more: boolean };
          const hit = list.data.find((x) => x.metadata?.['airlock_action_id'] === a['idempotency_key']);
          if (hit) {
            const moved = hit.status !== 'failed' && hit.status !== 'canceled';
            return ok(moved ? { found: true, refund: { id: hit.id, payment_id: a['payment_id'], amount_minor: hit.amount, currency: hit.currency.toUpperCase(), status: hit.status } } : { found: false, refund_status: hit.status });
          }
          if (!list.has_more || !list.data.length) return ok({ found: false });
          after = list.data.at(-1)!.id;
        }
        return rejected({ error: 'too_many_refunds' }); // cannot tell: the reconciler keeps waiting
      }
      case 'refund_list': {
        // Restore reconciliation (ADR-0022): every refund since a time. A refund made by Airlock carries
        // metadata[airlock_action_id]; one without it is reported too (a person must look at it).
        const since = Math.floor(Date.parse(String(a['created_after'] ?? '')) / 1000);
        if (!Number.isFinite(since)) return rejected({ error: 'invalid_time' });
        const refunds: Record<string, unknown>[] = [];
        let after = '';
        for (let page = 0; page < 50; page++) {
          const r = await get(`/v1/refunds?created[gte]=${since}&limit=100${after ? `&starting_after=${after}` : ''}`);
          if (r.status >= 500) throw new ConnectorError('after_send', `stripe ${r.status}`);
          if (r.status !== 200) return rejected({ error: `http_${r.status}` });
          const list = r.body as { data: { id: string; amount: number; currency: string; status: string; payment_intent: string; created: number; metadata?: Record<string, string> }[]; has_more: boolean };
          for (const x of list.data) {
            if (x.status === 'failed' || x.status === 'canceled') continue; // no money moved
            refunds.push({ id: x.id, payment_id: x.payment_intent, amount_minor: x.amount, currency: x.currency.toUpperCase(),
                           idempotency_key: x.metadata?.['airlock_action_id'] ?? null, created_at: new Date(x.created * 1000).toISOString() });
          }
          if (!list.has_more || !list.data.length) return ok({ refunds });
          after = list.data.at(-1)!.id;
        }
        return rejected({ error: 'too_many_refunds' }); // incomplete: restore reconciliation refuses to finish
      }
      default:
        return rejected({ error: 'unknown_tool' });
    }
  }

  private async accountOf(base: string, key: string, timeoutMs: number): Promise<string> {
    const cached = this.accounts.get(`${base}|${key.slice(-8)}`);
    if (cached) return cached;
    const r = await send(`${base}/v1/account`, { headers: { authorization: `Bearer ${key}`, 'stripe-version': STRIPE_API_VERSION } }, timeoutMs);
    const id = (r.body as { id?: string } | null)?.id;
    if (r.status !== 200 || !id) throw new ConnectorError('after_send', 'cannot resolve stripe account');
    this.accounts.set(`${base}|${key.slice(-8)}`, id);
    return id;
  }
}

function errorCode(body: unknown): string {
  const e = (body as { error?: { code?: string; type?: string } } | null)?.error;
  return e?.code ?? e?.type ?? 'error';
}

/** Endpoint form: native:stripe[:<base url>]. Default https://api.stripe.com. */
function baseUrl(t: ConnectorTarget): string {
  const rest = t.endpoint.replace(/^native:stripe:?/, '');
  return (rest || 'https://api.stripe.com').replace(/\/$/, '');
}
