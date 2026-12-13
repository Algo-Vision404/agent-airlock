import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { StripeConnector } from '../src/connectors/stripe.js';
import { ZendeskConnector } from '../src/connectors/zendesk.js';

/**
 * Live sandbox checks. Skipped unless credentials are set; never run in CI without them.
 *  - STRIPE_TEST_SECRET_KEY (must be sk_test_...). Creates a small test-mode PaymentIntent and refunds it.
 *  - ZENDESK_SANDBOX_URL, ZENDESK_SANDBOX_CREDENTIAL ("email/token:token"), ZENDESK_SANDBOX_TICKET_ID.
 */
const stripeKey = process.env['STRIPE_TEST_SECRET_KEY'];
const zdUrl = process.env['ZENDESK_SANDBOX_URL'];
const zdCred = process.env['ZENDESK_SANDBOX_CREDENTIAL'];
const zdTicket = process.env['ZENDESK_SANDBOX_TICKET_ID'];

describe.skipIf(!stripeKey)('Stripe test mode (live)', () => {
  it('refunds a test-mode payment once, replays the same key, and finds it by metadata', async () => {
    expect(stripeKey!.startsWith('sk_test_')).toBe(true);
    const pi = await fetch('https://api.stripe.com/v1/payment_intents', {
      method: 'POST',
      headers: { authorization: `Bearer ${stripeKey}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ amount: '500', currency: 'usd', payment_method: 'pm_card_visa', confirm: 'true', 'automatic_payment_methods[enabled]': 'true', 'automatic_payment_methods[allow_redirects]': 'never' }).toString(),
    }).then((r) => r.json() as Promise<{ id: string }>);
    const s = new StripeConnector();
    const base = { endpoint: 'native:stripe', credential: stripeKey!, timeoutMs: 15_000 };
    const key = randomUUID();
    const facts = await s.call({ ...base, toolName: 'payment_get', args: { payment_id: pi.id }, idempotencyKey: randomUUID() });
    expect(facts).toMatchObject({ kind: 'ok', structured: { amount_minor: 500, currency: 'USD' } });
    const args = { payment_id: pi.id, amount_minor: 100, currency: 'USD', reason: 'requested_by_customer' };
    const one = await s.call({ ...base, toolName: 'refund_create', args, idempotencyKey: key });
    const two = await s.call({ ...base, toolName: 'refund_create', args, idempotencyKey: key });
    expect(one.kind).toBe('ok');
    expect(two).toEqual(one);
    expect(await s.call({ ...base, toolName: 'refund_lookup', args: { payment_id: pi.id, idempotency_key: key }, idempotencyKey: randomUUID() })).toMatchObject({ structured: { found: true } });
  }, 60_000);
});

describe.skipIf(!zdUrl || !zdCred || !zdTicket)('Zendesk sandbox (live)', () => {
  it('reads a ticket and refuses an update with a stale stamp', async () => {
    const z = new ZendeskConnector();
    const base = { endpoint: `native:zendesk:${zdUrl}`, credential: zdCred!, timeoutMs: 15_000, idempotencyKey: randomUUID() };
    const t = await z.call({ ...base, toolName: 'ticket_get', args: { ticket_id: zdTicket } });
    expect(t.kind).toBe('ok');
    const stale = await z.call({ ...base, toolName: 'ticket_update', args: { ticket_id: zdTicket, priority: 'low', expected_updated_at: '2000-01-01T00:00:00Z' } });
    expect(stale).toMatchObject({ kind: 'tool_error', structured: { conflict: true } });
  }, 60_000);
});
