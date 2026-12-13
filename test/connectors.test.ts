import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { ConnectorError } from '../src/connector.js';
import { contractJsonSchema, getContract } from '../src/contracts.js';
import { STRIPE_API_VERSION, STRIPE_TOOLS, StripeConnector } from '../src/connectors/stripe.js';
import { ZENDESK_TOOLS, ZendeskConnector } from '../src/connectors/zendesk.js';
import { startStripeMock, startZendeskMock, type StripeMock, type ZendeskMock } from '../src/mocks/rest.js';
import { handleToolCall } from '../src/pipeline.js';
import { hashUpstreamDefinition, registerTool } from '../src/registry.js';
import { createWorld, DEFAULT_POLICY, type World } from './helpers/world.js';

/**
 * The Stripe and Zendesk connectors against REST mocks that implement the documented behaviour they rely
 * on, then end to end through the gateway. Live sandbox tests are in live.test.ts and run only with keys.
 */
let stripe: StripeMock;
let zd: ZendeskMock;
let w: World;
const STRIPE_KEY = 'sk_test_mockkey123';

beforeAll(async () => {
  stripe = await startStripeMock(STRIPE_KEY, 'acct_mock_a');
  zd = await startZendeskMock('agent@corp.example/token:zdtesttoken');
  stripe.payments.set('pi_A1', { id: 'pi_A1', amount: 5000, currency: 'usd', email: 'dana@example.com', refunded: 0 });
  stripe.payments.set('pi_A2', { id: 'pi_A2', amount: 5000, currency: 'usd', email: 'eli@example.com', refunded: 0 });
  zd.users.set(7, { id: 7, email: 'fay@example.com' });
  zd.tickets.set(501, { id: 501, subject: 'Broken', description: 'It broke', status: 'open', priority: 'normal', requester_id: 7, updated_at: '2026-02-01T00:00:10Z' });

  const policy = `${DEFAULT_POLICY}
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"stripe_payment_get");
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"stripe_refund_create")
  when { context.args has amount_minor && context.args.amount_minor <= 2000 };
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"zd_ticket_get");
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"zd_ticket_update");`;
  w = await createWorld({
    adminUrl: inject('pgAdminUrl'), policyText: policy, config: { driftCheckMaxAgeMs: 0 },
    extraSecrets: { 'stripe-a': STRIPE_KEY, 'zd-a': zd.credential },
  });
  await w.db.owner.query(
    `INSERT INTO tool_servers(id, kind, endpoint, credential_ref) VALUES ('stripe','native',$1,'stripe-a'), ('zendesk','native',$2,'zd-a')`,
    [`native:stripe:${stripe.url}`, `native:zendesk:${zd.url}`],
  );
  await w.db.owner.query(
    `INSERT INTO downstream_accounts(tenant_id, server_id, account_ref, credential_ref) VALUES ('t-a','stripe','acct_mock_a','stripe-a'), ('t-a','zendesk',$1,'zd-a')`,
    [new URL(zd.url).host],
  );
  const reg = async (server: string, defs: typeof STRIPE_TOOLS, upstream: string, gateway: string, contractId: string, extra: Record<string, unknown> = {}) => {
    const live = defs.find((d) => d.name === upstream)!;
    await registerTool(w.db.owner, {
      serverId: server, name: upstream, gatewayName: gateway, inputSchema: contractJsonSchema(getContract(contractId)!),
      description: live.description ?? '', upstreamHash: hashUpstreamDefinition(live), contractId, risk: 'read', category: 'other',
      acceptedBy: 'reviewer@test', ...extra,
    });
  };
  await reg('stripe', STRIPE_TOOLS, 'payment_get', 'stripe_payment_get', 'payment_get.v1', { category: 'money' });
  await reg('stripe', STRIPE_TOOLS, 'refund_create', 'stripe_refund_create', 'refund_create.v1', {
    risk: 'irreversible', category: 'money', identityFields: ['/payment_id'], dedupeMode: 'effect', approvalRole: 'refund_approver',
    reconciliationSpec: { idempotency_support: 'by_key', non_execution_proof: ['explicit_rejection', 'key_lookup_after_horizon'], key_retention_seconds: 82_800, horizon_seconds: 120 },
  });
  await reg('zendesk', ZENDESK_TOOLS, 'ticket_get', 'zd_ticket_get', 'ticket_get.v1', { category: 'ticket' });
  await reg('zendesk', ZENDESK_TOOLS, 'ticket_update', 'zd_ticket_update', 'ticket_update.v1', {
    risk: 'reversible', category: 'ticket', identityFields: ['/ticket_id', 'keys:'], dedupeMode: 'unresolved',
    reconciliationSpec: { idempotency_support: 'read_to_verify', non_execution_proof: ['explicit_rejection', 'fenced'], horizon_seconds: 30 },
  });
});
afterAll(async () => {
  await w.close();
  await stripe.close();
  await zd.close();
});

const call = (c: StripeConnector | ZendeskConnector, endpoint: string, credential: string, toolName: string, args: Record<string, unknown>, key = randomUUID()) =>
  c.call({ endpoint, credential, toolName, args, idempotencyKey: key, timeoutMs: 3000 });

describe('Stripe connector (against a mock of the documented API)', () => {
  const s = new StripeConnector();
  const ep = () => `native:stripe:${stripe.url}`;

  it('refuses live keys and malformed keys before sending anything', async () => {
    const before = stripe.requests.length;
    await expect(call(s, ep(), 'sk_live_abc123', 'payment_get', { payment_id: 'pi_A1' })).rejects.toMatchObject({ phase: 'before_send' });
    await expect(call(s, ep(), 'not-a-key', 'payment_get', { payment_id: 'pi_A1' })).rejects.toMatchObject({ phase: 'before_send' });
    expect(stripe.requests.length).toBe(before);
    await expect(call(new StripeConnector({ allowLiveKeys: true }), ep(), 'sk_live_abc123', 'payment_get', { payment_id: 'pi_A1' })).resolves.toMatchObject({ kind: 'tool_error' }); // 401 from the mock
  });

  it('maps a PaymentIntent into payment facts, with the key\'s account', async () => {
    const r = await call(s, ep(), STRIPE_KEY, 'payment_get', { payment_id: 'pi_A1' });
    expect(r).toMatchObject({ kind: 'ok', structured: { id: 'pi_A1', account: 'acct_mock_a', amount_minor: 5000, refunded_minor: 0, currency: 'USD', customer_email: 'dana@example.com' } });
  });

  it('sends the Idempotency-Key, the pinned API version and our action id as metadata; same key replays', async () => {
    const key = randomUUID();
    const one = await call(s, ep(), STRIPE_KEY, 'refund_create', { payment_id: 'pi_A2', amount_minor: 300, currency: 'USD', reason: 'requested_by_customer' }, key);
    const two = await call(s, ep(), STRIPE_KEY, 'refund_create', { payment_id: 'pi_A2', amount_minor: 300, currency: 'USD', reason: 'requested_by_customer' }, key);
    expect(one).toMatchObject({ kind: 'ok', structured: { amount_minor: 300, currency: 'USD', status: 'succeeded' } });
    expect(two).toEqual(one);
    expect(stripe.refunds.filter((r) => r.payment_intent === 'pi_A2')).toHaveLength(1);
    expect(stripe.refunds.at(-1)!.metadata['airlock_action_id']).toBe(key);
    expect(stripe.requests.filter((q) => q.idempotencyKey === key)).toHaveLength(2);
    expect(STRIPE_API_VERSION).toBe('2026-11-18.endive');
  });

  it('a 500 after execution is ambiguous: replayed for the key, so the lookup by metadata is what proves it', async () => {
    const key = randomUUID();
    stripe.faults.fail500Once = true;
    const args = { payment_id: 'pi_A2', amount_minor: 200, currency: 'USD', reason: 'requested_by_customer' };
    await expect(call(s, ep(), STRIPE_KEY, 'refund_create', args, key)).rejects.toBeInstanceOf(ConnectorError);
    await expect(call(s, ep(), STRIPE_KEY, 'refund_create', args, key)).rejects.toMatchObject({ phase: 'after_send' }); // Stripe replays the saved 500
    const found = await call(s, ep(), STRIPE_KEY, 'refund_lookup', { payment_id: 'pi_A2', idempotency_key: key });
    expect(found).toMatchObject({ kind: 'ok', structured: { found: true, refund: { amount_minor: 200 } } });
    expect(await call(s, ep(), STRIPE_KEY, 'refund_lookup', { payment_id: 'pi_A2', idempotency_key: randomUUID() })).toMatchObject({ structured: { found: false } });
  });

  it('shows why same-key retries stop at the key window: once forgotten, the same key refunds again', async () => {
    const key = randomUUID();
    const args = { payment_id: 'pi_A2', amount_minor: 100, currency: 'USD', reason: 'requested_by_customer' };
    await call(s, ep(), STRIPE_KEY, 'refund_create', args, key);
    stripe.keyRetentionMs = 0; // Stripe forgets keys after at least 24 hours
    try {
      await call(s, ep(), STRIPE_KEY, 'refund_create', args, key);
    } finally {
      stripe.keyRetentionMs = 24 * 3600_000;
    }
    expect(stripe.refunds.filter((r) => r.metadata['airlock_action_id'] === key)).toHaveLength(2);
  });

  it('a 4xx (over-refund) and a failed refund are rejections with no money moved', async () => {
    expect(await call(s, ep(), STRIPE_KEY, 'refund_create', { payment_id: 'pi_A2', amount_minor: 999_999, currency: 'USD', reason: 'duplicate' })).toMatchObject({ kind: 'tool_error', structured: { http: 400 } });
    stripe.faults.forceRefundStatus = 'failed';
    try {
      expect(await call(s, ep(), STRIPE_KEY, 'refund_create', { payment_id: 'pi_A1', amount_minor: 10, currency: 'USD', reason: 'duplicate' })).toMatchObject({ kind: 'tool_error', structured: { error: 'refund_failed' } });
    } finally {
      delete stripe.faults.forceRefundStatus;
    }
  });

  it('end to end through the gateway: facts, dedupe, budget and the downstream refund', async () => {
    const t = await w.addTask(w.a, 'stripe-e2e', { tools: ['stripe_payment_get', 'stripe_refund_create'] });
    const p = await w.principal(t);
    const before = stripe.refunds.length;
    const r = await handleToolCall(w.deps, p, 'stripe_refund_create', { payment_id: 'pi_A1', amount_minor: 1500, currency: 'USD', reason: 'requested_by_customer' });
    expect(r).toMatchObject({ kind: 'ok', structured: { payment_id: 'pi_A1', amount_minor: 1500 } });
    expect(await handleToolCall(w.deps, p, 'stripe_refund_create', { payment_id: 'pi_A1', amount_minor: 1500, currency: 'USD', reason: 'requested_by_customer' })).toMatchObject({ kind: 'duplicate' });
    expect(stripe.refunds.length - before).toBe(1);
    expect(stripe.refunds.at(-1)!.metadata['airlock_action_id']).toBe((r as { actionId: string }).actionId);
  });

  it('denies when the tenant\'s Stripe key belongs to a different account than configured', async () => {
    await w.db.owner.query(`UPDATE downstream_accounts SET account_ref = 'acct_someone_else' WHERE tenant_id = 't-a' AND server_id = 'stripe'`);
    try {
      const t = await w.addTask(w.a, 'stripe-wrong-acct', { tools: ['stripe_refund_create'] });
      expect(await handleToolCall(w.deps, await w.principal(t), 'stripe_refund_create', { payment_id: 'pi_A2', amount_minor: 100, currency: 'USD', reason: 'duplicate' }))
        .toMatchObject({ kind: 'denied', code: 'RESOURCE_UNAVAILABLE' });
    } finally {
      await w.db.owner.query(`UPDATE downstream_accounts SET account_ref = 'acct_mock_a' WHERE tenant_id = 't-a' AND server_id = 'stripe'`);
    }
  });
});

describe('Zendesk connector (against a mock of the documented API)', () => {
  const z = new ZendeskConnector();
  const ep = () => `native:zendesk:${zd.url}`;

  it('reads a ticket and its requester email, with the subdomain as account', async () => {
    const r = await call(z, ep(), zd.credential, 'ticket_get', { ticket_id: '501' });
    expect(r).toMatchObject({ kind: 'ok', structured: { id: '501', account: new URL(zd.url).host, status: 'open', requester_email: 'fay@example.com', updated_at: '2026-02-01T00:00:10Z' } });
  });

  it('sends safe_update with updated_stamp; a changed ticket is a 409 rejection with nothing applied', async () => {
    const stale = await call(z, ep(), zd.credential, 'ticket_update', { ticket_id: '501', status: 'pending', expected_updated_at: '2020-01-01T00:00:00Z' });
    expect(stale).toMatchObject({ kind: 'tool_error', structured: { conflict: true } });
    expect(zd.tickets.get(501)!.status).toBe('open');
    const okR = await call(z, ep(), zd.credential, 'ticket_update', { ticket_id: '501', status: 'pending', expected_updated_at: zd.tickets.get(501)!.updated_at });
    expect(okR).toMatchObject({ kind: 'ok', structured: { ticket_id: '501', applied: { status: 'pending' } } });
    expect(zd.updates.at(-1)!.ticket).toMatchObject({ safe_update: true, status: 'pending' });
  });

  it('end to end: the gateway fills the fence from its own read, never from the agent', async () => {
    const t = await w.addTask(w.a, 'zd-e2e', { tools: ['zd_ticket_get', 'zd_ticket_update'] });
    const p = await w.principal(t);
    expect(await handleToolCall(w.deps, p, 'zd_ticket_update', { ticket_id: '501', status: 'solved', expected_updated_at: 'x' })).toMatchObject({ code: 'ARGS_INVALID' });
    const stamp = zd.tickets.get(501)!.updated_at;
    expect(await handleToolCall(w.deps, p, 'zd_ticket_update', { ticket_id: '501', status: 'solved' })).toMatchObject({ kind: 'ok' });
    expect(zd.updates.at(-1)!.ticket).toMatchObject({ safe_update: true, updated_stamp: stamp, status: 'solved' });
  });
});
