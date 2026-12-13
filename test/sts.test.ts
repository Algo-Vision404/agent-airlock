import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey } from 'jose';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { MAX_TOKEN_LIFETIME_SECONDS } from '../src/authn.js';
import {
  ACCESS_TOKEN_TYPE, CLIENT_ASSERTION_TYPE, createStsServer, intersect, JWT_TYPE, TOKEN_EXCHANGE, TokenService, type ExchangeResult,
} from '../src/sts.js';
import { AUDIENCE, ISSUER } from './helpers/tokens.js';
import { createWorld, denial, events, type World } from './helpers/world.js';

/**
 * Token exchange (RFC 8693, ADR-0004). The token service signs with the same key the test gateway trusts,
 * so tokens it issues are used against the real gateway below.
 */
let w: World;
let sts: TokenService;
const STS = 'https://sts.airlock.test/token';
const IDP = 'https://idp.example.test';
const keys: Record<'host' | 'agent' | 'idp' | 'otherIdp', { publicKey: CryptoKey; privateKey: CryptoKey }> = {} as never;

beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
  for (const k of ['host', 'agent', 'idp', 'otherIdp'] as const) keys[k] = await generateKeyPair('EdDSA', { extractable: true });
  const o = w.db.owner;
  await o.query(`UPDATE agents SET ceiling = $1, workload_identity = $2 WHERE tenant_id = 't-a' AND id = 'agent-a'`, [
    { tools: ['ticket_get', 'payment_get', 'refund_create'], limits: { money_per_call_minor: 4000 } },
    { kind: 'jwk', jwk: await exportJWK(keys.agent.publicKey) },
  ]);
  await o.query(`INSERT INTO hosts(tenant_id, id, public_jwk, allowed_agents, allowed_templates, status) VALUES ('t-a','helpdesk',$1,ARRAY['agent-a'],ARRAY['support-refunds'],'active')`, [
    await exportJWK(keys.host.publicKey),
  ]);
  await o.query(`INSERT INTO identity_providers(tenant_id, issuer, audience, jwks) VALUES ('t-a',$1,'airlock-sts',$2)`, [
    IDP,
    { keys: [{ ...(await exportJWK(keys.idp.publicKey)), kid: 'idp-1', alg: 'EdDSA' }] },
  ]);
  await o.query(
    `INSERT INTO grant_templates(tenant_id, id, version, allowed_tools, limits, max_ttl_seconds, initiator_rights)
     VALUES ('t-a','support-refunds',1,ARRAY['ticket_get','payment_get','refund_create'],'{"money_per_call_minor":5000}',3600,$1)`,
    [{
      support_agent: { tools: ['ticket_get', 'payment_get'], limits: {} },
      support_lead: { tools: ['ticket_get', 'payment_get', 'refund_create'], limits: { money_per_call_minor: 3000 } },
    }],
  );
  sts = new TokenService({
    pool: w.db.sts, issuer: ISSUER, tokenEndpoint: STS, gatewayAudience: AUDIENCE, signingKey: w.issuer.privateKey,
    pseudonymMaster: w.deps.pseudonymMaster,
    log: (where, reason) => { if (process.env['AIRLOCK_TEST_LOG']) console.error('[sts]', where, reason); },
  });
});
afterAll(async () => w.close());

const now = () => Math.floor(Date.now() / 1000);
async function assertion(key: CryptoKey, iss: string, sub: string, extra: Record<string, unknown> = {}, aud = STS) {
  return new SignJWT(extra).setProtectedHeader({ alg: 'EdDSA' }).setIssuer(iss).setSubject(sub).setAudience(aud)
    .setJti(randomUUID()).setIssuedAt(now()).setExpirationTime(now() + 60).sign(key);
}
const hostAssertion = () => assertion(keys.host.privateKey, 'host:t-a/helpdesk', 'helpdesk', { tenant: 't-a' });
const actorToken = () => assertion(keys.agent.privateKey, 'agent:t-a/agent-a', 'agent-a');
async function idToken(roles: string[], o: { sub?: string; exp?: number; key?: CryptoKey; aud?: string; email?: string } = {}) {
  return new SignJWT({ roles, email: o.email ?? 'lead@corp.example' }).setProtectedHeader({ alg: 'EdDSA', kid: 'idp-1' })
    .setIssuer(IDP).setSubject(o.sub ?? 'user-123').setAudience(o.aud ?? 'airlock-sts')
    .setIssuedAt(now()).setExpirationTime(o.exp ?? now() + 3600).sign(o.key ?? keys.idp.privateKey);
}
async function form(over: Record<string, string | undefined> = {}) {
  const base: Record<string, string> = {
    grant_type: TOKEN_EXCHANGE,
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await hostAssertion(),
    subject_token: await idToken(['support_lead']),
    subject_token_type: JWT_TYPE,
    actor_token: await actorToken(),
    actor_token_type: JWT_TYPE,
    audience: AUDIENCE,
    scope: 'ticket_get refund_create',
    airlock_template: 'support-refunds',
    airlock_task_ref: `ticket-${randomUUID()}`,
  };
  const f = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...base, ...over })) if (v !== undefined) f.set(k, v);
  return f;
}
async function fails(f: URLSearchParams | Promise<URLSearchParams>, error: string) {
  await expect(sts.exchange(await f)).rejects.toMatchObject({ error });
}

describe('intersection', () => {
  it('is the set intersection of tools and the minimum of each limit, and refuses over-asking instead of trimming', () => {
    const r = intersect(
      { tools: ['a', 'b', 'c'], limits: { m: 4000, x: 1 } },
      { tools: ['a', 'b'], limits: { m: 3000 } },
      { tools: ['a', 'b', 'c'], limits: { m: 5000, x: 9 } },
      ['b', 'a'],
    );
    expect(r).toEqual({ tools: ['a', 'b'], limits: { m: 3000 } }); // x is missing from the initiator: absent means zero
    expect(intersect({ tools: ['a'], limits: {} }, { tools: ['a', 'b'], limits: {} }, { tools: ['a', 'b'], limits: {} }, ['a', 'b'])).toBeUndefined();
    expect(intersect({ tools: ['a'], limits: {} }, { tools: ['a'], limits: {} }, { tools: ['a'], limits: {} }, [])).toBeUndefined();
  });
});

describe('token exchange (RFC 8693)', () => {
  let issued: ExchangeResult;

  it('issues a short gateway token whose grant is the intersection, and the gateway accepts it', async () => {
    issued = await sts.exchange(await form());
    expect(issued.issued_token_type).toBe(ACCESS_TOKEN_TYPE);
    expect(issued.token_type).toBe('Bearer');
    expect(issued.expires_in).toBeLessThanOrEqual(MAX_TOKEN_LIFETIME_SECONDS);
    const g = await w.db.owner.query(`SELECT allowed_tools, limits, inputs FROM grants WHERE id = $1`, [issued.grant]);
    expect(g.rows[0].allowed_tools).toEqual(['refund_create', 'ticket_get']);
    expect(g.rows[0].limits).toEqual({ money_per_call_minor: 3000 }); // min(ceiling 4000, lead 3000, template 5000)

    const ok = await w.call(issued.access_token, 'ticket_get', { ticket_id: '1' });
    expect(ok.isError).toBeFalsy();
    // the grant's limit, not the template's, applies at the gateway
    const over = await w.call(issued.access_token, 'refund_create', { payment_id: 'pay_a1', amount_minor: 3500, currency: 'USD', reason: 'requested_by_customer' });
    expect(denial(over).code).toBe('LIMIT_EXCEEDED');
    // and payment_get, which the request did not ask for, is not in the grant
    expect(denial(await w.call(issued.access_token, 'payment_get', { payment_id: 'pay_a1' })).code).toBe('TOOL_NOT_PERMITTED');
  });

  it('puts a pseudonym, not the IdP subject or email, into the token, the task and the ledger', async () => {
    const claims = JSON.parse(Buffer.from(issued.access_token.split('.')[1]!, 'base64url').toString('utf8'));
    expect(claims.sub).toMatch(/^initiator_[0-9a-f]{32}$/);
    expect(claims.act).toEqual({ sub: 'agent-a' });
    expect(claims.aud).toBe(AUDIENCE);
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(300);
    const ledger = JSON.stringify(await events(w, 't-a'));
    expect(ledger).toContain(issued.grant);
    expect(ledger).not.toContain('user-123');
    expect(ledger).not.toContain('lead@corp.example');
  });

  it('refuses to widen: a support agent may not ask for refunds', async () => {
    await fails(form({ subject_token: await idToken(['support_agent']) }), 'invalid_scope');
  });

  it('refuses an initiator with no mapped role', async () => {
    await fails(form({ subject_token: await idToken(['intern']) }), 'invalid_scope');
  });

  it('refuses a tool outside the agent ceiling or the template, even for a lead', async () => {
    await fails(form({ scope: 'ticket_get wire_transfer' }), 'invalid_scope');
  });

  it('is idempotent per task reference and never widens on re-exchange', async () => {
    const ref = `ticket-${randomUUID()}`;
    const one = await sts.exchange(await form({ airlock_task_ref: ref, scope: 'ticket_get' }));
    const two = await sts.exchange(await form({ airlock_task_ref: ref, scope: 'ticket_get' }));
    expect(two.task).toBe(one.task);
    expect(two.grant).toBe(one.grant);
    await fails(form({ airlock_task_ref: ref, scope: 'ticket_get refund_create' }), 'invalid_scope');
    // a different initiator cannot take over someone else's task
    await fails(form({ airlock_task_ref: ref, scope: 'ticket_get', subject_token: await idToken(['support_lead'], { sub: 'user-999' }) }), 'invalid_grant');
  });

  it('rejects replayed host and actor assertions', async () => {
    const host = await hostAssertion();
    const actor = await actorToken();
    await sts.exchange(await form({ client_assertion: host, actor_token: actor }));
    await fails(form({ client_assertion: host }), 'invalid_client');
    await fails(form({ actor_token: actor }), 'invalid_grant');
  });

  it.each([
    ['an expired IdP token', async () => ({ subject_token: await idToken(['support_lead'], { exp: now() - 60 }) }), 'invalid_grant'],
    ['an IdP token signed by an unknown key', async () => ({ subject_token: await idToken(['support_lead'], { key: keys.otherIdp.privateKey }) }), 'invalid_grant'],
    ['an IdP token for another audience', async () => ({ subject_token: await idToken(['support_lead'], { aud: 'someone-else' }) }), 'invalid_grant'],
    ['an actor token signed by someone else', async () => ({ actor_token: await assertion(keys.host.privateKey, 'agent:t-a/agent-a', 'agent-a') }), 'invalid_grant'],
    ['an actor token for another audience', async () => ({ actor_token: await assertion(keys.agent.privateKey, 'agent:t-a/agent-a', 'agent-a', {}, 'https://other') }), 'invalid_grant'],
    ['a host assertion signed by the agent', async () => ({ client_assertion: await assertion(keys.agent.privateKey, 'host:t-a/helpdesk', 'helpdesk', { tenant: 't-a' }) }), 'invalid_client'],
    ['a host claiming another tenant', async () => ({ client_assertion: await assertion(keys.host.privateKey, 'host:t-b/helpdesk', 'helpdesk', { tenant: 't-b' }) }), 'invalid_client'],
    ['a template the host may not use', async () => ({ airlock_template: 'admin-everything' }), 'invalid_grant'],
    ['a token for another audience', async () => ({ audience: 'https://other-gateway' }), 'invalid_target'],
    ['a signed system event as initiator (not built yet)', async () => ({ subject_token_type: 'urn:airlock:token-type:signed-event' }), 'invalid_request'],
    ['a different grant type', async () => ({ grant_type: 'client_credentials' }), 'unsupported_grant_type'],
    ['a missing actor token', async () => ({ actor_token: undefined }), 'invalid_request'],
  ])('rejects %s', async (_n, over, error) => {
    await fails(form(await over()), error);
  });

  it('refuses an agent the host is not allowed to run, and a killed agent', async () => {
    await w.db.owner.query(`UPDATE hosts SET allowed_agents = '{}' WHERE id = 'helpdesk'`);
    try {
      await fails(form(), 'invalid_grant');
    } finally {
      await w.db.owner.query(`UPDATE hosts SET allowed_agents = ARRAY['agent-a'] WHERE id = 'helpdesk'`);
    }
    await w.db.owner.query(`UPDATE agents SET status = 'killed' WHERE tenant_id = 't-a' AND id = 'agent-a'`);
    try {
      await fails(form(), 'invalid_grant');
    } finally {
      await w.db.owner.query(`UPDATE agents SET status = 'active' WHERE tenant_id = 't-a' AND id = 'agent-a'`);
    }
  });

  it('caps the grant at the initiator session and the template', async () => {
    const r = await sts.exchange(await form({ subject_token: await idToken(['support_lead'], { exp: now() + 120 }) }));
    const g = await w.db.owner.query(`SELECT extract(epoch from expires_at)::bigint AS exp FROM grants WHERE id = $1`, [r.grant]);
    expect(Number(g.rows[0].exp)).toBeLessThanOrEqual(now() + 121);
    expect(r.expires_in).toBeLessThanOrEqual(121);
  });

  it('runs as a role that cannot change grants, agents or templates', async () => {
    await expect(w.db.sts.query(`UPDATE grants SET allowed_tools = ARRAY['x']`)).rejects.toThrow(/permission denied/);
    await expect(w.db.sts.query(`UPDATE agents SET ceiling = '{}'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.sts.query(`UPDATE grant_templates SET allowed_tools = ARRAY['x']`)).rejects.toThrow(/permission denied/);
    await expect(w.db.sts.query(`SELECT * FROM actions`)).rejects.toThrow(/permission denied/);
  });

  it('serves RFC 8693 over HTTP with form encoding and OAuth error bodies', async () => {
    const server = createStsServer(sts);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/oauth/token`;
    try {
      const ok = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: (await form()).toString() });
      expect(ok.status).toBe(200);
      expect(ok.headers.get('cache-control')).toBe('no-store');
      expect(((await ok.json()) as { access_token?: string }).access_token).toBeTruthy();
      const bad = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: (await form({ scope: 'wire_transfer' })).toString() });
      expect(bad.status).toBe(400);
      expect(await bad.json()).toEqual({ error: 'invalid_scope' });
      const json = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
      expect(json.status).toBe(400);
      await json.text();
    } finally {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
