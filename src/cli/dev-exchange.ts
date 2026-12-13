/**
 * Plays the trusted host for development: signs a host assertion, an agent workload assertion and an
 * IdP token with the dev keys from .env, then performs a real RFC 8693 exchange and prints the gateway
 * token. In production these three proofs come from three different parties.
 * Usage: dev-exchange <tenant a|b> <role support_lead|support_agent> <task ref> [scope...]
 */
import { randomUUID } from 'node:crypto';
import { importJWK, SignJWT, type JWK } from 'jose';

const [tenantShort = 'a', role = 'support_lead', taskRef = `ticket-${randomUUID()}`, ...scope] = process.argv.slice(2);
const tenant = `t-${tenantShort}`;
const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is required`);
  return v;
};
const key = (k: string) => importJWK(JSON.parse(env(k)) as JWK, 'EdDSA');
const endpoint = env('AIRLOCK_STS_TOKEN_ENDPOINT');
const now = Math.floor(Date.now() / 1000);
const sign = (claims: Record<string, unknown>, k: Awaited<ReturnType<typeof key>>, iss: string, sub: string, aud: string, ttl: number, kid?: string) =>
  new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', ...(kid ? { kid } : {}) }).setIssuer(iss).setSubject(sub).setAudience(aud)
    .setJti(randomUUID()).setIssuedAt(now).setExpirationTime(now + ttl).sign(k);

const form = new URLSearchParams({
  grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
  client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
  client_assertion: await sign({ tenant }, await key('AIRLOCK_DEV_HOST_PRIVATE_JWK'), `host:${tenant}/dev-host`, 'dev-host', endpoint, 60),
  actor_token: await sign({}, await key('AIRLOCK_DEV_AGENT_PRIVATE_JWK'), `agent:${tenant}/agent-${tenantShort}`, `agent-${tenantShort}`, endpoint, 60),
  actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  subject_token: await sign({ roles: [role] }, await key('AIRLOCK_DEV_IDP_PRIVATE_JWK'), 'https://idp.airlock.local', `dev-user-${role}`, 'airlock-sts', 3600, 'dev-idp'),
  subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  audience: env('AIRLOCK_TOKEN_AUDIENCE'),
  scope: (scope.length ? scope : ['ticket_get', 'payment_get', 'refund_create', 'ticket_update', 'email_send']).join(' '),
  airlock_template: 'support',
  airlock_task_ref: taskRef,
});
const res = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form });
const body = (await res.json()) as { access_token?: string; error?: string };
if (!res.ok || !body.access_token) {
  console.error(`exchange refused: ${res.status} ${body.error ?? ''}`);
  process.exit(1);
}
process.stdout.write(body.access_token + '\n');
