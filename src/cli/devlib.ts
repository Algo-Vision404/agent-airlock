/**
 * Development helper: plays the trusted host for a token exchange using the dev keys from .env.
 * In production the three proofs (host, agent workload, initiator) come from three different parties.
 */
import { randomUUID } from 'node:crypto';
import { importJWK, SignJWT, type JWK } from 'jose';

const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is required`);
  return v;
};

export const ALL_DEV_TOOLS = ['ticket_get', 'payment_get', 'refund_create', 'ticket_update', 'email_send'];

export async function devExchange(tenantShort: string, role: string, taskRef: string, scope: string[] = ALL_DEV_TOOLS): Promise<string> {
  const tenant = `t-${tenantShort}`;
  const key = (k: string) => importJWK(JSON.parse(env(k)) as JWK, 'EdDSA');
  const endpoint = env('AIRLOCK_STS_TOKEN_ENDPOINT');
  const now = Math.floor(Date.now() / 1000);
  const sign = async (claims: Record<string, unknown>, k: string, iss: string, sub: string, aud: string, ttl: number, kid?: string) =>
    new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', ...(kid ? { kid } : {}) }).setIssuer(iss).setSubject(sub).setAudience(aud)
      .setJti(randomUUID()).setIssuedAt(now).setExpirationTime(now + ttl).sign(await key(k));
  const form = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: await sign({ tenant }, 'AIRLOCK_DEV_HOST_PRIVATE_JWK', `host:${tenant}/dev-host`, 'dev-host', endpoint, 60),
    actor_token: await sign({}, 'AIRLOCK_DEV_AGENT_PRIVATE_JWK', `agent:${tenant}/agent-${tenantShort}`, `agent-${tenantShort}`, endpoint, 60),
    actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
    subject_token: await sign({ roles: [role] }, 'AIRLOCK_DEV_IDP_PRIVATE_JWK', 'https://idp.airlock.local', `dev-user-${role}`, 'airlock-sts', 3600, 'dev-idp'),
    subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
    audience: env('AIRLOCK_TOKEN_AUDIENCE'),
    scope: scope.join(' '),
    airlock_template: 'support',
    airlock_task_ref: taskRef,
  });
  const res = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form });
  const body = (await res.json()) as { access_token?: string; error?: string };
  if (!res.ok || !body.access_token) throw new Error(`exchange refused: ${res.status} ${body.error ?? ''}`);
  return body.access_token;
}
