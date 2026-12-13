/**
 * Token exchange (RFC 8693), ADR-0004. A registered host trades
 *   - its own client assertion (RFC 7523 private_key_jwt),
 *   - the agent workload's assertion (actor_token), and
 *   - the initiator's IdP token (subject_token)
 * for a short-lived gateway token bound to one task and one grant. The grant is the intersection of the
 * agent's ceiling, the initiator's rights, the task template and the requested scope.
 *
 * Runs on its own listener with its own signing key and database role (airlock_sts). The model never sees
 * any of these inputs; the host does.
 *
 * Not built yet: initiators proven by signed system events (ticketing webhooks). Such requests are refused.
 */
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { randomUUID } from 'node:crypto';
import { decodeJwt, importJWK, jwtVerify, createLocalJWKSet, SignJWT, type CryptoKey, type JWK, type JWTPayload } from 'jose';
import { hmacSha256, pseudonym } from './canonical.js';
import { tx, type Client, type Pool } from './db.js';
import { appendEvent } from './ledger.js';
import { MAX_TOKEN_LIFETIME_SECONDS } from './authn.js';

export const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
export const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
export const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
export const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

export interface StsOptions {
  pool: Pool;
  /** This service's issuer identifier: the `iss` of tokens it mints. */
  issuer: string;
  /** This service's token endpoint URL. Host and actor assertions must name it (or the issuer) as audience (RFC 7523 section 3). */
  tokenEndpoint: string;
  /** The gateway's audience. The only audience this service mints for. */
  gatewayAudience: string;
  signingKey: CryptoKey;
  pseudonymMaster: Buffer;
  /** Max age of host and actor assertions. */
  assertionMaxAgeSeconds?: number;
  now?: () => number;
  /** Reason codes for refused exchanges (jose error codes, replay, lookup misses). Never token contents. */
  log?: (where: string, reason: string) => void;
}

type OAuthError = 'invalid_request' | 'invalid_client' | 'invalid_grant' | 'invalid_scope' | 'invalid_target' | 'unsupported_grant_type' | 'temporarily_unavailable';
export class ExchangeError extends Error {
  constructor(readonly error: OAuthError, readonly status = 400) {
    super(error);
  }
}

export interface ExchangeResult {
  access_token: string;
  issued_token_type: typeof ACCESS_TOKEN_TYPE;
  token_type: 'Bearer';
  expires_in: number;
  task: string;
  grant: string;
}

type Limits = Record<string, number>;
interface Rights {
  tools: string[];
  limits: Limits;
}

function asLimits(v: unknown): Limits {
  const out: Limits = {};
  if (v && typeof v === 'object')
    for (const [k, n] of Object.entries(v as Record<string, unknown>)) if (Number.isSafeInteger(n) && (n as number) >= 0) out[k] = n as number;
  return out;
}
function asTools(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

/** Numeric limits: the minimum where every operand names the key. A key missing from any operand is absent (zero). */
function minLimits(...ls: Limits[]): Limits {
  const keys = ls.reduce<string[]>((acc, l, i) => (i === 0 ? Object.keys(l) : acc.filter((k) => k in l)), []);
  return Object.fromEntries(keys.map((k) => [k, Math.min(...ls.map((l) => l[k]!))]));
}

export function intersect(ceiling: Rights, initiator: Rights, template: Rights, requested: string[]): { tools: string[]; limits: Limits } | undefined {
  const allowed = new Set(ceiling.tools.filter((t) => initiator.tools.includes(t) && template.tools.includes(t)));
  if (requested.length === 0 || requested.some((t) => !allowed.has(t))) return undefined; // over-asking is refused, never trimmed
  return { tools: [...new Set(requested)].sort(), limits: minLimits(ceiling.limits, initiator.limits, template.limits) };
}

export class TokenService {
  private readonly maxAge: number;
  private readonly now: () => number;

  constructor(private readonly o: StsOptions) {
    this.maxAge = o.assertionMaxAgeSeconds ?? 120;
    this.now = o.now ?? (() => Math.floor(Date.now() / 1000));
  }

  async exchange(form: URLSearchParams): Promise<ExchangeResult> {
    const one = (k: string): string => {
      const v = form.getAll(k);
      if (v.length !== 1 || !v[0]) throw new ExchangeError('invalid_request');
      return v[0];
    };
    if (one('grant_type') !== TOKEN_EXCHANGE) throw new ExchangeError('unsupported_grant_type');
    if (one('client_assertion_type') !== CLIENT_ASSERTION_TYPE) throw new ExchangeError('invalid_client', 401);
    if (one('audience') !== this.o.gatewayAudience) throw new ExchangeError('invalid_target');
    const subjectType = one('subject_token_type');
    if (subjectType !== JWT_TYPE && subjectType !== ID_TOKEN_TYPE) throw new ExchangeError('invalid_request'); // signed events: not built
    if (one('actor_token_type') !== JWT_TYPE) throw new ExchangeError('invalid_request');
    const requested = one('scope').split(' ').filter(Boolean);
    const templateId = one('airlock_template');
    const taskRef = one('airlock_task_ref');
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(taskRef) || !/^[A-Za-z0-9._-]{1,64}$/.test(templateId)) throw new ExchangeError('invalid_request');

    return tx(this.o.pool, async (c) => {
      const host = await this.verifyHost(c, one('client_assertion'));
      const agent = await this.verifyActor(c, host.tenant, one('actor_token'));
      if (!host.allowedAgents.includes(agent.id) || !host.allowedTemplates.includes(templateId)) throw new ExchangeError('invalid_grant');
      const init = await this.verifySubject(c, host.tenant, one('subject_token'));

      const tpl = (
        await c.query<{ version: number; allowed_tools: string[]; limits: unknown; max_ttl_seconds: number; initiator_rights: Record<string, { tools?: unknown; limits?: unknown }> }>(
          `SELECT version, allowed_tools, limits, max_ttl_seconds, initiator_rights FROM grant_templates
            WHERE tenant_id = $1 AND id = $2 AND active ORDER BY version DESC LIMIT 1`,
          [host.tenant, templateId],
        )
      ).rows[0];
      if (!tpl) throw new ExchangeError('invalid_grant');

      // Initiator rights: the union over the initiator's roles, as the template maps them.
      const roleRights = init.roles.map((r) => tpl.initiator_rights[r]).filter((x) => !!x);
      if (!roleRights.length) throw new ExchangeError('invalid_scope');
      const initiator: Rights = {
        tools: [...new Set(roleRights.flatMap((r) => asTools(r.tools)))],
        limits: roleRights.reduce<Limits>((acc, r) => {
          for (const [k, n] of Object.entries(asLimits(r.limits))) acc[k] = Math.max(acc[k] ?? 0, n);
          return acc;
        }, {}),
      };
      const granted = intersect(agent.ceiling, initiator, { tools: tpl.allowed_tools, limits: asLimits(tpl.limits) }, requested);
      if (!granted) throw new ExchangeError('invalid_scope');

      const now = this.now();
      const initiatorId = pseudonym(hmacSha256(this.o.pseudonymMaster, `pseudonym:${host.tenant}`), 'initiator', `${init.issuer}\u0000${init.subject}`);

      // Task creation is idempotent on (host, external ref). A repeat exchange for the same task gets the
      // same grant and cannot widen it.
      const existing = (
        await c.query<{ id: string; agent_id: string; initiator_id: string; template_id: string; status: string }>(
          `SELECT id, agent_id, initiator_id, template_id, status FROM tasks WHERE tenant_id = $1 AND host_id = $2 AND external_ref = $3`,
          [host.tenant, host.id, taskRef],
        )
      ).rows[0];
      let taskId: string;
      let grantId: string;
      let grantExp: number;
      if (existing) {
        if (existing.agent_id !== agent.id || existing.initiator_id !== initiatorId || existing.template_id !== templateId || existing.status !== 'open')
          throw new ExchangeError('invalid_grant');
        const g = (
          await c.query<{ id: string; allowed_tools: string[]; exp: number }>(
            `SELECT id, allowed_tools, extract(epoch from expires_at)::bigint AS exp FROM grants
              WHERE tenant_id = $1 AND task_id = $2 AND revoked_at IS NULL AND expires_at > now() ORDER BY issued_at DESC LIMIT 1`,
            [host.tenant, existing.id],
          )
        ).rows[0];
        if (!g || requested.some((t) => !g.allowed_tools.includes(t))) throw new ExchangeError('invalid_scope');
        taskId = existing.id;
        grantId = g.id;
        grantExp = Number(g.exp);
      } else {
        taskId = `task_${randomUUID()}`;
        grantId = `grant_${randomUUID()}`;
        grantExp = Math.min(now + tpl.max_ttl_seconds, init.exp);
        if (grantExp <= now) throw new ExchangeError('invalid_grant');
        await c.query(
          `INSERT INTO tasks(tenant_id, id, agent_id, initiator_id, initiator_kind, status, host_id, external_ref,
                             template_id, template_version, initiator_issuer, initiator_subject)
           VALUES ($1,$2,$3,$4,'idp_user','open',$5,$6,$7,$8,$9,$10)`,
          [host.tenant, taskId, agent.id, initiatorId, host.id, taskRef, templateId, tpl.version, init.issuer, init.subject],
        );
        await c.query(
          `INSERT INTO grants(tenant_id, id, agent_id, task_id, initiator_id, allowed_tools, resource_scope, limits, inputs, expires_at)
           VALUES ($1,$2,$3,$4,$5,$6,'{}',$7,$8, to_timestamp($9))`,
          [host.tenant, grantId, agent.id, taskId, initiatorId, granted.tools, granted.limits,
           { ceiling: agent.ceiling, initiator, template: { id: templateId, version: tpl.version }, requested }, grantExp],
        );
        await appendEvent(c, host.tenant, null, 'grant.issued', {
          grant: grantId,
          task: taskId,
          agent: agent.id,
          initiator: initiatorId,
          host: host.id,
          template: templateId,
          template_version: tpl.version,
          tools: granted.tools,
          limits: granted.limits,
          expires_at: grantExp,
        });
      }

      const exp = Math.min(now + MAX_TOKEN_LIFETIME_SECONDS, grantExp);
      if (exp <= now) throw new ExchangeError('invalid_grant');
      const access_token = await new SignJWT({ tenant: host.tenant, task: taskId, grant: grantId, act: { sub: agent.id } })
        .setProtectedHeader({ alg: 'EdDSA', typ: 'at+jwt' })
        .setIssuer(this.o.issuer)
        .setAudience(this.o.gatewayAudience)
        .setSubject(initiatorId)
        .setJti(randomUUID())
        .setIssuedAt(now)
        .setExpirationTime(exp)
        .sign(this.o.signingKey);
      return { access_token, issued_token_type: ACCESS_TOKEN_TYPE, token_type: 'Bearer', expires_in: exp - now, task: taskId, grant: grantId };
    });
  }

  /** Verify a short assertion and burn its jti, so it cannot be replayed. */
  private async verifyAssertion(c: Client, token: string, key: Parameters<typeof jwtVerify>[1], expectIss: string): Promise<JWTPayload> {
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, key, {
        issuer: expectIss,
        audience: [this.o.issuer, this.o.tokenEndpoint],
        algorithms: ['EdDSA', 'ES256'],
        requiredClaims: ['exp', 'iat', 'jti'],
        maxTokenAge: this.maxAge,
        clockTolerance: 5,
        currentDate: new Date(this.now() * 1000),
      }));
    } catch (e) {
      this.o.log?.(`assertion:${expectIss.split(':')[0]}`, (e as { code?: string }).code ?? 'error');
      throw new ExchangeError('invalid_grant');
    }
    const ins = await c.query(
      `INSERT INTO sts_replay(issuer, jti, expires_at) VALUES ($1,$2, to_timestamp($3)) ON CONFLICT DO NOTHING`,
      [expectIss, String(payload.jti), payload.exp],
    );
    if (!ins.rowCount) {
      this.o.log?.(`assertion:${expectIss.split(':')[0]}`, 'replay');
      throw new ExchangeError('invalid_grant'); // replay
    }
    return payload;
  }

  private async verifyHost(c: Client, assertion: string) {
    const claimed = safeDecode(assertion);
    const tenant = typeof claimed?.['tenant'] === 'string' ? claimed['tenant'] : '';
    const sub = typeof claimed?.sub === 'string' ? claimed.sub : '';
    const row = (
      await c.query<{ public_jwk: JWK; allowed_agents: string[]; allowed_templates: string[] }>(
        `SELECT public_jwk, allowed_agents, allowed_templates FROM hosts WHERE tenant_id = $1 AND id = $2 AND status = 'active'`,
        [tenant, sub],
      )
    ).rows[0];
    if (!row) throw new ExchangeError('invalid_client', 401);
    const key = await importJWK(row.public_jwk, row.public_jwk.alg ?? 'EdDSA').catch(() => undefined);
    if (!key) throw new ExchangeError('invalid_client', 401);
    const p = await this.verifyAssertion(c, assertion, key, `host:${tenant}/${sub}`).catch(() => {
      throw new ExchangeError('invalid_client', 401);
    });
    if (p.sub !== sub || p['tenant'] !== tenant) throw new ExchangeError('invalid_client', 401);
    return { tenant, id: sub, allowedAgents: row.allowed_agents, allowedTemplates: row.allowed_templates };
  }

  private async verifyActor(c: Client, tenant: string, assertion: string) {
    const sub = typeof safeDecode(assertion)?.sub === 'string' ? (safeDecode(assertion)!.sub as string) : '';
    const row = (
      await c.query<{ workload_identity: { kind?: string; jwk?: JWK }; ceiling: { tools?: unknown; limits?: unknown }; status: string }>(
        `SELECT workload_identity, ceiling, status FROM agents WHERE tenant_id = $1 AND id = $2`,
        [tenant, sub],
      )
    ).rows[0];
    if (!row || row.status !== 'active' || row.workload_identity?.kind !== 'jwk' || !row.workload_identity.jwk) throw new ExchangeError('invalid_grant');
    const jwk = row.workload_identity.jwk;
    const key = await importJWK(jwk, jwk.alg ?? 'EdDSA').catch(() => undefined);
    if (!key) throw new ExchangeError('invalid_grant');
    const p = await this.verifyAssertion(c, assertion, key, `agent:${tenant}/${sub}`);
    if (p.sub !== sub) throw new ExchangeError('invalid_grant');
    return { id: sub, ceiling: { tools: asTools(row.ceiling?.tools), limits: asLimits(row.ceiling?.limits) } };
  }

  private async verifySubject(c: Client, tenant: string, token: string) {
    const iss = typeof safeDecode(token)?.iss === 'string' ? (safeDecode(token)!.iss as string) : '';
    const idp = (
      await c.query<{ issuer: string; audience: string; jwks: { keys: JWK[] }; roles_claim: string }>(
        'SELECT issuer, audience, jwks, roles_claim FROM identity_providers WHERE tenant_id = $1 AND issuer = $2',
        [tenant, iss],
      )
    ).rows[0];
    if (!idp) throw new ExchangeError('invalid_grant');
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, createLocalJWKSet(idp.jwks), {
        issuer: idp.issuer,
        audience: idp.audience,
        algorithms: ['EdDSA', 'ES256', 'RS256'],
        requiredClaims: ['exp', 'sub'],
        clockTolerance: 5,
        currentDate: new Date(this.now() * 1000),
      }));
    } catch {
      throw new ExchangeError('invalid_grant');
    }
    const roles = payload[idp.roles_claim];
    return {
      issuer: idp.issuer,
      subject: String(payload.sub),
      exp: Number(payload.exp),
      roles: Array.isArray(roles) ? roles.filter((r): r is string => typeof r === 'string') : [],
    };
  }
}

function safeDecode(t: string): JWTPayload | undefined {
  try {
    return decodeJwt(t);
  } catch {
    return undefined;
  }
}

/** HTTP face: POST /oauth/token, application/x-www-form-urlencoded, per RFC 8693 section 2. */
export function createStsServer(svc: TokenService): Server {
  const server = createServer((req: IncomingMessage, res) => {
    void (async () => {
      const send = (status: number, body: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', connection: 'close' }).end(JSON.stringify(body));
      if (req.url !== '/oauth/token' || req.method !== 'POST') return send(404, { error: 'not_found' });
      if (!(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded')) return send(400, { error: 'invalid_request' });
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const ch of req) {
        size += (ch as Buffer).length;
        if (size > 32 * 1024) return send(413, { error: 'invalid_request' });
        chunks.push(ch as Buffer);
      }
      try {
        return send(200, await svc.exchange(new URLSearchParams(Buffer.concat(chunks).toString('utf8'))));
      } catch (e) {
        if (e instanceof ExchangeError) return send(e.status, { error: e.error });
        return send(503, { error: 'temporarily_unavailable' });
      }
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end();
    });
  });
  server.requestTimeout = 15_000;
  return server;
}
