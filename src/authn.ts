import { jwtVerify, type JWTVerifyGetKey, type KeyObject, type CryptoKey, type JWK } from 'jose';
import type { Pool } from './db.js';

/** Hard ceiling on token lifetime (ADR-0004). Enforced here whatever the issuer signed. */
export const MAX_TOKEN_LIFETIME_SECONDS = 300;

export interface Principal {
  tenantId: string;
  agentId: string;
  initiatorId: string;
  taskId: string;
  grantId: string;
  allowedTools: readonly string[];
  /** Numeric limits from the grant, e.g. money_per_call_minor. A missing limit means zero. */
  limits: Readonly<Record<string, number>>;
  grantExpiresAt: Date;
}

/** Thrown for any authentication failure. The message is for logs only and never goes to the client. */
export class AuthError extends Error {
  constructor(readonly reason: string) {
    super(reason);
  }
}

/** Thrown when authentication could not be decided (database down). The caller answers 503. Nothing runs. */
export class AuthUnavailable extends Error {}

export interface TokenVerifierOptions {
  issuer: string;
  /** This gateway's identifier. Tokens minted for any other audience are refused. */
  audience: string;
  key: CryptoKey | KeyObject | JWK | Uint8Array | JWTVerifyGetKey;
  clockToleranceSeconds?: number;
}

export interface VerifiedClaims {
  initiatorId: string;
  agentId: string;
  tenantId: string;
  taskId: string;
  grantId: string;
  jti: string;
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 && v.length <= 200 ? v : undefined);

export class TokenVerifier {
  constructor(private readonly opts: TokenVerifierOptions) {}

  async verify(token: string): Promise<VerifiedClaims> {
    let payload;
    try {
      const key = this.opts.key as Parameters<typeof jwtVerify>[1];
      const r = await jwtVerify(token, key, {
        issuer: this.opts.issuer,
        audience: this.opts.audience,
        algorithms: ['EdDSA'],
        requiredClaims: ['exp', 'iat', 'jti', 'sub'],
        clockTolerance: this.opts.clockToleranceSeconds ?? 5,
      });
      payload = r.payload;
    } catch {
      throw new AuthError('token_invalid');
    }
    const { exp, iat } = payload;
    if (typeof exp !== 'number' || typeof iat !== 'number') throw new AuthError('token_times');
    if (exp - iat > MAX_TOKEN_LIFETIME_SECONDS) throw new AuthError('token_lifetime_too_long');
    if (iat > Math.floor(Date.now() / 1000) + (this.opts.clockToleranceSeconds ?? 5)) throw new AuthError('token_from_future');

    const act = payload['act'];
    const agentId = act && typeof act === 'object' ? str((act as Record<string, unknown>)['sub']) : undefined;
    const initiatorId = str(payload.sub);
    const tenantId = str(payload['tenant']);
    const taskId = str(payload['task']);
    const grantId = str(payload['grant']);
    const jti = str(payload.jti);
    if (!agentId || !initiatorId || !tenantId || !taskId || !grantId || !jti) throw new AuthError('claims_missing');
    return { agentId, initiatorId, tenantId, taskId, grantId, jti };
  }
}

/**
 * Bind verified claims to current database state. A token is only a pointer. The agent, task, grant
 * and tenant must all exist, agree with each other, be active and unexpired right now.
 */
export async function loadPrincipal(pool: Pool, claims: VerifiedClaims): Promise<Principal> {
  let row;
  try {
    const r = await pool.query<{
      allowed_tools: string[];
      limits: Record<string, unknown>;
      expires_at: Date;
      live: boolean;
      revoked: boolean;
      g_agent: string;
      g_init: string;
      g_task: string;
      t_agent: string;
      t_init: string;
      t_status: string;
      a_status: string;
      te_status: string;
    }>(
      `SELECT g.allowed_tools, g.limits, g.expires_at, (g.expires_at > now()) AS live, (g.revoked_at IS NOT NULL) AS revoked,
              g.agent_id AS g_agent, g.initiator_id AS g_init, g.task_id AS g_task,
              t.agent_id AS t_agent, t.initiator_id AS t_init, t.status AS t_status,
              a.status AS a_status, te.status AS te_status
         FROM grants g
         JOIN tasks t   ON t.tenant_id = g.tenant_id AND t.id = g.task_id
         JOIN agents a  ON a.tenant_id = g.tenant_id AND a.id = g.agent_id
         JOIN tenants te ON te.id = g.tenant_id
        WHERE g.tenant_id = $1 AND g.id = $2`,
      [claims.tenantId, claims.grantId],
    );
    row = r.rows[0];
  } catch {
    throw new AuthUnavailable('database unavailable');
  }
  if (!row) throw new AuthError('grant_unknown');
  if (!row.live || row.revoked) throw new AuthError('grant_inactive');
  if (row.te_status !== 'active' || row.a_status !== 'active' || row.t_status !== 'open')
    throw new AuthError('principal_inactive');
  if (row.g_agent !== claims.agentId || row.t_agent !== claims.agentId) throw new AuthError('agent_mismatch');
  if (row.g_init !== claims.initiatorId || row.t_init !== claims.initiatorId) throw new AuthError('initiator_mismatch');
  if (row.g_task !== claims.taskId) throw new AuthError('task_mismatch');
  return {
    tenantId: claims.tenantId,
    agentId: claims.agentId,
    initiatorId: claims.initiatorId,
    taskId: claims.taskId,
    grantId: claims.grantId,
    allowedTools: row.allowed_tools,
    limits: Object.fromEntries(
      Object.entries(row.limits ?? {}).filter((e): e is [string, number] => Number.isSafeInteger(e[1]) && (e[1] as number) >= 0),
    ),
    grantExpiresAt: row.expires_at,
  };
}

export function bearerFrom(header: string | undefined): string | undefined {
  if (!header) return undefined;
  const m = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(header);
  return m ? m[1] : undefined;
}
