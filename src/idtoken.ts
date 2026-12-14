/**
 * Verification of a person's ID token from a tenant's registered approver IdP (approver_idps). Used by the
 * approver web login and by the operator CLIs. The audience differs by purpose, so a token minted for
 * one cannot be used for the other: approvals use `audience`, operators use `operator_audience` (an IdP
 * with no operator audience cannot sign in operators at all).
 */
import { createLocalJWKSet, decodeJwt, jwtVerify, type JWK } from 'jose';
import type { Pool } from './db.js';

export type IdTokenPurpose = 'approver_login' | 'operator';

export type IdTokenCheck =
  | { ok: true; issuer: string; subject: string; jti?: string; expiresAt: Date }
  | { ok: false; reason: string };

export async function verifyPersonIdToken(
  pool: Pool,
  tenant: string,
  token: string,
  purpose: IdTokenPurpose,
  maxAgeSeconds: number,
): Promise<IdTokenCheck> {
  let iss = '';
  try {
    iss = String(decodeJwt(token).iss ?? '');
  } catch {
    /* fall through: unknown issuer */
  }
  const idp = (
    await pool.query<{ issuer: string; audience: string; operator_audience: string | null; jwks: { keys: JWK[] } }>(
      'SELECT issuer, audience, operator_audience, jwks FROM approver_idps WHERE tenant_id = $1 AND issuer = $2',
      [tenant, iss],
    )
  ).rows[0];
  // An Airlock agent token lands here: its issuer is not an approver IdP.
  if (!idp) return { ok: false, reason: 'unknown_issuer' };
  const audience = purpose === 'operator' ? idp.operator_audience : idp.audience;
  if (!audience) return { ok: false, reason: 'operators_not_enabled_for_idp' };
  try {
    const { payload } = await jwtVerify(token, createLocalJWKSet(idp.jwks), {
      issuer: idp.issuer,
      audience,
      algorithms: ['EdDSA', 'ES256', 'RS256'],
      // Operator tokens are single use, so they must carry an id.
      requiredClaims: purpose === 'operator' ? ['exp', 'iat', 'sub', 'jti'] : ['exp', 'iat', 'sub'],
      maxTokenAge: maxAgeSeconds,
      clockTolerance: 5,
    });
    return {
      ok: true,
      issuer: idp.issuer,
      subject: String(payload.sub),
      ...(typeof payload.jti === 'string' ? { jti: payload.jti } : {}),
      expiresAt: new Date(Number(payload.exp) * 1000),
    };
  } catch (e) {
    return { ok: false, reason: (e as { code?: string }).code ?? 'invalid_token' };
  }
}
