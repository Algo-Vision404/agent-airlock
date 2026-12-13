import { importJWK, type JWK } from 'jose';
import { DEFAULT_CONFIG, type PipelineConfig } from './pipeline.js';

export interface GatewayConfig {
  env: 'development' | 'test' | 'production';
  port: number;
  databaseUrl: string;
  tokenIssuer: string;
  tokenAudience: string;
  tokenPublicKey: Awaited<ReturnType<typeof importJWK>>;
  pseudonymMaster: Buffer;
  /** Development stand-in for a KMS wrapping key. Production must use a KMS-backed KeyService. */
  localWrapKey: Buffer;
  pipeline: PipelineConfig;
}

function req(env: NodeJS.ProcessEnv, name: string): string {
  const v = env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}

function int(env: NodeJS.ProcessEnv, name: string, dflt: number): number {
  const v = env[name];
  if (v === undefined) return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${name} must be a positive integer`);
  return n;
}

/** Load and validate configuration. Any problem stops startup: a misconfigured gateway must not serve. */
export async function loadConfig(env: NodeJS.ProcessEnv = process.env): Promise<GatewayConfig> {
  const e = env['AIRLOCK_ENV'] ?? 'production';
  if (e !== 'development' && e !== 'test' && e !== 'production') throw new Error('AIRLOCK_ENV is invalid');
  const jwk = JSON.parse(req(env, 'AIRLOCK_TOKEN_PUBLIC_JWK')) as JWK;
  if (jwk.d) throw new Error('AIRLOCK_TOKEN_PUBLIC_JWK must be a public key');
  const key = Buffer.from(req(env, 'AIRLOCK_PSEUDONYM_KEY'), 'hex');
  if (key.length < 32) throw new Error('AIRLOCK_PSEUDONYM_KEY must be at least 32 bytes of hex');
  const wrap = Buffer.from(req(env, 'AIRLOCK_LOCAL_WRAP_KEY'), 'hex');
  if (wrap.length !== 32) throw new Error('AIRLOCK_LOCAL_WRAP_KEY must be 32 bytes of hex');
  if (e === 'production') throw new Error('no production KeyService is configured yet; refusing to start in production');
  return {
    env: e,
    port: int(env, 'PORT', 8080),
    databaseUrl: req(env, 'AIRLOCK_DATABASE_URL'),
    tokenIssuer: req(env, 'AIRLOCK_TOKEN_ISSUER'),
    tokenAudience: req(env, 'AIRLOCK_TOKEN_AUDIENCE'),
    tokenPublicKey: await importJWK(jwk, 'EdDSA'),
    pseudonymMaster: key,
    localWrapKey: wrap,
    pipeline: {
      decisionDeadlineMs: int(env, 'AIRLOCK_DECISION_DEADLINE_MS', DEFAULT_CONFIG.decisionDeadlineMs),
      dispatchTimeoutMs: int(env, 'AIRLOCK_DISPATCH_TIMEOUT_MS', DEFAULT_CONFIG.dispatchTimeoutMs),
      driftCheckMaxAgeMs: int(env, 'AIRLOCK_DRIFT_CHECK_MAX_AGE_MS', DEFAULT_CONFIG.driftCheckMaxAgeMs),
      maxResultBytes: int(env, 'AIRLOCK_MAX_RESULT_BYTES', DEFAULT_CONFIG.maxResultBytes),
      approvalTtlMs: int(env, 'AIRLOCK_APPROVAL_TTL_MS', DEFAULT_CONFIG.approvalTtlMs),
      // Only development has a relay (it logs, sends nothing). No production provider is wired yet.
      emailEnabled: e === 'development',
    },
  };
}
