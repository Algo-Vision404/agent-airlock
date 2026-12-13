/**
 * Writes a .env with throwaway values for local `docker compose`. Generated per checkout, gitignored,
 * never committed. Refuses to overwrite an existing .env.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';

if (existsSync('.env')) {
  console.error('.env already exists; delete it first if you want new values');
  process.exit(1);
}
const hex = (n: number) => randomBytes(n).toString('hex');
async function pair() {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { extractable: true });
  return { pub: JSON.stringify(await exportJWK(publicKey)), priv: JSON.stringify(await exportJWK(privateKey)) };
}
const sts = await pair();
const host = await pair();
const agent = await pair();
const idp = await pair();
const approverIdp = await pair();
const cp = generateKeyPairSync('ed25519');
const pemLine = (pem: string) => pem.trim().replace(/\n/g, '\\n'); // one line in .env; the services restore newlines
const keyA = `key-${hex(12)}`;
const keyB = `key-${hex(12)}`;
const keyService = `key-${hex(12)}`;

const lines = {
  POSTGRES_PASSWORD: hex(16),
  AIRLOCK_APP_DB_PASSWORD: hex(16),
  AIRLOCK_VERIFIER_DB_PASSWORD: hex(16),
  AIRLOCK_STS_DB_PASSWORD: hex(16),
  AIRLOCK_APPROVER_DB_PASSWORD: hex(16),
  AIRLOCK_SIGNER_DB_PASSWORD: hex(16),
  // Dev only: in production the checkpoint key is a non-exportable KMS key.
  AIRLOCK_CHECKPOINT_PRIVATE_PEM: pemLine(cp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
  AIRLOCK_CHECKPOINT_PUBLIC_PEM: pemLine(cp.publicKey.export({ type: 'spki', format: 'pem' }).toString()),
  AIRLOCK_APPROVALS_URL: 'http://127.0.0.1:8082',
  AIRLOCK_SLACK_SIGNING_SECRET: hex(16),
  AIRLOCK_TOKEN_ISSUER: 'https://sts.airlock.local',
  AIRLOCK_STS_TOKEN_ENDPOINT: 'http://127.0.0.1:8081/oauth/token',
  AIRLOCK_TOKEN_AUDIENCE: 'https://gateway.airlock.local',
  AIRLOCK_TOKEN_PUBLIC_JWK: sts.pub,
  AIRLOCK_STS_SIGNING_JWK: sts.priv,
  // Dev only: `pnpm dev:token` signs gateway tokens directly, bypassing the exchange. Remove for real use.
  AIRLOCK_DEV_TOKEN_PRIVATE_JWK: sts.priv,
  // Dev only: keys of the seeded host, agent workload and identity provider, used by `pnpm dev:exchange`.
  AIRLOCK_DEV_HOST_PUBLIC_JWK: host.pub,
  AIRLOCK_DEV_HOST_PRIVATE_JWK: host.priv,
  AIRLOCK_DEV_AGENT_PUBLIC_JWK: agent.pub,
  AIRLOCK_DEV_AGENT_PRIVATE_JWK: agent.priv,
  AIRLOCK_DEV_IDP_PUBLIC_JWK: idp.pub,
  AIRLOCK_DEV_IDP_PRIVATE_JWK: idp.priv,
  // Dev only: the approver identity provider, used by pnpm smoke to sign in as the seeded approver.
  AIRLOCK_DEV_APPROVER_IDP_PUBLIC_JWK: approverIdp.pub,
  AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK: approverIdp.priv,
  AIRLOCK_PSEUDONYM_KEY: hex(32),
  AIRLOCK_LOCAL_WRAP_KEY: hex(32),
  MOCK_KEY_A: keyA,
  MOCK_KEY_B: keyB,
  MOCK_KEY_SERVICE: keyService,
  AIRLOCK_SECRET_SRV_TICKETING: keyService,
  AIRLOCK_SECRET_SRV_BILLING: keyService,
  AIRLOCK_SECRET_CRED_A: keyA,
  AIRLOCK_SECRET_CRED_B: keyB,
  AIRLOCK_SECRET_OUTBOX: 'local',
  AIRLOCK_EMAIL_HOLD_SECONDS: '5',
};
writeFileSync('.env', Object.entries(lines).map(([k, v]) => `${k}='${v}'`).join('\n') + '\n', { mode: 0o600 });
console.log('wrote .env');
