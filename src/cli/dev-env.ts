/**
 * Writes a .env with throwaway values for local `docker compose`. Generated per checkout, gitignored,
 * never committed. Refuses to overwrite an existing .env.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { exportJWK, generateKeyPair } from 'jose';

if (existsSync('.env')) {
  console.error('.env already exists; delete it first if you want new values');
  process.exit(1);
}
const hex = (n: number) => randomBytes(n).toString('hex');
const { publicKey, privateKey } = await generateKeyPair('EdDSA', { extractable: true });
const pub = JSON.stringify(await exportJWK(publicKey));
const priv = JSON.stringify(await exportJWK(privateKey));
const keyA = `key-${hex(12)}`;
const keyB = `key-${hex(12)}`;
const keyService = `key-${hex(12)}`;

const lines = {
  POSTGRES_PASSWORD: hex(16),
  AIRLOCK_APP_DB_PASSWORD: hex(16),
  AIRLOCK_VERIFIER_DB_PASSWORD: hex(16),
  AIRLOCK_TOKEN_ISSUER: 'https://sts.airlock.local',
  AIRLOCK_TOKEN_AUDIENCE: 'https://gateway.airlock.local',
  AIRLOCK_TOKEN_PUBLIC_JWK: pub,
  // Dev only: lets `pnpm dev:token` mint agent tokens. A real deployment has no private key here.
  AIRLOCK_DEV_TOKEN_PRIVATE_JWK: priv,
  AIRLOCK_PSEUDONYM_KEY: hex(32),
  AIRLOCK_LOCAL_WRAP_KEY: hex(32),
  AIRLOCK_STS_DB_PASSWORD: hex(16),
  MOCK_TICKETING_KEY_A: keyA,
  MOCK_TICKETING_KEY_B: keyB,
  MOCK_TICKETING_KEY_SERVICE: keyService,
  AIRLOCK_SECRET_SRV_TICKETING: keyService,
  AIRLOCK_SECRET_CRED_A: keyA,
  AIRLOCK_SECRET_CRED_B: keyB,
};
writeFileSync(
  '.env',
  Object.entries(lines)
    .map(([k, v]) => `${k}='${v}'`)
    .join('\n') + '\n',
  { mode: 0o600 },
);
console.log('wrote .env');
