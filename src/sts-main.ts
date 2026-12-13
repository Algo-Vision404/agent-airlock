/**
 * Token exchange service process. Separate from the gateway: own port, own database role (airlock_sts),
 * own signing key. The gateway only holds the public half.
 */
import { importJWK, type CryptoKey, type JWK } from 'jose';
import { createPool } from './db.js';
import { createStsServer, TokenService } from './sts.js';

function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}
if ((process.env['AIRLOCK_ENV'] ?? 'production') === 'production') {
  // The signing key comes from the environment here. Production needs a KMS-held key first.
  throw new Error('refusing to start the token service in production with an environment-held signing key');
}
const jwk = JSON.parse(req('AIRLOCK_STS_SIGNING_JWK')) as JWK;
const pool = createPool({ url: req('AIRLOCK_STS_DATABASE_URL'), max: 10 });
const svc = new TokenService({
  pool,
  issuer: req('AIRLOCK_TOKEN_ISSUER'),
  tokenEndpoint: req('AIRLOCK_STS_TOKEN_ENDPOINT'),
  gatewayAudience: req('AIRLOCK_TOKEN_AUDIENCE'),
  signingKey: (await importJWK(jwk, 'EdDSA')) as CryptoKey,
  pseudonymMaster: Buffer.from(req('AIRLOCK_PSEUDONYM_KEY'), 'hex'),
  log: (where, reason) => process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event: 'exchange_refused', where, reason })}\n`),
});
const port = Number(process.env['PORT'] ?? 8081);
createStsServer(svc).listen(port, () => process.stdout.write(`${JSON.stringify({ event: 'sts_listening', port })}\n`));
