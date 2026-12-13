/**
 * Development helper: signs an ID token from the dev approver IdP, to paste into the approver sign-in
 * page (http://127.0.0.1:8082/login). Valid for 5 minutes. In production the identity provider posts it.
 * Usage: dev-approver-token [subject=approver@local]
 */
import { importJWK, SignJWT, type JWK } from 'jose';

const raw = process.env['AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK'];
if (!raw) {
  console.error('AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK is required (run with --env-file=.env)');
  process.exit(2);
}
const subject = process.argv[2] ?? 'approver@local';
const now = Math.floor(Date.now() / 1000);
const token = await new SignJWT({})
  .setProtectedHeader({ alg: 'EdDSA', kid: 'dev-approver-idp' })
  .setIssuer('https://login.airlock.local')
  .setSubject(subject)
  .setAudience('airlock-approvals')
  .setIssuedAt(now)
  .setExpirationTime(now + 300)
  .sign(await importJWK(JSON.parse(raw) as JWK, 'EdDSA'));
process.stdout.write(token + '\n');
