/**
 * Development helper: signs an ID token from the dev approver IdP. Valid for 5 minutes. In production
 * the identity provider issues it.
 *   dev-approver-token [subject=approver@local]               for the approver sign-in page
 *   dev-approver-token --operator [subject=operator@local]    for the operator CLIs (single use)
 */
import { randomUUID } from 'node:crypto';
import { importJWK, SignJWT, type JWK } from 'jose';

const raw = process.env['AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK'];
if (!raw) {
  console.error('AIRLOCK_DEV_APPROVER_IDP_PRIVATE_JWK is required (run with --env-file=.env)');
  process.exit(2);
}
const argv = process.argv.slice(2);
const operator = argv.includes('--operator');
const subject = argv.find((a) => !a.startsWith('--')) ?? (operator ? 'operator@local' : 'approver@local');
const now = Math.floor(Date.now() / 1000);
const token = await new SignJWT({})
  .setProtectedHeader({ alg: 'EdDSA', kid: 'dev-approver-idp' })
  .setIssuer('https://login.airlock.local')
  .setSubject(subject)
  .setAudience(operator ? 'airlock-operator' : 'airlock-approvals')
  .setJti(randomUUID())
  .setIssuedAt(now)
  .setExpirationTime(now + 300)
  .sign(await importJWK(JSON.parse(raw) as JWK, 'EdDSA'));
process.stdout.write(token + '\n');
