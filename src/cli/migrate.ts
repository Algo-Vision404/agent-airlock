import { migrate } from '../migrate.js';

const ownerUrl = process.env['AIRLOCK_OWNER_DATABASE_URL'];
if (!ownerUrl) {
  console.error('AIRLOCK_OWNER_DATABASE_URL is required');
  process.exit(2);
}
const applied = await migrate({
  ownerUrl,
  rolePasswords: {
    ...(process.env['AIRLOCK_APP_DB_PASSWORD'] ? { airlock_app: process.env['AIRLOCK_APP_DB_PASSWORD'] } : {}),
    ...(process.env['AIRLOCK_STS_DB_PASSWORD'] ? { airlock_sts: process.env['AIRLOCK_STS_DB_PASSWORD'] } : {}),
    ...(process.env['AIRLOCK_APPROVER_DB_PASSWORD'] ? { airlock_approver: process.env['AIRLOCK_APPROVER_DB_PASSWORD'] } : {}),
    ...(process.env['AIRLOCK_SIGNER_DB_PASSWORD'] ? { airlock_signer: process.env['AIRLOCK_SIGNER_DB_PASSWORD'] } : {}),
    ...(process.env['AIRLOCK_VERIFIER_DB_PASSWORD']
      ? { airlock_verifier: process.env['AIRLOCK_VERIFIER_DB_PASSWORD'] }
      : {}),
  },
});
console.log(applied.length ? `applied: ${applied.join(', ')}` : 'up to date');
