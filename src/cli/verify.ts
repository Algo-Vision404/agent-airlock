/**
 * Ledger verification CLI. Read-only (airlock_verifier role). For each tenant: recomputes the hash chain,
 * checks every signed checkpoint (signature, and that the chain still has that hash at that sequence),
 * and compares action states with what the ledger implies. Prints one JSON report per tenant.
 * Exit code: 0 all good, 1 any problem, 2 usage or configuration error.
 *
 * Env: AIRLOCK_VERIFIER_DATABASE_URL, AIRLOCK_CHECKPOINT_DIR, AIRLOCK_CHECKPOINT_PUBLIC_PEM
 * Usage: verify [tenant ...]   (default: every tenant with events)
 */
import { createPublicKey } from 'node:crypto';
import { FileCheckpointStore, verifyTenant } from '../checkpoints.js';
import { createPool } from '../db.js';

const url = process.env['AIRLOCK_VERIFIER_DATABASE_URL'];
const dir = process.env['AIRLOCK_CHECKPOINT_DIR'];
const pem = process.env['AIRLOCK_CHECKPOINT_PUBLIC_PEM'];
if (!url || !dir || !pem) {
  console.error('AIRLOCK_VERIFIER_DATABASE_URL, AIRLOCK_CHECKPOINT_DIR and AIRLOCK_CHECKPOINT_PUBLIC_PEM are required');
  process.exit(2);
}
const pool = createPool({ url, statementTimeoutMs: 60_000 });
const store = new FileCheckpointStore(dir);
const key = createPublicKey(pem.replace(/\\n/g, '\n'));
let tenants = process.argv.slice(2);
if (!tenants.length) tenants = (await pool.query<{ tenant_id: string }>('SELECT tenant_id FROM ledger_heads WHERE last_seq > 0 ORDER BY 1')).rows.map((r) => r.tenant_id);
let bad = 0;
for (const t of tenants) {
  const r = await verifyTenant(pool, t, key, store);
  if (!r.ok) bad++;
  console.log(JSON.stringify(r));
}
await pool.end();
process.exit(bad ? 1 : 0);
