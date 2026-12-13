/**
 * Operator CLI: run the declared compensation for one action. Not reachable by agents.
 * Usage: compensate <action-id> <operator name>
 * The operator name is recorded in the ledger. Access to this CLI is access to the gateway's database
 * role and keys: give it only to the people who may run compensations.
 */
import { loadConfig } from '../config.js';
import { buildDeps } from '../deps.js';
import { Compensator } from '../recovery.js';

const [actionId, by] = process.argv.slice(2);
if (!actionId || !by) {
  console.error('usage: compensate <action-id> <operator name>');
  process.exit(2);
}
const { deps, pool } = buildDeps(await loadConfig(), undefined);
const r = await new Compensator(deps).compensate(actionId, by);
console.log(JSON.stringify(r));
await pool.end();
process.exit(r.outcome === 'compensated' || r.outcome === 'pending' ? 0 : 1);
