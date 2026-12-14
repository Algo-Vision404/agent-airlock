/**
 * Platform-operator CLI: restore reconciliation (ADR-0022). Writes stay fenced after a restore until this
 * has run.
 *
 *   restore-reconcile [--since <ISO time>]          show the plan (read-only, token not spent)
 *   restore-reconcile [--since <ISO time>] --yes    apply it and open the fence
 *
 * --since: how far back to list downstream effects. Default: one hour before the newest event the
 * database had before the fence. Use the backup's time minus a margin if you know it.
 *
 * The operator's ID token (role `operator` in the `_system` tenant, operator audience, single use) is read
 * from AIRLOCK_OPERATOR_ID_TOKEN or stdin. Checkpoints (to acknowledge lost ledger branches) come from
 * AIRLOCK_CHECKPOINT_DIR and AIRLOCK_CHECKPOINT_PUBLIC_PEM.
 *
 * Exit code: 0 reconciled (or a plan with no blockers), 1 refused or blocked, 2 usage.
 */
import { createPublicKey } from 'node:crypto';
import { FileCheckpointStore } from '../checkpoints.js';
import { loadConfig } from '../config.js';
import { buildDeps } from '../deps.js';
import { verifyPersonIdToken } from '../idtoken.js';
import { RestoreReconciler } from '../restore.js';

const args = process.argv.slice(2);
const yes = args.includes('--yes');
const si = args.indexOf('--since');
const since = si >= 0 ? new Date(args[si + 1] ?? '') : undefined;
const known = new Set(['--yes', '--since']);
if ((since && Number.isNaN(since.getTime())) || args.some((a, i) => a.startsWith('--') ? !known.has(a) : i !== si + 1 || si < 0)) {
  console.error('usage: restore-reconcile [--since <ISO time>] [--yes]   (operator ID token in AIRLOCK_OPERATOR_ID_TOKEN or on stdin)');
  process.exit(2);
}

async function readToken(): Promise<string> {
  const fromEnv = process.env['AIRLOCK_OPERATOR_ID_TOKEN'];
  if (fromEnv) return fromEnv.trim();
  if (process.stdin.isTTY) process.stderr.write('operator ID token: ');
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8').trim();
}

const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
const cpDir = process.env['AIRLOCK_CHECKPOINT_DIR'];
const cpPem = process.env['AIRLOCK_CHECKPOINT_PUBLIC_PEM'];
const checkpoints = cpDir && cpPem ? { store: new FileCheckpointStore(cpDir), publicKey: createPublicKey(cpPem.replace(/\\n/g, '\n')) } : undefined;
const { deps, pool } = buildDeps(await loadConfig(), undefined);
try {
  const who = await verifyPersonIdToken(pool, '_system', await readToken(), 'operator', 300);
  if (!who.ok || !who.jti) {
    out({ result: 'refused', reason: who.ok ? 'token_without_jti' : `operator_token_${who.reason}` });
    process.exitCode = 1;
  } else {
    const rr = new RestoreReconciler(deps, checkpoints);
    if (!checkpoints) console.error('warning: no checkpoint store configured; lost ledger branches cannot be acknowledged');
    if (!yes) {
      const plan = await rr.plan(since ? { since } : {});
      out({ dry_run: true, plan, hint: plan.blockers.length ? 'resolve the blockers first' : 'rerun with --yes to apply and open the fence' });
      process.exitCode = plan.blockers.length ? 1 : 0;
    } else {
      const r = await rr.apply({ issuer: who.issuer, subject: who.subject, jti: who.jti, expiresAt: who.expiresAt }, since ? { since } : {});
      out(r);
      process.exitCode = r.result === 'reconciled' ? 0 : 1;
    }
  }
} finally {
  await pool.end();
}
