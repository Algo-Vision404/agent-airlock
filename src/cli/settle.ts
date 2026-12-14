/**
 * Operator CLI: settle an action whose outcome is `unknown`, from downstream evidence only.
 *
 *   settle <action-id>          show what the downstream says now (read-only, token not spent)
 *   settle <action-id> --yes    settle it as the signed-in operator
 *
 * The operator's ID token (from the tenant's approver IdP, minted for its operator audience, single use)
 * is read from AIRLOCK_OPERATOR_ID_TOKEN or, if unset, from stdin. Never from the command line, which
 * other users of the host can read.
 *
 * Evidence is the tool's verifying read, run now: found means `succeeded`; not found means `failed` only
 * after the in-flight horizon and only for tools whose absence proves non-execution. Anything else is
 * refused and the action stays `unknown`, budget held. Nothing is sent downstream again.
 *
 * Exit code: 0 settled (or dry run with conclusive evidence), 1 refused or inconclusive, 2 usage.
 */
import { loadConfig } from '../config.js';
import { buildDeps } from '../deps.js';
import { verifyPersonIdToken } from '../idtoken.js';
import { Settler } from '../recovery.js';

const args = process.argv.slice(2);
const actionId = args.find((a) => !a.startsWith('--'));
const yes = args.includes('--yes');
if (!actionId || !/^[0-9a-f-]{36}$/.test(actionId) || args.some((a) => a.startsWith('--') && a !== '--yes')) {
  console.error('usage: settle <action-id> [--yes]   (operator ID token in AIRLOCK_OPERATOR_ID_TOKEN or on stdin)');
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
const { deps, pool } = buildDeps(await loadConfig(), undefined);
try {
  const settler = new Settler(deps);
  const seen = await settler.examine(actionId);
  if (!seen.tenant) {
    out({ action_id: actionId, result: 'refused', reason: 'not_found' });
    process.exitCode = 1;
  } else {
    const token = await readToken();
    const who = await verifyPersonIdToken(pool, seen.tenant, token, 'operator', 300);
    if (!who.ok || !who.jti) {
      out({ action_id: actionId, result: 'refused', reason: who.ok ? 'token_without_jti' : `operator_token_${who.reason}` });
      process.exitCode = 1;
    } else if (!yes) {
      // Show the evidence; settle nothing; the token is not spent.
      out({ action_id: actionId, tenant: seen.tenant, state: seen.state, evidence: { ...seen.evidence, result: undefined }, dry_run: true, hint: 'rerun with --yes to settle' });
      process.exitCode = seen.evidence.outcome === 'inconclusive' ? 1 : 0;
    } else {
      const r = await settler.settle(actionId, { issuer: who.issuer, subject: who.subject, jti: who.jti, expiresAt: who.expiresAt });
      out(r);
      process.exitCode = r.result === 'settled' ? 0 : 1;
    }
  }
} finally {
  await pool.end();
}
