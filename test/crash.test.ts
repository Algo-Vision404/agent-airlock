import { spawn, type ChildProcess } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { createWorld, type Actor, type World } from './helpers/world.js';

/**
 * A5: a gateway process killed between dispatch and outcome recording recovers without a duplicate side
 * effect. The call runs in a real child process that is killed with SIGKILL; recovery runs here.
 */
let w: World;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
});
afterAll(async () => w.close());

const refund = (payment_id: string, amount_minor: number) => ({ payment_id, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
const refundsOn = (pid: string) => w.billing.refunds.filter((r) => r.payment_id === pid);

async function spawnCall(actor: Actor, args: unknown, mode: 'normal' | 'hang_before_send'): Promise<{ child: ChildProcess; output: () => string; exited: Promise<number | null> }> {
  const p = await w.principal(actor);
  let out = '';
  const child = spawn(process.execPath, ['--import', 'tsx', 'test/helpers/child-call.ts'], {
    env: {
      ...process.env,
      CHILD_DB_URL: w.db.appUrl,
      CHILD_SECRETS: JSON.stringify(w.secrets),
      CHILD_KEY_MASTER: w.keyMaster.toString('hex'),
      CHILD_PSEUDONYM_MASTER: w.deps.pseudonymMaster.toString('hex'),
      CHILD_PRINCIPAL: JSON.stringify({ ...p, grantExpiresAt: undefined }),
      CHILD_ARGS: JSON.stringify(args),
      CHILD_MODE: mode,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout!.on('data', (d: Buffer) => (out += d.toString()));
  child.stderr!.on('data', (d: Buffer) => (out += d.toString()));
  const exited = new Promise<number | null>((r) => child.on('exit', (code) => r(code)));
  return { child, output: () => out, exited };
}
async function until(cond: () => Promise<boolean> | boolean, ms = 30_000, what = 'condition', detail?: () => string) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}${detail ? `; child output: ${detail()}` : ''}`);
}
async function actionFor(task: string) {
  return (await w.db.owner.query<{ id: string; state: string }>(
    `SELECT id, state FROM actions WHERE task_id = $1 AND tool_key = 'billing:refund_create' ORDER BY created_at DESC LIMIT 1`, [task])).rows[0];
}
async function recover(id: string) {
  await new Promise((r) => setTimeout(r, 2100)); // stuckAfterMs in the test world
  // One pass moves dispatched -> unknown and then reconciles what is due, which includes it.
  const first = (await w.reconciler.runOnce()).find((r) => r.actionId === id);
  if (first) return first;
  await w.db.owner.query('UPDATE actions SET next_reconcile_at = now() WHERE id = $1', [id]);
  return (await w.reconciler.runOnce()).find((r) => r.actionId === id);
}

describe('A5: process killed between dispatch and outcome recording', () => {
  it('killed after the downstream executed the refund: recovered as succeeded, still one refund', async () => {
    const t = await w.addTask(w.a, 'crash-after');
    const pid = 'pay_bulk100';
    w.billing.faults.hangAfterSuccessMs = 60_000; // the refund happens, the answer never comes back
    w.billing.faults.hangSkipCalls = w.billing.toolCallsServed() + 1; // facts read passes
    const c = await spawnCall(t, refund(pid, 1200), 'normal');
    try {
      await until(() => refundsOn(pid).length === 1, 30_000, 'the refund to execute');
      c.child.kill('SIGKILL');
      await c.exited;
    } finally {
      w.billing.faults.hangAfterSuccessMs = 0;
      w.billing.faults.hangSkipCalls = 0;
    }
    expect(c.output()).not.toContain('done');
    const a = (await actionFor(t.task))!;
    expect(a.state).toBe('dispatched'); // intent recorded, outcome never written
    expect(await recover(a.id)).toMatchObject({ result: 'succeeded', proof: 'same_key_retry' });
    expect(refundsOn(pid)).toHaveLength(1);
    const res = await w.db.owner.query<{ status: string }>('SELECT status FROM budget_reservations WHERE action_id = $1', [a.id]);
    expect(res.rows.map((r) => r.status)).toEqual(['committed', 'committed']);
  }, 90_000);

  it('killed after the intent committed but before anything was sent: recovered by sending once', async () => {
    const t = await w.addTask(w.a, 'crash-before');
    const pid = 'pay_bulk101';
    const c = await spawnCall(t, refund(pid, 1300), 'hang_before_send');
    await until(() => c.output().includes('intent-committed'), 30_000, 'the intent to commit', c.output);
    c.child.kill('SIGKILL');
    await c.exited;
    expect(refundsOn(pid)).toHaveLength(0);
    const a = (await actionFor(t.task))!;
    expect(a.state).toBe('dispatched');
    expect(await recover(a.id)).toMatchObject({ result: 'succeeded', proof: 'same_key_retry' });
    expect(refundsOn(pid)).toHaveLength(1);
    expect(refundsOn(pid)[0]!.idempotency_key).toBe(a.id);
  }, 90_000);

  it('a retry by the agent after the crash does not create a second refund', async () => {
    const t = await w.addTask(w.a, 'crash-retry');
    const pid = 'pay_bulk102';
    const c = await spawnCall(t, refund(pid, 1400), 'hang_before_send');
    await until(() => c.output().includes('intent-committed'), 30_000, 'the intent to commit', c.output);
    c.child.kill('SIGKILL');
    await c.exited;
    // The agent, seeing its connection drop, sends the same call again.
    const again = await w.call(await w.tokenFor(t), 'refund_create', refund(pid, 1400));
    expect(again.structuredContent).toMatchObject({ decision: 'duplicate', state: 'dispatched' });
    const a = (await actionFor(t.task))!;
    await recover(a.id);
    expect(refundsOn(pid)).toHaveLength(1);
  }, 90_000);
});
