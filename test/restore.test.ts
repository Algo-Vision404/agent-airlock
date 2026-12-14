import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { FileCheckpointStore, LocalSigner, publishCheckpoints, signCheckpoint, verifyTenant } from '../src/checkpoints.js';
import { runFenceChecks } from '../src/fence.js';
import { verifyPersonIdToken } from '../src/idtoken.js';
import { verifyChain } from '../src/ledger.js';
import { handleToolCall, loadTarget, type CallOutcome } from '../src/pipeline.js';
import type { OperatorToken } from '../src/recovery.js';
import { RestoreReconciler } from '../src/restore.js';
import { createWorld, events, type Actor, type World } from './helpers/world.js';

let w: World;
let store: FileCheckpointStore;
let signer: LocalSigner;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
  store = new FileCheckpointStore(mkdtempSync(path.join(tmpdir(), 'airlock-restore-')));
  signer = new LocalSigner('test-1');
});
afterAll(async () => w.close());

let seq = 0;
const freshTask = (a: Actor = w.a) => w.addTask(a, `restore-${++seq}`);
let payment = 80;
const freshPayment = () => `pay_bulk${payment++}`;
const refund = (payment_id: string, amount_minor: number) => ({ payment_id, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
const call = async (t: Actor, name: string, args: unknown) => handleToolCall(w.deps, await w.principal(t), name, args);
const idOf = (o: CallOutcome) => (o as { actionId: string }).actionId;
const state = async (id: string) => (await w.db.owner.query<{ state: string; deny_code: string | null; outcome_proof: string | null }>(
  'SELECT state, deny_code, outcome_proof FROM actions WHERE id = $1', [id])).rows[0];
const reservations = async (id: string) =>
  (await w.db.owner.query<{ status: string }>('SELECT status FROM budget_reservations WHERE action_id = $1', [id])).rows.map((r) => r.status);
const fence = async () => (await w.db.owner.query<{ state: string; reason: string | null }>('SELECT state, reason FROM write_fence')).rows[0]!;
const ageFence = (s: number) => w.db.owner.query(`UPDATE write_fence SET fenced_at = now() - make_interval(secs => $1)`, [s]);
const refundsWithKey = (key: string) => w.billing.refunds.filter((r) => r.idempotency_key === key);

/** A refund the downstream made in the lost window: sent by "the gateway" with this key, never recorded here. */
async function lostWindowRefund(pid: string, amount: number, key: string = randomUUID()) {
  const target = (await loadTarget(w.deps, await w.principal(w.a), { serverId: 'billing' }))!;
  const r = await w.deps.connector.call({ endpoint: target.endpoint, credential: target.credential, toolName: 'refund_create',
    args: refund(pid, amount), idempotencyKey: key, timeoutMs: 5000 });
  expect(r.kind).toBe('ok');
  return key;
}
async function requestApproval(pid = freshPayment(), amount = 3000) {
  const out = await call(await freshTask(), 'refund_create', refund(pid, amount));
  expect(out).toMatchObject({ kind: 'pending' });
  const approval = (await w.db.owner.query<{ id: string }>('SELECT id FROM approvals WHERE action_id = $1', [idOf(out)])).rows[0]!.id;
  return { action: idOf(out), approval, pid };
}
async function operator(subject = 'root@corp', tenant = '_system'): Promise<OperatorToken> {
  const c = await verifyPersonIdToken(w.db.app, tenant, await w.approver.idToken(subject, { aud: 'airlock-operator' }), 'operator', 300);
  if (!c.ok || !c.jti) throw new Error('token refused');
  return { issuer: c.issuer, subject: c.subject, jti: c.jti, expiresAt: c.expiresAt };
}

describe('after a restore, writes stay fenced until restore reconciliation has run (ADR-0022)', () => {
  it('reconciles a lost window: found, lost and still-open actions; then writes resume with the lost effects visible', async () => {
    // Before the "backup": a normal refund, an approved refund (not yet dispatched) and a pending approval.
    const before = await call(await freshTask(), 'refund_create', refund(freshPayment(), 400));
    expect(before.kind).toBe('ok');
    const approved = await requestApproval();
    expect((await w.db.approver.query<{ r: string }>(`SELECT decide_approval('t-a', $1, 'alice', 'approve', 'web') AS r`, [approved.approval])).rows[0]!.r).toBe('ok');
    const pending = await requestApproval();

    // The lost window: the approved refund was dispatched and a new refund was made; neither is recorded here.
    await lostWindowRefund(approved.pid, 3000, approved.action);
    const lostPid = freshPayment();
    const lostKey = await lostWindowRefund(lostPid, 700);

    // The database comes back from a backup taken on another cluster: its trusted identity no longer matches.
    await w.db.owner.query(`UPDATE write_fence SET cluster_id = 'cluster-the-backup-came-from'`);

    // Writes are refused everywhere; reads still work.
    const t = await freshTask();
    expect(await call(t, 'refund_create', refund(freshPayment(), 100))).toMatchObject({ kind: 'denied', code: 'WRITES_FENCED' });
    expect((await call(t, 'ticket_get', { ticket_id: '1' })).kind).toBe('ok');
    expect(await w.dispatcher.runOnce()).toEqual([]); // the dispatcher touches nothing while fenced
    expect((await state(approved.action))!.state).toBe('authorized'); // left alone, not re-sent
    expect(refundsWithKey(approved.action)).toHaveLength(1);

    // The gateway's fence check persists it.
    expect(await runFenceChecks(w.db.app, 'gateway')).toEqual(['cluster_changed']);
    expect(await fence()).toMatchObject({ state: 'fenced', reason: expect.stringMatching(/^cluster_changed:/) });

    const rr = new RestoreReconciler(w.deps);
    // Too early: something dispatched just before the fence may still land downstream.
    expect((await rr.plan()).blockers).toEqual([expect.stringMatching(/^wait_\d+s/)]);
    await ageFence(200);
    const plan = await rr.plan();
    expect(plan.blockers).toEqual([]);
    expect(plan.found).toEqual([expect.objectContaining({ action: approved.action, state: 'authorized', tool: 'refund_create' })]);
    expect(plan.lost).toEqual([expect.objectContaining({ action: lostKey, tool: 'refund_create', amount_minor: 700, currency: 'USD' })]);
    expect(plan.not_enumerable).toEqual(expect.arrayContaining(['ticket_update', 'email_send']));

    // Only a platform operator: a tenant's operator is refused.
    expect(await rr.apply(await operator('olga@corp', 't-a'))).toMatchObject({ result: 'refused', reason: 'not_an_operator' });
    const done = await rr.apply(await operator());
    expect(done).toMatchObject({ result: 'reconciled', operator: 'root' });

    expect(await state(approved.action)).toEqual({ state: 'succeeded', deny_code: null, outcome_proof: 'restore_downstream_found' });
    expect(await reservations(approved.action)).toEqual(['committed', 'committed']);
    expect(await state(lostKey)).toMatchObject({ state: 'succeeded', outcome_proof: 'restore_recovered' });
    expect(await state(pending.action)).toMatchObject({ state: 'denied', deny_code: 'RESTORED' });
    expect(await reservations(pending.action)).toEqual(['released', 'released']);
    expect(await fence()).toEqual({ state: 'open', reason: null });
    for (const tenant of ['t-a', '_system']) expect((await verifyChain(w.db.verifier, tenant)).ok).toBe(true);
    const sys = (await events(w, '_system')).map((e) => e.event_type);
    expect(sys).toEqual(expect.arrayContaining(['system.writes_fenced', 'system.restore_reconciled']));

    // Writes resume. The lost refund is visible: the same refund again from a new task needs a human.
    expect(await call(await freshTask(), 'refund_create', refund(lostPid, 700))).toMatchObject({ kind: 'pending' });
    expect((await call(await freshTask(), 'refund_create', refund(freshPayment(), 100))).kind).toBe('ok');
    // The approved refund that happened in the lost window is never sent again.
    await w.dispatcher.runOnce();
    expect(refundsWithKey(approved.action)).toHaveLength(1);
    expect(await runFenceChecks(w.db.app, 'gateway')).toEqual([]);
  });

  it('fences on signed checkpoints the ledger no longer has; reconciliation acknowledges the lost branch for verify', async () => {
    await publishCheckpoints(w.db.signer, signer, store);
    expect((await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store)).ok).toBe(true);
    // A checkpoint for events this database no longer has (they were in the lost window).
    const head = (await w.db.owner.query<{ s: number }>(`SELECT last_seq AS s FROM ledger_heads WHERE tenant_id = 't-a'`)).rows[0]!.s;
    const at = (await w.db.owner.query<{ at: string }>('SELECT ledger_ts(now()) AS at')).rows[0]!.at;
    await store.append(await signCheckpoint(signer, { tenant: 't-a', seq: head + 3, hash: 'ab'.repeat(32), at, key_id: 'test-1' }));

    const cps = { store, publicKey: signer.publicKey() };
    expect(await runFenceChecks(w.db.app, 'gateway', cps)).toEqual([`checkpoint_missing:t-a:${head + 3}`]);
    expect((await call(await freshTask(), 'refund_create', refund(freshPayment(), 100)))).toMatchObject({ code: 'WRITES_FENCED' });
    expect((await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store)).ok).toBe(false);

    await ageFence(200);
    const rr = new RestoreReconciler(w.deps, cps);
    const plan = await rr.plan();
    expect(plan.forks).toEqual([expect.objectContaining({ tenant: 't-a', lost_checkpoint_seq: head + 3 })]);
    expect(await rr.apply(await operator())).toMatchObject({ result: 'reconciled' });

    // Verify accepts the acknowledged lost branch, names who acknowledged it, and the fence stays open.
    const report = await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store);
    expect(report.ok).toBe(true);
    expect(report.restores).toEqual([expect.objectContaining({ operator: 'root', lost_checkpoints: 1 })]);
    expect(await runFenceChecks(w.db.app, 'gateway', cps)).toEqual([]);
    expect((await call(await freshTask(), 'refund_create', refund(freshPayment(), 100))).kind).toBe('ok');

    // The acknowledgement does not cover anything signed after it.
    const later = (await w.db.owner.query<{ s: number; at: string }>(`SELECT last_seq AS s, ledger_ts(now() + interval '1 second') AS at FROM ledger_heads WHERE tenant_id = 't-a'`)).rows[0]!;
    await store.append(await signCheckpoint(signer, { tenant: 't-a', seq: later.s, hash: 'cd'.repeat(32), at: later.at, key_id: 'test-1' }));
    expect(await runFenceChecks(w.db.app, 'gateway', cps)).toEqual([`checkpoint_hash_differs:t-a:${later.s}`]);
  });

  it('refuses to reconcile when nothing is fenced', async () => {
    await w.db.owner.query(`UPDATE write_fence SET state = 'open', reason = NULL, fenced_at = NULL, cluster_id = (SELECT cluster_id FROM cluster_identity()), timeline = (SELECT timeline FROM cluster_identity())`);
    expect((await new RestoreReconciler(w.deps).plan()).blockers).toEqual(['not_fenced: nothing to reconcile']);
  });
});
