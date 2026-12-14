import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { ConnectorError } from '../src/connector.js';
import { verifyPersonIdToken } from '../src/idtoken.js';
import { verifyChain } from '../src/ledger.js';
import { handleToolCall, type CallOutcome } from '../src/pipeline.js';
import { Settler, type OperatorToken } from '../src/recovery.js';
import { createWorld, events, type Actor, type World } from './helpers/world.js';

let w: World;
let settler: Settler;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
  settler = new Settler(w.deps);
});
afterAll(async () => w.close());

let seq = 0;
const freshTask = (a: Actor = w.a) => w.addTask(a, `settle-${++seq}`);
let payment = 40;
const freshPayment = () => `pay_bulk${payment++}`;
const refund = (payment_id: string, amount_minor: number) => ({ payment_id, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
const refundsOn = (pid: string) => w.billing.refunds.filter((r) => r.payment_id === pid);
const idOf = (o: CallOutcome) => (o as { actionId: string }).actionId;
async function row(id: string) {
  return (await w.db.owner.query<{ state: string; outcome_proof: string | null; needs_human: boolean }>(
    'SELECT state, outcome_proof, needs_human FROM actions WHERE id = $1', [id])).rows[0]!;
}
async function reservations(id: string) {
  return (await w.db.owner.query<{ status: string }>('SELECT status FROM budget_reservations WHERE action_id = $1', [id])).rows.map((r) => r.status);
}
async function ageBy(id: string, seconds: number) {
  await w.db.owner.query('ALTER TABLE actions DISABLE TRIGGER actions_guard');
  try {
    await w.db.owner.query(`UPDATE actions SET dispatched_at = dispatched_at - make_interval(secs => $2) WHERE id = $1`, [id, seconds]);
  } finally {
    await w.db.owner.query('ALTER TABLE actions ENABLE TRIGGER actions_guard');
  }
}
type Call = Parameters<World['deps']['connector']['call']>[0];
async function withConnector<T>(wrap: (input: Call, real: World['deps']['connector']['call']) => ReturnType<World['deps']['connector']['call']>, fn: () => Promise<T>) {
  const real = w.deps.connector.call.bind(w.deps.connector);
  w.deps.connector.call = (input) => wrap(input, real);
  try {
    return await fn();
  } finally {
    w.deps.connector.call = real;
  }
}
/**
 * A refund whose outcome is unknown: the request "times out after send". With `executed`, the downstream
 * really made the refund first. The reconciler is assumed to have given up (needs_human).
 */
async function unknownRefund(executed: boolean, amount = 500) {
  const pid = freshPayment();
  const out = await withConnector(async (input, real) => {
    if (input.toolName === 'refund_create') {
      if (executed) await real(input);
      throw new ConnectorError('after_send', 'timeout', true);
    }
    return real(input);
  }, async () => handleToolCall(w.deps, await w.principal(await freshTask()), 'refund_create', refund(pid, amount)));
  expect(out).toMatchObject({ kind: 'unknown' });
  const id = idOf(out);
  await w.db.owner.query('UPDATE actions SET needs_human = true WHERE id = $1', [id]);
  return { id, pid };
}
/** An operator token as the CLI gets it: signature, issuer, operator audience and age verified. */
async function operatorToken(subject = 'olga@corp', tenant = 't-a', aud = 'airlock-operator'): Promise<OperatorToken> {
  const checked = await verifyPersonIdToken(w.db.app, tenant, await w.approver.idToken(subject, { aud }), 'operator', 300);
  if (!checked.ok || !checked.jti) throw new Error(`token refused: ${checked.ok ? 'no jti' : checked.reason}`);
  return { issuer: checked.issuer, subject: checked.subject, jti: checked.jti, expiresAt: checked.expiresAt };
}
const tokenUses = async (jti: string) =>
  (await w.db.owner.query<{ n: number }>('SELECT count(*)::int AS n FROM operator_token_uses WHERE jti = $1', [jti])).rows[0]!.n;

describe('settling unknown outcomes: downstream evidence only, named operator, ledger event', () => {
  it('a refund the downstream has: settled as succeeded by the operator, budget committed, nothing re-sent', async () => {
    const { id, pid } = await unknownRefund(true);
    expect(refundsOn(pid)).toHaveLength(1);
    expect((await settler.examine(id)).evidence).toMatchObject({ outcome: 'succeeded', proof: 'operator_read_verified' });
    const r = await settler.settle(id, await operatorToken());
    expect(r).toEqual({ result: 'settled', actionId: id, outcome: 'succeeded', proof: 'operator_read_verified', operator: 'olga' });
    expect(await row(id)).toEqual({ state: 'succeeded', outcome_proof: 'operator_read_verified', needs_human: false });
    expect(await reservations(id)).toEqual(['committed', 'committed']);
    expect(refundsOn(pid)).toHaveLength(1); // read only: no second refund
    const ev = (await events(w, 't-a')).filter((e) => e.action_id === id && e.event_type === 'action.reconciled');
    expect(ev.map((e) => e.payload)).toEqual([{ outcome: 'succeeded', proof: 'operator_read_verified', operator: 'olga', attempts: 0 }]);
    expect((await verifyChain(w.db.verifier, 't-a')).ok).toBe(true);
  });

  it('absent downstream within the in-flight horizon: refused, still unknown, budget held, token not spent', async () => {
    const { id, pid } = await unknownRefund(false);
    expect(refundsOn(pid)).toHaveLength(0);
    const tok = await operatorToken();
    const r = await settler.settle(id, tok);
    expect(r).toMatchObject({ result: 'refused', reason: expect.stringMatching(/^absent_within_horizon_\d+s_left$/) });
    expect(await row(id)).toMatchObject({ state: 'unknown', needs_human: true });
    expect(await reservations(id)).toEqual(['reserved', 'reserved']);
    expect(await tokenUses(tok.jti)).toBe(0);
  });

  it('absent downstream after the horizon: settled as failed (proven non-execution), budget released', async () => {
    const { id } = await unknownRefund(false);
    await ageBy(id, 200); // refunds: horizon 120 s, key lookup after the horizon proves non-execution
    const r = await settler.settle(id, await operatorToken());
    expect(r).toMatchObject({ result: 'settled', outcome: 'failed', proof: 'operator_absent_after_horizon', operator: 'olga' });
    expect(await row(id)).toEqual({ state: 'failed', outcome_proof: 'operator_absent_after_horizon', needs_human: false });
    expect(await reservations(id)).toEqual(['released', 'released']);
  });

  it('a downstream that cannot answer is not evidence: refused', async () => {
    const { id } = await unknownRefund(true);
    const r = await withConnector(async (input, real) => {
      if (input.toolName === 'refund_lookup') throw new ConnectorError('before_send', 'unreachable');
      return real(input);
    }, async () => settler.settle(id, await operatorToken()));
    expect(r).toEqual({ result: 'refused', actionId: id, reason: 'read_inconclusive' });
    expect((await row(id)).state).toBe('unknown');
  });

  it('only a named operator of the action\'s tenant, once per token, with an operator-audience token', async () => {
    const { id } = await unknownRefund(true);
    // a registered approver without the operator role
    expect(await settler.settle(id, await operatorToken('alice@corp'))).toMatchObject({ result: 'refused', reason: 'not_an_operator' });
    // an operator of tenant B
    expect(await settler.settle(id, await operatorToken('otto@corp'))).toMatchObject({ result: 'refused', reason: 'not_an_operator' });
    // a token minted for the approval page is not an operator token
    await expect(operatorToken('olga@corp', 't-a', 'airlock-approvals')).rejects.toThrow(/token refused/);
    expect((await row(id)).state).toBe('unknown');
    // a token is spent by one settlement and cannot be used again
    const tok = await operatorToken();
    expect(await settler.settle(id, tok)).toMatchObject({ result: 'settled' });
    const second = await unknownRefund(true);
    expect(await settler.settle(second.id, tok)).toMatchObject({ result: 'refused', reason: 'token_replayed' });
    expect((await row(second.id)).state).toBe('unknown');
  });

  it('refuses anything that is not unknown', async () => {
    const ok = await handleToolCall(w.deps, await w.principal(await freshTask()), 'refund_create', refund(freshPayment(), 300));
    expect(ok.kind).toBe('ok');
    expect(await settler.settle(idOf(ok), await operatorToken())).toEqual({ result: 'refused', actionId: idOf(ok), reason: 'state_succeeded' });
    expect(await settler.settle('00000000-0000-4000-8000-000000000000', await operatorToken())).toMatchObject({ result: 'refused', reason: 'not_found' });
  });
});
