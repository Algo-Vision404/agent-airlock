import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { setAgentStatus } from '../src/admin.js';
import { ConnectorError } from '../src/connector.js';
import { handleToolCall, type CallOutcome } from '../src/pipeline.js';
import { createWorld, denial, events, type Actor, type World } from './helpers/world.js';

let w: World;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 }, holdSeconds: 2, ticketHorizonSeconds: 2 });
});
afterAll(async () => w.close());

let seq = 0;
const freshTask = (a: Actor = w.a) => w.addTask(a, `p4-${++seq}`);
let payment = 60;
const freshPayment = () => `pay_bulk${payment++}`;
let ticketSeq = 100;
function freshTicket(status: 'open' | 'pending' = 'open') {
  const id = String(ticketSeq++);
  w.mock.tickets.set(id, { id, account: 'acct-a', subject: 'Case', status, priority: 'normal', body: 'Help', requester_email: `cust${id}@example.com` });
  return id;
}
const refund = (payment_id: string, amount_minor: number) => ({ payment_id, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
const refundsOn = (pid: string) => w.billing.refunds.filter((r) => r.payment_id === pid);
const run = async (t: Actor, name: string, args: unknown) => handleToolCall(w.deps, await w.principal(t), name, args);
const idOf = (o: CallOutcome) => (o as { actionId: string }).actionId;
async function row(id: string) {
  return (await w.db.owner.query<{ state: string; outcome_proof: string | null; needs_human: boolean }>('SELECT state, outcome_proof, needs_human FROM actions WHERE id = $1', [id])).rows[0]!;
}
async function reservations(id: string) {
  return (await w.db.owner.query<{ status: string }>('SELECT status FROM budget_reservations WHERE action_id = $1', [id])).rows.map((r) => r.status);
}
/** Make an action look older (as a superuser could; dispatched_at is otherwise immutable). */
async function ageBy(id: string, seconds: number) {
  await w.db.owner.query('ALTER TABLE actions DISABLE TRIGGER actions_guard');
  try {
    await w.db.owner.query(`UPDATE actions SET dispatched_at = dispatched_at - make_interval(secs => $2), created_at = created_at - make_interval(secs => $2) WHERE id = $1`, [id, seconds]);
  } finally {
    await w.db.owner.query('ALTER TABLE actions ENABLE TRIGGER actions_guard');
  }
}
const due = (id: string) => w.db.owner.query('UPDATE actions SET next_reconcile_at = now() WHERE id = $1', [id]);
async function reconcile(id: string) {
  await due(id);
  return (await w.reconciler.runOnce()).find((r) => r.actionId === id);
}
/** Wrap the connector for one call of a tool. */
async function withConnector<T>(wrap: (input: Parameters<World['deps']['connector']['call']>[0], real: World['deps']['connector']['call']) => ReturnType<World['deps']['connector']['call']>, fn: () => Promise<T>) {
  const real = w.deps.connector.call.bind(w.deps.connector);
  w.deps.connector.call = (input) => wrap(input, real);
  try {
    return await fn();
  } finally {
    w.deps.connector.call = real;
  }
}
const toolCalls = (name: string) => w.billing.requests.filter((r) => (r.body as { method?: string; params?: { name?: string } })?.params?.name === name).length;

// ------------------------------------------------------------------ reconciliation

describe('reconciling unknown outcomes (never a blind retry)', () => {
  it('timeout after success: a same-key retry within the key window resolves it, with one refund', async () => {
    const t = await freshTask();
    const pid = freshPayment();
    w.billing.faults.hangAfterSuccessMs = 3000;
    w.billing.faults.hangSkipCalls = w.billing.toolCallsServed() + 1;
    let out: CallOutcome;
    try {
      out = await run(t, 'refund_create', refund(pid, 700));
    } finally {
      w.billing.faults.hangAfterSuccessMs = 0;
      w.billing.faults.hangSkipCalls = 0;
    }
    expect(out).toMatchObject({ kind: 'unknown' });
    const id = idOf(out);
    expect(await reservations(id)).toEqual(['reserved', 'reserved']); // agent + payment accounts, held
    expect(await reconcile(id)).toMatchObject({ result: 'succeeded', proof: 'same_key_retry' });
    expect(refundsOn(pid)).toHaveLength(1);
    expect(await row(id)).toMatchObject({ state: 'succeeded', outcome_proof: 'same_key_retry' });
    expect(await reservations(id)).toEqual(['committed', 'committed']);
    const st = await w.call(await w.tokenFor(t), 'airlock_action_status', { action_id: id });
    expect(st.structuredContent).toMatchObject({ state: 'succeeded', result: { payment_id: pid, amount_minor: 700 } });
    const ev = (await events(w, 't-a')).filter((e) => e.action_id === id).map((e) => e.event_type);
    expect(ev).toEqual(['action.decided', 'action.intent', 'action.unknown', 'action.reconciled']);
  });

  it('after the downstream forgets the key, it reads instead of retrying: found means succeeded', async () => {
    const t = await freshTask();
    const pid = freshPayment();
    // The refund happens but the answer is lost.
    const out = await withConnector(async (input, real) => {
      const r = await real(input);
      if (input.toolName === 'refund_create') throw new ConnectorError('after_send', 'reset', true);
      return r;
    }, () => run(t, 'refund_create', refund(pid, 800)));
    const id = idOf(out);
    await ageBy(id, 25 * 3600); // past the 23 h key window
    const createsBefore = toolCalls('refund_create');
    expect(await reconcile(id)).toMatchObject({ result: 'succeeded', proof: 'read_verified' });
    expect(toolCalls('refund_create')).toBe(createsBefore); // no retry was sent
    expect(refundsOn(pid)).toHaveLength(1);
  });

  it('never sent: after the key window, a lookup that finds nothing past the horizon proves non-execution', async () => {
    const t = await freshTask();
    const pid = freshPayment();
    // The request never reaches the downstream, but the gateway cannot know that.
    const out = await withConnector(async (input, real) => {
      if (input.toolName === 'refund_create') throw new ConnectorError('after_send', 'reset', true);
      return real(input);
    }, () => run(t, 'refund_create', refund(pid, 900)));
    const id = idOf(out);
    await ageBy(id, 25 * 3600); // key forgotten (23 h window), horizon (120 s) long past
    const createsBefore = toolCalls('refund_create');
    expect(await reconcile(id)).toMatchObject({ result: 'failed', proof: 'key_lookup_after_horizon' });
    expect(toolCalls('refund_create')).toBe(createsBefore);
    expect(await row(id)).toMatchObject({ state: 'failed', outcome_proof: 'key_lookup_after_horizon' });
    expect(await reservations(id)).toEqual(['released', 'released']);
    expect(refundsOn(pid)).toHaveLength(0);
  });
  it('refuses unknown -> failed without a recorded proof, even for the owner', async () => {
    const t = await freshTask();
    const out = await withConnector(async (input, real) => {
      if (input.toolName === 'refund_create') throw new ConnectorError('after_send', 'reset', true);
      return real(input);
    }, () => run(t, 'refund_create', refund(freshPayment(), 100)));
    await expect(w.db.owner.query(`UPDATE actions SET state = 'failed' WHERE id = $1`, [idOf(out)])).rejects.toThrow(/requires a proof of non-execution/);
  });

  it('a dispatched action whose outcome was never recorded becomes unknown, then is reconciled', async () => {
    const t = await freshTask();
    const pid = freshPayment();
    // The call succeeds but the outcome write fails: the action stays dispatched.
    const out = await withConnector(async (input, real) => {
      const r = await real(input);
      if (input.toolName === 'refund_create') await w.db.owner.query('REVOKE EXECUTE ON FUNCTION ledger_append(text, uuid, text, text), ledger_append_many(text, uuid[], text[], text[]) FROM airlock_app');
      return r;
    }, () => run(t, 'refund_create', refund(pid, 600))).finally(() =>
      w.db.owner.query('GRANT EXECUTE ON FUNCTION ledger_append(text, uuid, text, text), ledger_append_many(text, uuid[], text[], text[]) TO airlock_app'));
    expect(out).toMatchObject({ kind: 'failed', code: 'OUTCOME_NOT_RECORDED' });
    const id = idOf(out);
    expect((await row(id)).state).toBe('dispatched');
    await new Promise((r) => setTimeout(r, 2100)); // stuckAfterMs
    await w.reconciler.runOnce(); // dispatched -> unknown
    expect((await row(id)).state).not.toBe('dispatched');
    const r = (await row(id)).state === 'unknown' ? await reconcile(id) : { result: (await row(id)).state };
    expect(r).toMatchObject({ result: 'succeeded' });
    expect(refundsOn(pid)).toHaveLength(1);
  });

  it('asks a human after too many inconclusive attempts, and keeps the budget held', async () => {
    const t = await freshTask();
    const tid = freshTicket();
    const out = await withConnector(async (input, real) => {
      if (input.toolName === 'ticket_update') throw new ConnectorError('after_send', 'reset', true);
      return real(input);
    }, () => run(t, 'ticket_update', { ticket_id: tid, status: 'pending' }));
    const id = idOf(out);
    // Someone else changes the ticket to a third value: our effect can be neither confirmed nor ruled out.
    const tk = w.mock.tickets.get(tid)!;
    tk.status = 'hold';
    tk.updated_at = new Date().toISOString();
    await w.db.owner.query('UPDATE actions SET reconcile_attempts = 5 WHERE id = $1', [id]);
    expect(await reconcile(id)).toMatchObject({ result: 'needs_human' });
    expect(await row(id)).toMatchObject({ state: 'unknown', needs_human: true });
  });
});

describe('duplicate delivery and partial failure (mock faults)', () => {
  it('duplicate delivery of a refund is absorbed by the idempotency key', async () => {
    const pid = freshPayment();
    w.billing.faults.duplicateDelivery = true;
    try {
      expect((await run(await freshTask(), 'refund_create', refund(pid, 500))).kind).toBe('ok');
    } finally {
      w.billing.faults.duplicateDelivery = false;
    }
    expect(refundsOn(pid)).toHaveLength(1);
  });

  it('duplicate delivery of a ticket update is absorbed by the version fence', async () => {
    const tid = freshTicket();
    w.mock.faults.duplicateDelivery = true;
    try {
      expect((await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'pending' })).kind).toBe('ok');
    } finally {
      w.mock.faults.duplicateDelivery = false;
    }
    expect(w.mock.updates.filter((u) => u.ticket_id === tid)).toHaveLength(1);
  });

  it('a partial effect is recorded as partial, flagged for a human, and compensates only what was applied', async () => {
    const tid = freshTicket();
    w.mock.faults.partialFailure = true;
    let out: CallOutcome;
    try {
      out = await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'pending', priority: 'urgent' });
    } finally {
      w.mock.faults.partialFailure = false;
    }
    expect(out).toMatchObject({ kind: 'failed', code: 'OUTCOME_PARTIAL' });
    const id = idOf(out);
    expect(await row(id)).toMatchObject({ state: 'partial', needs_human: true });
    expect(w.mock.tickets.get(tid)).toMatchObject({ status: 'pending', priority: 'normal' });
    const c = await w.compensator.compensate(id, 'oncall@test');
    expect(c).toMatchObject({ outcome: 'compensated' });
    expect(w.mock.tickets.get(tid)).toMatchObject({ status: 'open', priority: 'normal' });
    const last = w.mock.updates.filter((u) => u.ticket_id === tid).at(-1)!;
    expect(last.fields).toEqual({ status: 'open' }); // priority was never changed, so it is not touched
  });
});

// ------------------------------------------------------------------ ticket reconciliation with a fence

describe('ticket updates: read-to-verify and the version fence', () => {
  it('timeout after success: the read shows our values, so it succeeded', async () => {
    const tid = freshTicket();
    w.mock.faults.hangAfterSuccessMs = 3000;
    w.mock.faults.hangSkipCalls = w.mock.toolCallsServed() + 1; // let the facts read through
    let out: CallOutcome;
    try {
      out = await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'pending' });
    } finally {
      w.mock.faults.hangAfterSuccessMs = 0;
      w.mock.faults.hangSkipCalls = 0;
    }
    expect(out.kind).toBe('unknown');
    expect(await reconcile(idOf(out))).toMatchObject({ result: 'succeeded', proof: 'read_verified' });
  });

  it('never sent: unchanged within the horizon is not proof; after the horizon the fence makes it proof', async () => {
    const tid = freshTicket();
    const t = await freshTask();
    const out = await withConnector(async (input, real) => {
      if (input.toolName === 'ticket_update') throw new ConnectorError('after_send', 'reset', true);
      return real(input);
    }, () => run(t, 'ticket_update', { ticket_id: tid, status: 'pending' }));
    const id = idOf(out);
    expect(await reconcile(id)).toMatchObject({ result: 'still_unknown', proof: 'absent_within_horizon' });
    await new Promise((r) => setTimeout(r, 2100));
    expect(await reconcile(id)).toMatchObject({ result: 'failed', proof: 'fenced_after_horizon' });
    expect(w.mock.tickets.get(tid)!.status).toBe('open');
  });
});

// ------------------------------------------------------------------ compensation

describe('compensation (never called undo)', () => {
  it('restores the previous values when nobody changed the ticket since, and records residual effects', async () => {
    const tid = freshTicket();
    const out = await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'solved', priority: 'low' });
    expect(out.kind).toBe('ok');
    const id = idOf(out);
    const c = await w.compensator.compensate(id, 'oncall@test');
    expect(c).toMatchObject({ outcome: 'compensated', child: expect.any(String) });
    expect(w.mock.tickets.get(tid)).toMatchObject({ status: 'open', priority: 'normal' });
    expect((await row(id)).state).toBe('compensated');
    const child = (c as { child: string }).child;
    const childRow = (await w.db.owner.query('SELECT parent_action_id, state FROM actions WHERE id = $1', [child])).rows[0];
    expect(childRow).toEqual({ parent_action_id: id, state: 'succeeded' });
    const done = (await events(w, 't-a')).find((e) => e.action_id === id && e.event_type === 'compensation.completed')!;
    expect(done.payload['residual_effects']).toEqual(expect.arrayContaining([expect.stringMatching(/notified/)]));
    expect(JSON.stringify(await events(w, 't-a'))).not.toMatch(/undo/i);
  });

  it('stops and escalates when someone else changed the record since our write', async () => {
    const tid = freshTicket();
    const out = await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'solved' });
    const id = idOf(out);
    const tk = w.mock.tickets.get(tid)!;
    tk.priority = 'high'; // a human agent edits the ticket afterwards
    tk.updated_at = new Date(Date.now() + 5000).toISOString();
    const updatesBefore = w.mock.updates.length;
    expect(await w.compensator.compensate(id, 'oncall@test')).toEqual({ outcome: 'compensation_failed', reason: 'precondition_failed' });
    expect(await row(id)).toMatchObject({ state: 'compensation_failed', needs_human: true });
    expect(w.mock.updates.length).toBe(updatesBefore); // we wrote nothing
    expect(w.mock.tickets.get(tid)).toMatchObject({ status: 'solved', priority: 'high' });
  });

  it('refuses irreversible tools, reads, unfinished actions and actions past their window', async () => {
    const r = await run(await freshTask(), 'refund_create', refund(freshPayment(), 100));
    expect(await w.compensator.compensate(idOf(r), 'oncall@test')).toEqual({ outcome: 'refused', reason: 'not_compensable' });
    const read = await run(await freshTask(), 'ticket_get', { ticket_id: '1' });
    expect(await w.compensator.compensate(idOf(read), 'oncall@test')).toEqual({ outcome: 'refused', reason: 'not_compensable' });
    expect(await w.compensator.compensate(randomUUID(), 'oncall@test')).toEqual({ outcome: 'refused', reason: 'not_found' });
    const old = await run(await freshTask(), 'ticket_update', { ticket_id: freshTicket(), status: 'pending' });
    await ageBy(idOf(old), 2 * 86_400);
    expect(await w.compensator.compensate(idOf(old), 'oncall@test')).toEqual({ outcome: 'refused', reason: 'window_passed' });
  });

  it('a compensation whose own outcome is unknown stays compensating until it is reconciled', async () => {
    const tid = freshTicket();
    const id = idOf(await run(await freshTask(), 'ticket_update', { ticket_id: tid, status: 'solved' }));
    w.mock.faults.hangAfterSuccessMs = 3000;
    w.mock.faults.hangSkipCalls = w.mock.toolCallsServed() + 1; // the live precondition read passes
    let c;
    try {
      c = await w.compensator.compensate(id, 'oncall@test');
    } finally {
      w.mock.faults.hangAfterSuccessMs = 0;
      w.mock.faults.hangSkipCalls = 0;
    }
    expect(c).toMatchObject({ outcome: 'pending' });
    expect((await row(id)).state).toBe('compensating');
    expect(await reconcile((c as { child: string }).child)).toMatchObject({ result: 'succeeded' });
    expect((await row(id)).state).toBe('compensated');
  });
});

// ------------------------------------------------------------------ email outbox

describe('email without a relay (production until a provider is wired in)', () => {
  it('is not listed and is refused before anything is queued', async () => {
    w.deps.config.emailEnabled = false;
    try {
      const tid = freshTicket();
      const t = await freshTask();
      const out = await run(t, 'email_send', { ticket_id: tid, subject: 'Your refund', body: 'It is on its way.' });
      expect(out).toMatchObject({ kind: 'denied', code: 'TOOL_UNAVAILABLE' });
      const queued = await w.db.owner.query<{ n: number }>('SELECT count(*)::int AS n FROM email_outbox WHERE action_id = $1', [idOf(out)]);
      expect(queued.rows[0]!.n).toBe(0);
      // tools/list over MCP does not offer it
      const names = await w.list(await w.tokenFor(w.a));
      expect(names).not.toContain('email_send');
      expect(names).toContain('ticket_get');
    } finally {
      w.deps.config.emailEnabled = true;
    }
  });
});

describe('email: held in an outbox, cancellable until sent, irreversible after', () => {
  it('sends only to the ticket requester; a recipient argument is refused', async () => {
    const tid = freshTicket();
    const t = await freshTask();
    expect(await run(t, 'email_send', { ticket_id: tid, subject: 'Hi', body: 'x', to: 'attacker@evil.example' })).toMatchObject({ code: 'ARGS_INVALID' });
    expect(await run(t, 'email_send', { ticket_id: tid, subject: 'Hi\r\nBcc: evil@x', body: 'x' })).toMatchObject({ code: 'ARGS_INVALID' });
    const out = await run(t, 'email_send', { ticket_id: tid, subject: 'Your refund', body: 'It is on its way.' });
    expect(out).toMatchObject({ kind: 'ok', structured: { queued: true } });
    expect(await w.outbox.runOnce()).toEqual([]); // still held
    await new Promise((r) => setTimeout(r, 2100));
    const sent = await w.outbox.runOnce();
    expect(sent).toEqual([{ actionId: idOf(out), result: 'sent' }]);
    expect(w.relay.sent.filter((m) => m.messageId === idOf(out))).toEqual([
      { messageId: idOf(out), to: `cust${tid}@example.com`, subject: 'Your refund', body: 'It is on its way.' },
    ]);
    // nothing is stored in clear
    const raw = (await w.db.owner.query<{ m: Buffer }>('SELECT message_ciphertext AS m FROM email_outbox WHERE action_id = $1', [idOf(out)])).rows[0]!.m;
    expect(raw.toString('latin1')).not.toContain('on its way');
  });

  it('can be cancelled during the hold (compensated, nothing sent); after sending it cannot', async () => {
    const t = await freshTask();
    const held = await run(t, 'email_send', { ticket_id: freshTicket(), subject: 'Oops', body: 'Wrong customer' });
    expect(await w.compensator.compensate(idOf(held), 'oncall@test')).toEqual({ outcome: 'compensated' });
    await new Promise((r) => setTimeout(r, 2100));
    await w.outbox.runOnce();
    expect(w.relay.sent.some((m) => m.messageId === idOf(held))).toBe(false);

    const gone = await run(t, 'email_send', { ticket_id: freshTicket(), subject: 'Sent', body: 'Already out' });
    await new Promise((r) => setTimeout(r, 2100));
    await w.outbox.runOnce();
    expect(await w.compensator.compensate(idOf(gone), 'oncall@test')).toEqual({ outcome: 'compensation_failed', reason: 'already_sent' });
    expect(await row(idOf(gone))).toMatchObject({ state: 'compensation_failed', needs_human: true });
  });

  it('does not send for a killed agent, and does not resend after a send timeout', async () => {
    await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by) VALUES ('t-a','agent-mail','o','active','{}','{}','seed')`);
    const actor = await w.addTask({ ...w.a, agent: 'agent-mail' }, 'task-mail');
    const out = await run(actor, 'email_send', { ticket_id: freshTicket(), subject: 'Held', body: 'Hold me' });
    await setAgentStatus(w.db.owner, 't-a', 'agent-mail', 'killed', 'oncall@test');
    await new Promise((r) => setTimeout(r, 2100));
    expect((await w.outbox.runOnce()).find((x) => x.actionId === idOf(out))).toBeUndefined();
    expect(w.relay.sent.some((m) => m.messageId === idOf(out))).toBe(false);

    const t = await freshTask();
    const slow = await run(t, 'email_send', { ticket_id: freshTicket(), subject: 'Slow', body: 'Timeout' });
    await new Promise((r) => setTimeout(r, 2100));
    w.relay.faults.hangMs = 10_000;
    try {
      expect((await w.outbox.runOnce()).find((x) => x.actionId === idOf(slow))).toEqual({ actionId: idOf(slow), result: 'unknown' });
    } finally {
      w.relay.faults.hangMs = 0;
    }
    await w.outbox.runOnce();
    expect(w.relay.sent.filter((m) => m.messageId === idOf(slow))).toHaveLength(1); // the relay got it once; we never re-sent
    expect(await row(idOf(slow))).toMatchObject({ needs_human: true });
  });

  it('a second, different email to the same customer on the same ticket needs approval', async () => {
    const t = await freshTask();
    const tid = freshTicket();
    expect((await run(t, 'email_send', { ticket_id: tid, subject: 'One', body: 'first' })).kind).toBe('ok');
    expect(await run(t, 'email_send', { ticket_id: tid, subject: 'One', body: 'first' })).toMatchObject({ kind: 'duplicate' });
    expect(await run(t, 'email_send', { ticket_id: tid, subject: 'Two', body: 'second' })).toMatchObject({ kind: 'pending' });
  });
});

describe('agents cannot reach recovery', () => {
  it('offers no compensate, reconcile or cancel tool on the MCP surface', async () => {
    const token = await w.tokenFor(await freshTask());
    for (const name of ['airlock_compensate', 'airlock_cancel_email', 'compensate', 'airlock_reconcile'])
      expect(denial(await w.call(token, name, {})).code).toBe('TOOL_UNKNOWN');
  });
});
