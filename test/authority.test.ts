import { randomUUID } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { activatePolicy, createBudgetAccount, setAgentStatus, setTenantMode } from '../src/admin.js';
import { handleToolCall, type CallOutcome } from '../src/pipeline.js';
import { CedarPolicyEngine, checkPolicySet } from '../src/policy.js';
import { registerTool } from '../src/registry.js';
import { createWorld, DEFAULT_POLICY, denial, events, type Actor, type World } from './helpers/world.js';

let w: World;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { decisionDeadlineMs: 4000, driftCheckMaxAgeMs: 60_000 } });
});
afterAll(async () => w.close());

const refund = (payment_id: string, amount_minor: number, extra: Record<string, unknown> = {}) => ({
  payment_id,
  amount_minor,
  currency: 'USD',
  reason: 'requested_by_customer',
  ...extra,
});
const refundsOn = (pid: string) => w.billing.refunds.filter((r) => r.payment_id === pid);
async function viaPipeline(actor: Actor, name: string, args: unknown): Promise<CallOutcome> {
  return handleToolCall(w.deps, await w.principal(actor), name, args);
}
async function account(id: string, tenant = 't-a') {
  return (
    await w.db.owner.query<{ limit_minor: number; committed_minor: number; reserved_minor: number }>(
      'SELECT limit_minor, committed_minor, reserved_minor FROM budget_accounts WHERE tenant_id = $1 AND id = $2',
      [tenant, id],
    )
  ).rows[0]!;
}
let taskSeq = 0;
const freshTask = (a: Actor = w.a, opts?: Parameters<World['addTask']>[2]) => w.addTask(a, `t2-${++taskSeq}`, opts);

// ------------------------------------------------------------------------------------------ Cedar

describe('Cedar policy: load-time checks', () => {
  it('accepts the default policy', () => {
    expect(checkPolicySet(DEFAULT_POLICY).ok).toBe(true);
  });

  it.each([
    ['a forbid that covers only invoke (invoke_unattended would stay permitted)',
      'permit (principal, action in Airlock::Action::"any_invoke", resource);\nforbid (principal, action == Airlock::Action::"invoke", resource);'],
    ['an unguarded optional attribute (strict validation)',
      'permit (principal, action in Airlock::Action::"any_invoke", resource) when { context.args.amount_minor < 10 };'],
    ['an unknown attribute', 'permit (principal, action in Airlock::Action::"any_invoke", resource) when { principal.role == "admin" };'],
    ['a template', 'permit (principal == ?principal, action in Airlock::Action::"any_invoke", resource);'],
    ['text that does not parse', 'permit (principal, action, resource'],
    ['an empty set', ''],
  ])('rejects %s', (_n, text) => {
    expect(checkPolicySet(text).ok).toBe(false);
  });

  it('records activation in the ledger and denies the runtime role any write to policy_sets', async () => {
    const ev = (await events(w, 't-a')).filter((e) => e.event_type === 'policy.activated');
    expect(ev.length).toBeGreaterThanOrEqual(1);
    expect(ev[0]!.payload).toMatchObject({ by: 'policy-admin@test' });
    await expect(w.db.app.query(`UPDATE policy_sets SET cedar_policies = 'x'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`INSERT INTO policy_sets(tenant_id, version, cedar_policies, created_by, active) VALUES ('t-a','v','x','me',false)`)).rejects.toThrow(/permission denied/);
  });
});

describe('Cedar policy: decisions', () => {
  it('permits a small refund unattended and executes it once', async () => {
    const t = await freshTask();
    const r = await w.call(await w.tokenFor(t), 'refund_create', refund('pay_bulk0', 1500));
    expect(r.isError).toBeFalsy();
    expect(r.structuredContent).toMatchObject({ payment_id: 'pay_bulk0', amount_minor: 1500 });
    expect(refundsOn('pay_bulk0')).toHaveLength(1);
  });

  it('turns a refund above the unattended threshold into approval_required, and sends nothing yet', async () => {
    const t = await freshTask();
    const r = await w.call(await w.tokenFor(t), 'refund_create', refund('pay_bulk1', 3000));
    expect(denial(r)).toMatchObject({ decision: 'approval_required' });
    expect(refundsOn('pay_bulk1')).toHaveLength(0);
  });

  it('fails closed when approval is required but the tool has no approver role', async () => {
    await w.db.owner.query(`UPDATE tool_definitions SET approval_role = NULL WHERE gateway_name = 'refund_create' AND status = 'active'`);
    try {
      const r = await viaPipeline(await freshTask(), 'refund_create', refund('pay_bulk17', 3000));
      expect(r).toMatchObject({ kind: 'denied', code: 'APPROVAL_UNSUPPORTED' });
    } finally {
      await w.db.owner.query(`UPDATE tool_definitions SET approval_role = 'refund_approver' WHERE gateway_name = 'refund_create' AND status = 'active'`);
    }
    expect(refundsOn('pay_bulk17')).toHaveLength(0);
  });

  it('denies what a forbid matches (reason fraudulent), with a stable code and no policy detail', async () => {
    const t = await freshTask();
    const r = await w.call(await w.tokenFor(t), 'refund_create', refund('pay_bulk2', 100, { reason: 'fraudulent' }));
    expect(denial(r)).toEqual({ decision: 'deny', code: 'POLICY_DENIED', hint: 'Policy does not permit this action.', action_id: expect.any(String) });
    expect(JSON.stringify(r)).not.toMatch(/forbid|fraud|policy[0-9]/);
    expect(refundsOn('pay_bulk2')).toHaveLength(0);
  });

  it('denies when a forbid errors at evaluation, where plain Cedar would skip the forbid and allow', async () => {
    // Validates strictly, but overflows Long for any amount >= 1000 at run time.
    const erroring = `${DEFAULT_POLICY}
forbid (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"refund_create")
  when { context.args has amount_minor && context.args.amount_minor * 10000000000000000 > 0 };`;
    expect(checkPolicySet(erroring).ok).toBe(true);
    await activatePolicy(w.db.owner, 't-a', erroring, 'policy-admin@test');
    try {
      const t = await freshTask();
      const r = await w.call(await w.tokenFor(t), 'refund_create', refund('pay_bulk3', 1000));
      expect(denial(r)).toMatchObject({ decision: 'deny', code: 'POLICY_ERROR' });
      expect(refundsOn('pay_bulk3')).toHaveLength(0);
    } finally {
      await activatePolicy(w.db.owner, 't-a', DEFAULT_POLICY, 'policy-admin@test');
    }
  });

  it('denies when the engine throws, when no policy is active, and when the stored text was edited', async () => {
    const t = await freshTask();
    const real = w.deps.policy;
    w.deps.policy = { evaluate: async () => { throw new Error('boom'); } };
    try {
      expect((await viaPipeline(t, 'refund_create', refund('pay_bulk4', 100))) as { code?: string }).toMatchObject({ kind: 'denied', code: 'POLICY_ERROR' });
    } finally {
      w.deps.policy = real;
    }
    await w.db.owner.query(`UPDATE policy_sets SET active = false WHERE tenant_id = 't-a'`);
    try {
      expect(await viaPipeline(t, 'ticket_get', { ticket_id: '1' })).toMatchObject({ kind: 'denied', code: 'POLICY_UNAVAILABLE' });
    } finally {
      await activatePolicy(w.db.owner, 't-a', DEFAULT_POLICY, 'policy-admin@test');
    }
    // An admin edits the text in place without a new version: refused.
    const engine = new CedarPolicyEngine(w.db.app);
    w.deps.policy = engine;
    await w.db.owner.query(`UPDATE policy_sets SET cedar_policies = cedar_policies || ' ' WHERE tenant_id = 't-a' AND active`);
    try {
      expect(await viaPipeline(t, 'ticket_get', { ticket_id: '1' })).toMatchObject({ kind: 'denied', code: 'POLICY_ERROR' });
    } finally {
      await w.db.owner.query(`UPDATE policy_sets SET cedar_policies = rtrim(cedar_policies, ' ') WHERE tenant_id = 't-a' AND active`);
      w.deps.policy = real;
      await activatePolicy(w.db.owner, 't-a', DEFAULT_POLICY, 'policy-admin@test');
    }
    expect(refundsOn('pay_bulk4')).toHaveLength(0);
  });
});

// ------------------------------------------------------------------------------------------ contracts and limits

describe('argument contract for refund_create', () => {
  it.each([
    ['invented field', refund('pay_bulk5', 100, { idempotency_key: 'x' })],
    ['agent-chosen tenant', refund('pay_bulk5', 100, { tenant_id: 't-b' })],
    ['zero amount', refund('pay_bulk5', 0)],
    ['negative amount', refund('pay_bulk5', -5)],
    ['fractional amount', refund('pay_bulk5', 10.5)],
    ['amount as string', refund('pay_bulk5', '100' as unknown as number)],
    ['lowercase currency', refund('pay_bulk5', 100, { currency: 'usd' })],
    ['unknown reason', refund('pay_bulk5', 100, { reason: 'because' })],
    ['payment id with injection', refund("pay_1' OR '1'='1", 100)],
  ])('denies %s with ARGS_INVALID and refunds nothing', async (_n, args) => {
    const r = await viaPipeline(await freshTask(), 'refund_create', args);
    expect(r).toMatchObject({ kind: 'denied', code: 'ARGS_INVALID' });
    expect(refundsOn('pay_bulk5')).toHaveLength(0);
  });

  it("denies a refund against another tenant's payment, the same as a missing one", async () => {
    const t = await freshTask();
    expect(await viaPipeline(t, 'refund_create', refund('pay_b1', 100))).toMatchObject({ code: 'RESOURCE_UNAVAILABLE' });
    expect(await viaPipeline(t, 'refund_create', refund('pay_nope', 100))).toMatchObject({ code: 'RESOURCE_UNAVAILABLE' });
    expect(refundsOn('pay_b1')).toHaveLength(0);
  });

  it('denies a refund in a currency other than the payment currency, or above what is left to refund', async () => {
    const t = await freshTask();
    expect(await viaPipeline(t, 'refund_create', refund('pay_bulk6', 100, { currency: 'EUR' }))).toMatchObject({ code: 'RESOURCE_CONFLICT' });
    w.billing.payments.get('pay_bulk6')!.refunded_minor = 4_950;
    try {
      expect(await viaPipeline(t, 'refund_create', refund('pay_bulk6', 100))).toMatchObject({ code: 'RESOURCE_CONFLICT' });
    } finally {
      w.billing.payments.get('pay_bulk6')!.refunded_minor = 0;
    }
  });

  it('enforces the per-call limit from the grant, and treats a missing limit as zero', async () => {
    expect(await viaPipeline(await freshTask(), 'refund_create', refund('pay_a1', 5001))).toMatchObject({ code: 'LIMIT_EXCEEDED' }); // payment has 10,000 left
    const noLimit = await freshTask(w.a, { limits: {} });
    expect(await viaPipeline(noLimit, 'refund_create', refund('pay_bulk7', 1))).toMatchObject({ code: 'LIMIT_EXCEEDED' });
    expect(refundsOn('pay_bulk7')).toHaveLength(0);
  });

  it('refuses to register a write tool without identity fields, dedupe mode and reconciliation spec', async () => {
    await expect(
      registerTool(w.db.owner, {
        serverId: 'billing', name: 'refund_create_v9', gatewayName: 'refund_v9', inputSchema: {}, description: '',
        upstreamHash: Buffer.alloc(32), contractId: 'refund_create.v1', risk: 'irreversible', category: 'money', acceptedBy: 'x',
      }),
    ).rejects.toThrow(/check constraint/);
  });
});

// ------------------------------------------------------------------------------------------ dedupe (ADR-0005)

describe('per-task dedupe on identity fields', () => {
  it('returns the original action for an identical refund in the same task and refunds once', async () => {
    const t = await freshTask();
    const token = await w.tokenFor(t);
    const first = await w.call(token, 'refund_create', refund('pay_bulk10', 1000));
    expect(first.isError).toBeFalsy();
    const firstId = first._meta?.['airlock/action-id'];
    const again = await w.call(token, 'refund_create', refund('pay_bulk10', 1000));
    expect(again.isError).toBeFalsy();
    expect(denial(again)).toMatchObject({ decision: 'duplicate', action_id: firstId, state: 'succeeded' });
    expect(refundsOn('pay_bulk10')).toHaveLength(1);
  });

  it('dispatches once when 20 identical refunds arrive at the same moment', async () => {
    const t = await freshTask();
    const results = await Promise.all(Array.from({ length: 20 }, () => viaPipeline(t, 'refund_create', refund('pay_bulk11', 1000))));
    expect(results.filter((r) => r.kind === 'ok')).toHaveLength(1);
    expect(results.filter((r) => r.kind === 'duplicate')).toHaveLength(19);
    expect(refundsOn('pay_bulk11')).toHaveLength(1);
  });

  it('does not let one cent past it: a different amount on the same payment needs approval', async () => {
    const t = await freshTask();
    expect((await viaPipeline(t, 'refund_create', refund('pay_bulk12', 1000))).kind).toBe('ok');
    const r = await viaPipeline(t, 'refund_create', refund('pay_bulk12', 1001));
    expect(r).toMatchObject({ kind: 'pending' });
    const row = await w.db.owner.query(`SELECT force_reason, generation FROM actions WHERE id = $1`, [(r as { actionId: string }).actionId]);
    expect(row.rows[0]).toEqual({ force_reason: 'differs_from_earlier', generation: 1 });
    expect(refundsOn('pay_bulk12')).toHaveLength(1);
  });

  it('needs approval for a refund on a payment that another task already refunded', async () => {
    const t1 = await freshTask();
    const t2 = await freshTask();
    expect((await viaPipeline(t1, 'refund_create', refund('pay_bulk13', 1000))).kind).toBe('ok');
    const r = await viaPipeline(t2, 'refund_create', refund('pay_bulk13', 1000));
    expect(r).toMatchObject({ kind: 'pending' });
    const row = await w.db.owner.query(`SELECT force_reason FROM actions WHERE id = $1`, [(r as { actionId: string }).actionId]);
    expect(row.rows[0].force_reason).toBe('cross_task_resource');
    expect(refundsOn('pay_bulk13')).toHaveLength(1);
  });

  it('never deduplicates reads', async () => {
    const t = await freshTask();
    expect((await viaPipeline(t, 'ticket_get', { ticket_id: '1' })).kind).toBe('ok');
    expect((await viaPipeline(t, 'ticket_get', { ticket_id: '1' })).kind).toBe('ok');
  });

  it('backs the rule with a unique index: a second slot-holding row for the same identity cannot exist', async () => {
    const t = await freshTask();
    const ok = await viaPipeline(t, 'refund_create', refund('pay_bulk14', 1000));
    const id = (ok as { actionId: string }).actionId;
    await expect(
      w.db.owner.query(
        `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key, risk,
                             policy_version, state, identity_key, args_fingerprint, generation, dedupe_mode, primary_subject, args_ciphertext, resource_ref)
         SELECT $2, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key, risk,
                policy_version, 'authorized', identity_key, '\\x00', generation, dedupe_mode, primary_subject, args_ciphertext, resource_ref
           FROM actions WHERE id = $1`,
        [id, randomUUID()],
      ),
    ).rejects.toThrow(/one_write_per_identity/);
  });
});

// ------------------------------------------------------------------------------------------ budgets

describe('budgets (A4 and friends)', () => {
  it('A4: 100 concurrent refunds cannot exceed the cap', async () => {
    await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by)
                            VALUES ('t-a','agent-cap','o','active','{}','{}','seed')`);
    const capActor: Actor = { ...w.a, agent: 'agent-cap', task: 'task-cap', grant: 'grant-cap' };
    await w.db.owner.query(`INSERT INTO tasks(tenant_id, id, agent_id, initiator_id, initiator_kind, status) VALUES ('t-a','task-cap','agent-cap','init-a','idp_user','open')`);
    await w.db.owner.query(`INSERT INTO grants(tenant_id, id, agent_id, task_id, initiator_id, allowed_tools, resource_scope, limits, inputs, expires_at)
                            VALUES ('t-a','grant-cap','agent-cap','task-cap','init-a',ARRAY['refund_create'],'{}','{"money_per_call_minor":5000}','{}', now() + interval '1 hour')`);
    await createBudgetAccount(w.db.owner, 't-a', {
      id: 'cap-usd', scopeType: 'agent', scopeId: 'agent-cap', currency: 'USD', limitMinor: 50_000,
      periodStart: new Date(Date.now() - 1000), periodEnd: new Date(Date.now() + 86_400_000),
    }, 'finance@test');
    const before = w.billing.refunds.length;
    // 100 distinct payments (no dedupe), 1,000 each, against a 50,000 cap. Under heavy parallel load a
    // contended transaction can hit the statement ceiling: that is `busy` (not a policy denial), with
    // nothing dispatched, reserved or recorded, so the same call is retried and must not be deduped.
    let busy = 0; // busy responses, retries included
    let busyCalls = 0; // calls that saw at least one busy response
    const once = async (i: number) => {
      for (let attempt = 0; ; attempt++) {
        const r = await viaPipeline(capActor, 'refund_create', refund(`pay_bulk${20 + i}`, 1000));
        if (r.kind !== 'busy') return r;
        busy++;
        if (attempt === 0) busyCalls++;
        expect(r).toEqual({ kind: 'busy', code: 'BUSY', retryAfterMs: expect.any(Number) });
        if (attempt >= 5) throw new Error('still busy after 5 retries');
        await new Promise((res) => setTimeout(res, r.retryAfterMs));
      }
    };
    let results = await Promise.all(Array.from({ length: 100 }, (_, i) => once(i)));
    // A refund that was sent but whose outcome write timed out stays `dispatched` with its budget held;
    // the reconciler settles it (same-key retry, no second refund). Then it counts as a success.
    const unrecorded = results.filter((r) => r.kind === 'failed' && r.code === 'OUTCOME_NOT_RECORDED');
    if (unrecorded.length) {
      await new Promise((r) => setTimeout(r, 2100)); // stuckAfterMs in the test world
      for (let pass = 0; pass < 3; pass++) {
        await w.db.owner.query(`UPDATE actions SET next_reconcile_at = now() WHERE task_id = 'task-cap' AND state = 'unknown'`);
        await w.reconciler.runOnce();
      }
      const settled = await w.db.owner.query<{ id: string; state: string }>(
        'SELECT id, state FROM actions WHERE id = ANY($1::uuid[])', [unrecorded.map((r) => (r as { actionId: string }).actionId)]);
      expect(settled.rows.map((r) => r.state)).toEqual(unrecorded.map(() => 'succeeded'));
      results = results.map((r) => (r.kind === 'failed' && r.code === 'OUTCOME_NOT_RECORDED' ? { kind: 'ok', actionId: r.actionId, content: [], structured: null } : r));
      console.log(`A4: ${unrecorded.length} outcome(s) not recorded at once, settled by the reconciler`);
    }
    const ok = results.filter((r) => r.kind === 'ok').length;
    const over = results.filter((r) => r.kind === 'denied' && r.code === 'BUDGET_EXCEEDED').length;
    // Every final result is a success or a budget denial; anything else is shown here.
    expect(results.filter((r) => !(r.kind === 'ok' || (r.kind === 'denied' && r.code === 'BUDGET_EXCEEDED')))).toEqual([]);
    // After retries the cap fills exactly: no lost slot, no overshoot.
    expect(ok).toBe(50);
    expect(over).toBe(50);
    // A large share of busy results would mean a real regression, not noise.
    expect(busy).toBeLessThanOrEqual(15);
    expect(w.billing.refunds.length - before).toBe(50);
    expect(await account('cap-usd')).toEqual({ limit_minor: 50_000, committed_minor: 50_000, reserved_minor: 0 });
    // Busy attempts left no action rows: one row per final result.
    const rows = await w.db.owner.query<{ n: number }>(`SELECT count(*)::int AS n FROM actions WHERE task_id = 'task-cap'`);
    expect(rows.rows[0]!.n).toBe(100);
    const line = `A4: busy responses ${busy}, calls that saw busy ${busyCalls} of 100, all retried to a final result`;
    console.log(line);
    if (process.env['AIRLOCK_LATENCY_OUT']) appendFileSync(process.env['AIRLOCK_LATENCY_OUT'], line + '\n');
  }, 120_000);

  it('never lets committed + reserved exceed the limit, for any mix of concurrent amounts (property)', async () => {
    let run = 0;
    await fc.assert(
      fc.asyncProperty(fc.array(fc.integer({ min: 1, max: 2000 }), { minLength: 5, maxLength: 25 }), fc.integer({ min: 1000, max: 15_000 }), async (amounts, cap) => {
        run++;
        const agent = `agent-prop-${run}-${randomUUID().slice(0, 6)}`;
        await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by) VALUES ('t-a',$1,'o','active','{}','{}','seed')`, [agent]);
        const actor = await w.addTask({ ...w.a, agent }, `task-${agent}`, { tools: ['refund_create'] });
        await createBudgetAccount(w.db.owner, 't-a', {
          id: `acct-${agent}`, scopeType: 'agent', scopeId: agent, currency: 'USD', limitMinor: cap,
          periodStart: new Date(Date.now() - 1000), periodEnd: new Date(Date.now() + 86_400_000),
        }, 'finance@test');
        const pays = amounts.map((amt, i) => {
          const id = `pay_p${run}x${i}${randomUUID().slice(0, 4)}`;
          w.billing.payments.set(id, { id, account: 'acct-a', customer_email: `p${i}@example.com`, amount_minor: 5000, currency: 'USD', refunded_minor: 0 });
          return { id, amt };
        });
        const res = await Promise.all(pays.map((p) => viaPipeline(actor, 'refund_create', refund(p.id, p.amt))));
        const succeeded = pays.filter((_, i) => res[i]!.kind === 'ok').reduce((s, p) => s + p.amt, 0);
        const acct = await account(`acct-${agent}`);
        expect(acct.committed_minor + acct.reserved_minor).toBeLessThanOrEqual(cap);
        expect(acct.committed_minor).toBe(succeeded);
        expect(acct.reserved_minor).toBe(0);
        // every denial for money was for budget, nothing else
        for (const r of res) if (r.kind !== 'ok') expect(r).toMatchObject({ code: 'BUDGET_EXCEEDED' });
      }),
      { numRuns: 8 },
    );
  }, 180_000);

  it('denies a refund that no budget covers, and leaves no reservation or resource account behind', async () => {
    await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by) VALUES ('t-a','agent-nobudget','o','active','{}','{}','seed')`);
    const actor = await w.addTask({ ...w.a, agent: 'agent-nobudget' }, 'task-nobudget');
    const r = await viaPipeline(actor, 'refund_create', refund('pay_bulk8', 100));
    expect(r).toMatchObject({ kind: 'denied', code: 'BUDGET_UNCONFIGURED' });
    const res = await w.db.owner.query(`SELECT count(*)::int AS n FROM budget_reservations br JOIN actions a ON a.id = br.action_id WHERE a.agent_id = 'agent-nobudget'`);
    expect(res.rows[0].n).toBe(0);
    expect(refundsOn('pay_bulk8')).toHaveLength(0);
  });

  it('creates one per-payment account capped at the refundable amount and commits into it', async () => {
    const t = await freshTask();
    expect((await viaPipeline(t, 'refund_create', refund('pay_bulk9', 1200))).kind).toBe('ok');
    const r = await w.db.owner.query<{ limit_minor: number; committed_minor: number; reserved_minor: number }>(
      `SELECT limit_minor, committed_minor, reserved_minor FROM budget_accounts WHERE tenant_id='t-a' AND scope_type='resource'
         AND scope_id = (SELECT resource_ref FROM actions WHERE task_id = $1 AND state = 'succeeded' LIMIT 1)`,
      [t.task],
    );
    expect(r.rows[0]).toEqual({ limit_minor: 5000, committed_minor: 1200, reserved_minor: 0 });
  });

  it('keeps the budget reserved when the outcome is unknown, and blocks retries in that task', async () => {
    const t = await freshTask();
    const before = (await account('agent-a-usd')).reserved_minor;
    w.billing.faults.hangAfterSuccessMs = 3000; // the refund happens, the answer never arrives in time
    w.billing.faults.hangSkipCalls = w.billing.toolCallsServed() + 1; // let the facts read through
    let r: CallOutcome;
    try {
      r = await viaPipeline(t, 'refund_create', refund('pay_bulk15', 700));
    } finally {
      w.billing.faults.hangAfterSuccessMs = 0;
      w.billing.faults.hangSkipCalls = 0;
    }
    expect(r).toMatchObject({ kind: 'unknown' });
    const id = (r as { actionId: string }).actionId;
    expect((await w.db.owner.query('SELECT state FROM actions WHERE id = $1', [id])).rows[0].state).toBe('unknown');
    expect(refundsOn('pay_bulk15')).toHaveLength(1); // the side effect did happen
    expect((await account('agent-a-usd')).reserved_minor - before).toBe(700);
    // same args: the unknown action stands, nothing is re-sent
    expect(await viaPipeline(t, 'refund_create', refund('pay_bulk15', 700))).toMatchObject({ kind: 'duplicate', actionId: id, state: 'unknown' });
    // different args: blocked until the unknown is resolved
    expect(await viaPipeline(t, 'refund_create', refund('pay_bulk15', 701))).toMatchObject({ kind: 'denied', code: 'ACTION_UNRESOLVED' });
    expect(refundsOn('pay_bulk15')).toHaveLength(1);
  });

  it('releases the budget and frees the slot only on a proven no-effect rejection', async () => {
    const t = await freshTask();
    const before = await account('agent-a-usd');
    const real = w.deps.connector.call.bind(w.deps.connector);
    // Between the facts read and the dispatch, someone else refunds the payment in full.
    w.deps.connector.call = async (input) => {
      if (input.toolName === 'refund_create') w.billing.payments.get('pay_bulk16')!.refunded_minor = 5000;
      return real(input);
    };
    let r: CallOutcome;
    try {
      r = await viaPipeline(t, 'refund_create', refund('pay_bulk16', 900));
    } finally {
      w.deps.connector.call = real;
    }
    expect(r).toMatchObject({ kind: 'failed', code: 'UPSTREAM_REJECTED' });
    const after = await account('agent-a-usd');
    expect(after.reserved_minor).toBe(before.reserved_minor);
    expect(after.committed_minor).toBe(before.committed_minor);
    const row = await w.db.owner.query('SELECT state, slot_held FROM actions WHERE id = $1', [(r as { actionId: string }).actionId]);
    expect(row.rows[0]).toEqual({ state: 'failed', slot_held: false });
    expect(refundsOn('pay_bulk16')).toHaveLength(0);
  });

  it('does not let the runtime role widen a budget or write reservations directly', async () => {
    await expect(w.db.app.query(`UPDATE budget_accounts SET limit_minor = 99999999`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`UPDATE budget_accounts SET committed_minor = 0`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`INSERT INTO budget_accounts(tenant_id, id, scope_type, scope_id, currency, period_start, period_end, limit_minor)
                                 VALUES ('t-a','mine','agent','agent-a','USD', now(), now() + interval '1 day', 99999999)`)).rejects.toThrow(/only create resource accounts/);
    await expect(w.db.app.query(`UPDATE budget_reservations SET status = 'released'`)).rejects.toThrow(/permission denied/);
  });
});

// ------------------------------------------------------------------------------------------ kill switch

describe('kill switch (A10: pending and approved-but-undispatched)', () => {
  it('moves authorized and pending actions to denied, releases their budget, and blocks new calls', async () => {
    await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by) VALUES ('t-a','agent-kill','o','active','{}','{}','seed')`);
    const actor = await w.addTask({ ...w.a, agent: 'agent-kill' }, 'task-kill');
    await createBudgetAccount(w.db.owner, 't-a', {
      id: 'kill-usd', scopeType: 'agent', scopeId: 'agent-kill', currency: 'USD', limitMinor: 10_000,
      periodStart: new Date(Date.now() - 1000), periodEnd: new Date(Date.now() + 86_400_000),
    }, 'finance@test');
    // Two actions waiting to be dispatched, as Phase 3 will create them: one approved, one pending.
    const tool = (await w.db.owner.query(`SELECT id FROM tool_definitions WHERE gateway_name='refund_create' AND status='active'`)).rows[0].id;
    const ids = [randomUUID(), randomUUID()];
    for (const [i, state] of (['authorized', 'pending_approval'] as const).entries()) {
      await w.db.owner.query(
        `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key, risk, policy_version,
                             state, identity_key, args_fingerprint, dedupe_mode, primary_subject, args_ciphertext)
         VALUES ($1,'t-a','agent-kill',$2,'init-a',$3,$4,'billing:refund_create','irreversible','v',$5,$6,'\\x01','effect','subj_x','\\x01')`,
        [ids[i], actor.grant, actor.task, tool, state, Buffer.from(`id${i}`)],
      );
      await w.db.owner.query(`SELECT reserve_budget('t-a', $1, ARRAY['kill-usd'], 2000)`, [ids[i]]);
    }
    expect((await account('kill-usd')).reserved_minor).toBe(4000);

    const swept = await setAgentStatus(w.db.owner, 't-a', 'agent-kill', 'killed', 'oncall@test');
    expect(swept).toBe(2);
    const rows = await w.db.owner.query(`SELECT state, deny_code FROM actions WHERE id = ANY($1) ORDER BY id`, [ids]);
    for (const r of rows.rows) expect(r).toEqual({ state: 'denied', deny_code: 'AGENT_DISABLED' });
    expect((await account('kill-usd')).reserved_minor).toBe(0);
    const ev = (await events(w, 't-a')).filter((e) => e.event_type === 'agent.status_changed' && e.payload['agent'] === 'agent-kill');
    expect(ev[0]!.payload).toMatchObject({ status: 'killed', by: 'oncall@test' });

    // New calls: rejected at authentication.
    const res = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${await w.tokenFor(actor)}`, 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/list' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    await res.text();
    expect(res.status).toBe(401);
  });
});

// ------------------------------------------------------------------------------------------ shadow mode

describe('shadow mode (non-production only)', () => {
  it('is refused in production', async () => {
    await expect(setTenantMode(w.db.owner, 't-b', 'shadow', 'me', 'production')).rejects.toThrow(/not available in production/);
  });

  it('records the would-be decision for writes and dispatches nothing; reads still work', async () => {
    await setTenantMode(w.db.owner, 't-b', 'shadow', 'qa@test', 'test');
    try {
      const before = w.billing.refunds.length;
      const reserved = (await account('agent-b-usd', 't-b')).reserved_minor;
      const permit = await viaPipeline(w.b, 'refund_create', refund('pay_b1', 500));
      expect(permit).toMatchObject({ kind: 'shadow', wouldBe: 'permit' });
      const deny = await viaPipeline(w.b, 'refund_create', refund('pay_b1', 500, { reason: 'fraudulent' }));
      expect(deny).toMatchObject({ kind: 'shadow', wouldBe: 'deny', code: 'POLICY_DENIED' });
      const approval = await viaPipeline(w.b, 'refund_create', refund('pay_b1', 4000));
      expect(approval).toMatchObject({ kind: 'shadow', wouldBe: 'approval_required' });
      expect(w.billing.refunds.length).toBe(before);
      expect((await account('agent-b-usd', 't-b')).reserved_minor).toBe(reserved);
      const ev = (await events(w, 't-b')).filter((e) => e.event_type === 'action.shadow');
      expect(ev.map((e) => e.payload['would_be'])).toEqual(['permit', 'deny', 'approval_required']);
      // reads are enforced as usual and served
      expect((await viaPipeline(w.b, 'ticket_get', { ticket_id: '2' })).kind).toBe('ok');
    } finally {
      await setTenantMode(w.db.owner, 't-b', 'enforce', 'qa@test', 'test');
    }
  });
});
