import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { FileCheckpointStore, LocalSigner, publishCheckpoints, verifyTenant } from '../src/checkpoints.js';
import { MeteredConnector, Metrics } from '../src/metrics.js';
import { handleToolCall } from '../src/pipeline.js';
import { createWorld, type World } from './helpers/world.js';

let w: World;
let store: FileCheckpointStore;
let signer: LocalSigner;
let metrics: Metrics;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
  store = new FileCheckpointStore(mkdtempSync(path.join(tmpdir(), 'airlock-cp-')));
  signer = new LocalSigner('test-1');
  metrics = new Metrics(w.db.app);
  w.deps.metrics = metrics;
  w.deps.connector = new MeteredConnector(w.deps.connector, metrics);
});
afterAll(async () => w.close());

let seq = 0;
const freshTask = () => w.addTask(w.a, `p5-${++seq}`);
const run = async (name: string, args: unknown) => handleToolCall(w.deps, await w.principal(await freshTask()), name, args);
async function someActivity(n = 3) {
  for (let i = 0; i < n; i++) await run('ticket_get', { ticket_id: '1' });
}
async function asSuperuser(sql: string, params: unknown[] = []) {
  await w.db.owner.query('ALTER TABLE ledger_events DISABLE TRIGGER USER');
  await w.db.owner.query('ALTER TABLE ledger_heads DISABLE TRIGGER USER');
  try {
    await w.db.owner.query(sql, params);
  } finally {
    await w.db.owner.query('ALTER TABLE ledger_events ENABLE TRIGGER USER');
    await w.db.owner.query('ALTER TABLE ledger_heads ENABLE TRIGGER USER');
  }
}
/** Recompute every hash and the head for a tenant: what a superuser would do to hide an edit. */
const RECOMPUTE = `
DO $$ DECLARE r record; prev bytea := '\\x0000000000000000000000000000000000000000000000000000000000000000'::bytea; h bytea;
BEGIN
  FOR r IN SELECT * FROM ledger_events WHERE tenant_id = 't-a' ORDER BY seq LOOP
    h := sha256(prev || ledger_lp(r.tenant_id) || int8send(r.seq) || ledger_lp(r.event_type) || ledger_lp(ledger_ts(r.recorded_at)) || ledger_lp(r.payload));
    UPDATE ledger_events SET prev_hash = prev, hash = h WHERE tenant_id = 't-a' AND seq = r.seq;
    prev := h;
  END LOOP;
  UPDATE ledger_heads SET last_hash = prev, last_seq = (SELECT max(seq) FROM ledger_events WHERE tenant_id = 't-a') WHERE tenant_id = 't-a';
END $$;`;

describe('signed checkpoints and ledger verification (A7, beyond the hash chain)', () => {
  it('publishes signed heads as the signer role, and a clean ledger verifies', async () => {
    await someActivity();
    const cps = await publishCheckpoints(w.db.signer, signer, store);
    expect(cps.map((c) => c.tenant)).toEqual(expect.arrayContaining(['t-a', 't-b', '_system']));
    const r = await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store);
    expect(r).toMatchObject({ ok: true, chain: { ok: true }, checkpoints: { problems: [] }, projections: { mismatches: [] } });
    expect(r.projections.checked).toBeGreaterThan(0);
    expect(r.unanchored_events).toBe(0);
    expect(await publishCheckpoints(w.db.signer, signer, store)).toEqual([]); // nothing new, nothing signed
    await someActivity(1);
    expect((await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store)).unanchored_events).toBeGreaterThan(0);
  });

  it('catches a superuser who edits an event and recomputes the whole chain and head', async () => {
    await someActivity();
    await publishCheckpoints(w.db.signer, signer, store);
    const victim = (await w.db.owner.query<{ seq: number }>(`SELECT seq FROM ledger_events WHERE tenant_id = 't-a' AND event_type = 'action.denied' ORDER BY seq LIMIT 1`)).rows[0]
      ?? (await w.db.owner.query<{ seq: number }>(`SELECT seq FROM ledger_events WHERE tenant_id = 't-a' ORDER BY seq LIMIT 1 OFFSET 3`)).rows[0]!;
    await asSuperuser(`UPDATE ledger_events SET payload = '{"rewritten":true}' WHERE tenant_id = 't-a' AND seq = $1`, [victim.seq]);
    await asSuperuser(RECOMPUTE);
    const r = await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store);
    expect(r.chain.ok).toBe(false); // the newest checkpoint's hash no longer matches
    expect(r.checkpoints.problems.some((p) => /hash differs/.test(p))).toBe(true);
    expect(r.ok).toBe(false);
  });

  it('catches deleted tail rows that a checkpoint covered', async () => {
    const r0 = await verifyTenant(w.db.verifier, 't-b', signer.publicKey(), store);
    expect(r0.ok).toBe(true);
    await asSuperuser(`DELETE FROM ledger_events WHERE tenant_id = 't-b' AND seq = (SELECT max(seq) FROM ledger_events WHERE tenant_id = 't-b')`);
    await asSuperuser(`UPDATE ledger_heads SET last_seq = last_seq - 1, last_hash = (SELECT hash FROM ledger_events WHERE tenant_id = 't-b' ORDER BY seq DESC LIMIT 1) WHERE tenant_id = 't-b'`);
    const r = await verifyTenant(w.db.verifier, 't-b', signer.publicKey(), store);
    expect(r.ok).toBe(false);
    expect(r.checkpoints.problems.join(' ')).toMatch(/no such ledger event|hash differs/);
  });

  it('rejects a checkpoint not signed by the signer key', async () => {
    const cps = await store.list('_system');
    const forged = { ...cps.at(-1)!, seq: cps.at(-1)!.seq };
    const other = new LocalSigner('test-1');
    const { sig: _s, ...body } = forged;
    const { jcs } = await import('../src/canonical.js');
    forged.sig = (await other.sign(Buffer.from(jcs(body), 'utf8'))).toString('base64url');
    store.overwrite('_system', [...cps.slice(0, -1), forged]);
    const r = await verifyTenant(w.db.verifier, '_system', signer.publicKey(), store);
    expect(r.checkpoints.problems.some((p) => /bad signature/.test(p))).toBe(true);
    store.overwrite('_system', cps);
  });

  it('catches an action row edited to disagree with the ledger (projection tampering)', async () => {
    const out = await run('ticket_get', { ticket_id: '1' });
    const id = (out as { actionId: string }).actionId;
    await w.db.owner.query('ALTER TABLE actions DISABLE TRIGGER actions_guard');
    try {
      await w.db.owner.query(`UPDATE actions SET state = 'failed' WHERE id = $1`, [id]);
    } finally {
      await w.db.owner.query('ALTER TABLE actions ENABLE TRIGGER actions_guard');
    }
    const r = await verifyTenant(w.db.verifier, 't-a', signer.publicKey(), store);
    expect(r.projections.mismatches).toEqual(expect.arrayContaining([{ action: id, state: 'failed', ledger_implies: 'succeeded' }]));
  });

  it('runs the signer as a role that can read heads and nothing else', async () => {
    await expect(w.db.signer.query('SELECT payload FROM ledger_events LIMIT 1')).rejects.toThrow(/permission denied/);
    await expect(w.db.signer.query('SELECT * FROM actions LIMIT 1')).rejects.toThrow(/permission denied/);
    await expect(w.db.signer.query(`UPDATE ledger_heads SET last_seq = 0`)).rejects.toThrow(/permission denied/);
  });
});

describe('metrics', () => {
  it('counts calls by tool, outcome and code, measures added latency, and carries no tenant data', async () => {
    await run('ticket_get', { ticket_id: '1' });
    await run('ticket_get', { ticket_id: '2' }); // another tenant's ticket: denied
    const text = await metrics.render();
    expect(text).toMatch(/airlock_tool_calls_total\{code="",outcome="ok",tool="ticket_get"\} \d+/);
    expect(text).toMatch(/airlock_tool_calls_total\{code="RESOURCE_UNAVAILABLE",outcome="denied",tool="ticket_get"\} \d+/);
    expect(text).toMatch(/airlock_added_latency_seconds_window_quantile\{tool="ticket_get",quantile="0.99"\} [0-9.]+/);
    expect(text).toMatch(/airlock_downstream_seconds_count\{tool="ticket_get"\} \d+/);
    expect(text).toMatch(/airlock_unknown_actions \d+/);
    expect(text).toMatch(/airlock_needs_human \d+/);
    for (const leak of ['t-a', 't-b', 'agent-a', 'init-a', 'acct-a', 'alice@example.com', 'pay_', 'task-'])
      expect(text).not.toContain(leak);
    expect(metrics.added.quantile(0.5, { tool: 'ticket_get' })).toBeGreaterThan(0);
  });

  it('uses a fixed label for tool names that are not plain identifiers (no label injection)', async () => {
    await run('x"} 1\nairlock_fake 9', {});
    const text = await metrics.render();
    expect(text).not.toContain('airlock_fake');
    expect(text).toMatch(/tool="other"/);
  });
});

describe('action timeline UI (approver service)', () => {
  async function signIn() {
    const r = await w.approver.login('alice@corp', 't-a');
    return r.cookie!;
  }
  const get = async (cookie: string | undefined, p: string) => {
    const res = await fetch(`${w.approver.url}${p}`, { headers: cookie ? { cookie } : {} });
    return { status: res.status, html: await res.text() };
  };

  it('shows an action with every ledger event, including its compensation child', async () => {
    const tid = '777';
    w.mock.tickets.set(tid, { id: tid, account: 'acct-a', subject: 'x', status: 'open', priority: 'normal', body: 'b', requester_email: 'z@example.com' });
    const out = await run('ticket_update', { ticket_id: tid, status: 'solved' });
    const id = (out as { actionId: string }).actionId;
    await w.compensator.compensate(id, 'oncall@test');
    const cookie = await signIn();
    const page = await get(cookie, `/actions/${id}`);
    expect(page.status).toBe(200);
    for (const e of ['action.decided', 'action.intent', 'action.outcome', 'compensation.started', 'compensation.completed']) expect(page.html).toContain(e);
    expect(page.html).toContain('compensation <a href="/actions/');
    expect(page.html).toContain('compensated');
    expect(page.html).not.toContain('z@example.com'); // ledger payloads are pseudonymized
    expect((await get(cookie, '/actions')).html).toContain(id.slice(0, 8));
  });

  it('lists what needs a human, scopes everything to the tenant, and requires a session', async () => {
    const cookie = await signIn();
    const flagged = (await run('ticket_get', { ticket_id: '1' }) as { actionId: string }).actionId;
    await w.db.owner.query('UPDATE actions SET needs_human = true WHERE id = $1', [flagged]);
    expect((await get(cookie, '/attention')).html).toContain(flagged);
    const bea = (await w.approver.login('bea@corp', 't-b')).cookie!;
    expect((await get(bea, `/actions/${flagged}`)).status).toBe(404);
    expect((await get(bea, '/attention')).html).not.toContain(flagged);
    expect((await get(undefined, '/actions')).status).toBe(401);
    expect((await get(undefined, `/actions/${flagged}`)).status).toBe(401);
  });
});
