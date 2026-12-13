import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { jcs } from '../src/canonical.js';
import { createPool, tx } from '../src/db.js';
import { appendEvent, verifyChain } from '../src/ledger.js';
import { createTestDb, type TestDb } from './helpers/db.js';

let db: TestDb;
beforeAll(async () => {
  db = await createTestDb(inject('pgAdminUrl'));
  await db.owner.query(`INSERT INTO tenants(id, status) VALUES ('t1','active'), ('t2','active')`);
});
afterAll(async () => db.close());

const append = (tenant: string, n: number) =>
  tx(db.app, (c) => appendEvent(c, tenant, null, 'test.event', { n, note: 'x' }));

describe('JCS (RFC 8785)', () => {
  it('sorts keys and normalizes numbers per the RFC examples', () => {
    expect(jcs({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
    expect(jcs({ n: 1e30 })).toBe('{"n":1e+30}');
    expect(jcs({ n: 4.5, m: 0.002, k: 1e-7 })).toBe('{"k":1e-7,"m":0.002,"n":4.5}');
    expect(jcs('\u20ac$\u000f\nA\'B"\\\\"/')).toBe('"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"');
  });

  it('is independent of key order and parses back to the same value (property)', () => {
    fc.assert(
      fc.property(fc.jsonValue(), (v) => {
        const once = jcs(v);
        expect(jcs(JSON.parse(once))).toBe(once);
        const reversed = JSON.parse(JSON.stringify(v), (_k, val: unknown) =>
          val && typeof val === 'object' && !Array.isArray(val)
            ? Object.fromEntries(Object.entries(val as object).reverse())
            : val,
        );
        expect(jcs(reversed)).toBe(once);
      }),
      { numRuns: 200 },
    );
  });
});

describe('ledger_canonical (payloads written from SQL)', () => {
  const sqlCanonical = async (v: unknown) =>
    (await db.owner.query<{ c: string }>('SELECT ledger_canonical($1::jsonb) AS c', [JSON.stringify(v)])).rows[0]!.c;
  // Postgres text cannot hold U+0000; otherwise any string, including control and non-ASCII characters.
  const str = fc.string({ unit: 'binary' }).filter((s) => !s.includes('\u0000') && !/\p{Cs}/u.test(s)); // no lone surrogates
  const key = fc.string({ unit: fc.constantFrom(...' !"#$%&\'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~'.split('')), maxLength: 8 });
  const value = fc.letrec((tie) => ({
    v: fc.oneof(
      { depthSize: 'small' },
      str, fc.maxSafeInteger(), fc.boolean(), fc.constant(null),
      fc.array(tie('v'), { maxLength: 4 }),
      fc.dictionary(key, tie('v'), { maxKeys: 5 }),
    ),
  })).v;

  it('produces exactly what the TypeScript JCS produces (property)', async () => {
    await fc.assert(fc.asyncProperty(value, async (v) => {
      expect(await sqlCanonical(v)).toBe(jcs(v));
    }), { numRuns: 300 });
  });

  it('refuses values it cannot serialize exactly: fractions, unsafe integers, non-ASCII keys', async () => {
    await expect(sqlCanonical({ n: 1.5 })).rejects.toThrow(/safe integers/);
    await expect(db.owner.query(`SELECT ledger_canonical('{"n": 9007199254740993}'::jsonb)`)).rejects.toThrow(/safe integers/);
    await expect(sqlCanonical({ 'é': 1 })).rejects.toThrow(/key/);
  });
});

describe('ledger append', () => {
  it('builds a chain whose SQL-computed hashes match the TypeScript verifier', async () => {
    for (let i = 0; i < 5; i++) await append('t1', i);
    const v = await verifyChain(db.verifier, 't1');
    expect(v).toEqual({ ok: true, checked: 5 });
  });

  it('keeps sequences gapless and per-tenant under 60 concurrent appends', async () => {
    await Promise.all(Array.from({ length: 60 }, (_, i) => append(i % 2 ? 't1' : 't2', i)));
    const r = await db.owner.query<{ tenant_id: string; max: number; count: number }>(
      `SELECT tenant_id, max(seq) AS max, count(*)::int AS count FROM ledger_events GROUP BY 1 ORDER BY 1`,
    );
    for (const row of r.rows) expect(row.max).toBe(row.count);
    expect((await verifyChain(db.verifier, 't1')).ok).toBe(true);
    expect((await verifyChain(db.verifier, 't2')).ok).toBe(true);
  });

  it('rejects a payload that is not JSON, and an unknown tenant', async () => {
    await expect(
      tx(db.app, (c) => c.query(`SELECT * FROM ledger_append('t1', NULL, 'x', 'not json')`)),
    ).rejects.toThrow();
    await expect(tx(db.app, (c) => appendEvent(c, 'nope', null, 'x', {}))).rejects.toThrow(/unknown tenant/);
  });

  it('writes a transaction\'s events at commit, in order, per tenant, as one consecutive run', async () => {
    const seqBefore = async (t: string) => (await db.owner.query<{ s: number }>('SELECT last_seq AS s FROM ledger_heads WHERE tenant_id = $1', [t])).rows[0]!.s;
    const [s1, s2] = [await seqBefore('t1'), await seqBefore('t2')];
    await tx(db.app, async (c) => {
      await appendEvent(c, 't2', null, 'batch.event', { i: 0 });
      await appendEvent(c, 't1', null, 'batch.event', { i: 1 });
      await appendEvent(c, 't2', null, 'batch.event', { i: 2 });
      // nothing is visible before commit: the buffer is written by one call just before COMMIT
      expect(await seqBefore('t1')).toBe(s1);
    });
    const rows = (await db.owner.query<{ tenant_id: string; seq: number; payload: string }>(
      `SELECT tenant_id, seq, payload FROM ledger_events WHERE event_type = 'batch.event' ORDER BY tenant_id, seq`,
    )).rows;
    expect(rows.map((r) => [r.tenant_id, r.seq, JSON.parse(r.payload).i])).toEqual([['t1', s1 + 1, 1], ['t2', s2 + 1, 0], ['t2', s2 + 2, 2]]);
    expect((await verifyChain(db.verifier, 't1')).ok).toBe(true);
    expect((await verifyChain(db.verifier, 't2')).ok).toBe(true);
  });

  it('never carries a rolled-back transaction\'s buffer into the next transaction on the same connection', async () => {
    // One connection, so the second transaction reuses the first one's client.
    const one = createPool({ url: db.appUrl, max: 1 });
    try {
      await expect(tx(one, async (c) => {
        await appendEvent(c, 't1', null, 'reuse.rolled_back', {});
        throw new Error('boom');
      })).rejects.toThrow('boom');
      await tx(one, (c) => appendEvent(c, 't1', null, 'reuse.committed', {}));
      const types = (await db.owner.query<{ event_type: string }>(`SELECT event_type FROM ledger_events WHERE event_type LIKE 'reuse.%'`)).rows.map((r) => r.event_type);
      expect(types).toEqual(['reuse.committed']);
    } finally {
      await one.end();
    }
  });

  it('rolls the append back with the transaction, so no event exists for work that did not commit', async () => {
    const before = (await db.owner.query(`SELECT count(*)::int AS n FROM ledger_events WHERE tenant_id='t1'`)).rows[0].n;
    await expect(
      tx(db.app, async (c) => {
        await appendEvent(c, 't1', null, 'test.event', { rolledBack: true });
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    const after = (await db.owner.query(`SELECT count(*)::int AS n FROM ledger_events WHERE tenant_id='t1'`)).rows[0].n;
    expect(after).toBe(before);
    expect((await verifyChain(db.verifier, 't1')).ok).toBe(true);
  });
});

describe('append-only enforcement', () => {
  it('denies the runtime role direct writes to ledger tables', async () => {
    await expect(db.app.query(`UPDATE ledger_events SET payload = '{}'`)).rejects.toThrow(/permission denied/);
    await expect(db.app.query(`DELETE FROM ledger_events`)).rejects.toThrow(/permission denied/);
    await expect(db.app.query(`TRUNCATE ledger_events`)).rejects.toThrow(/permission denied/);
    await expect(
      db.app.query(
        `INSERT INTO ledger_events(tenant_id, seq, event_type, payload, recorded_at, prev_hash, hash)
         VALUES ('t1', 9999, 'forged', '{}', now(), '\\x00', '\\x00')`,
      ),
    ).rejects.toThrow(/permission denied/);
    await expect(db.app.query(`UPDATE ledger_heads SET last_seq = 0`)).rejects.toThrow(/permission denied/);
  });

  it('blocks even the owner with triggers, unless someone disables them on purpose', async () => {
    await expect(db.owner.query(`UPDATE ledger_events SET payload = '{}'`)).rejects.toThrow(/append-only/);
    await expect(db.owner.query(`DELETE FROM ledger_events`)).rejects.toThrow(/append-only/);
    await expect(db.owner.query(`TRUNCATE ledger_events`)).rejects.toThrow(/append-only/);
  });
});

describe('tamper detection (A7)', () => {
  // These tests act as a superuser who disables triggers. They exist to show what the verifier catches.
  async function asRogueAdmin(fn: () => Promise<void>) {
    await db.owner.query('ALTER TABLE ledger_events DISABLE TRIGGER USER');
    try {
      await fn();
    } finally {
      await db.owner.query('ALTER TABLE ledger_events ENABLE TRIGGER USER');
    }
  }
  async function freshTenant(id: string, events = 6) {
    await db.owner.query(`INSERT INTO tenants(id, status) VALUES ($1,'active')`, [id]);
    for (let i = 0; i < events; i++) await append(id, i);
  }

  it('detects an edited payload', async () => {
    await freshTenant('edit');
    await asRogueAdmin(async () => {
      await db.owner.query(`UPDATE ledger_events SET payload = '{"n":99,"note":"x"}' WHERE tenant_id='edit' AND seq=3`);
    });
    const v = await verifyChain(db.verifier, 'edit');
    expect(v.ok).toBe(false);
    expect(v.failure).toEqual({ kind: 'hash_mismatch', seq: 3 });
  });

  it('detects a deleted middle row', async () => {
    await freshTenant('mid');
    await asRogueAdmin(async () => {
      await db.owner.query(`DELETE FROM ledger_events WHERE tenant_id='mid' AND seq=3`);
    });
    const v = await verifyChain(db.verifier, 'mid');
    expect(v.ok).toBe(false);
    expect(v.failure).toEqual({ kind: 'gap', seq: 3 });
  });

  it('detects a deleted tail row because the head no longer matches', async () => {
    await freshTenant('tail');
    await asRogueAdmin(async () => {
      await db.owner.query(`DELETE FROM ledger_events WHERE tenant_id='tail' AND seq=6`);
    });
    const v = await verifyChain(db.verifier, 'tail');
    expect(v.ok).toBe(false);
    expect(v.failure?.kind).toBe('truncated');
  });

  it('detects a re-timestamped row (timestamp is inside the hash)', async () => {
    await freshTenant('ts');
    await asRogueAdmin(async () => {
      await db.owner.query(`UPDATE ledger_events SET recorded_at = recorded_at + interval '1 hour' WHERE tenant_id='ts' AND seq=2`);
    });
    expect((await verifyChain(db.verifier, 'ts')).failure).toEqual({ kind: 'hash_mismatch', seq: 2 });
  });

  it('a full recompute by a superuser passes the chain check, and fails against an external checkpoint', async () => {
    await freshTenant('rewrite', 4);
    const head = (await db.owner.query<{ last_seq: number; last_hash: Buffer }>(
      `SELECT last_seq, last_hash FROM ledger_heads WHERE tenant_id='rewrite'`,
    )).rows[0]!;
    const checkpoint = { seq: head.last_seq, hash: head.last_hash };

    // Rewrite event 2 and recompute every later hash and the head, using the same SQL the gateway uses.
    await asRogueAdmin(async () => {
      await db.owner.query('ALTER TABLE ledger_heads DISABLE TRIGGER USER');
      await db.owner.query(`
        DO $$
        DECLARE r record; prev bytea := '\\x0000000000000000000000000000000000000000000000000000000000000000'::bytea; h bytea;
        BEGIN
          UPDATE ledger_events SET payload = '{"n":-1,"note":"rewritten"}' WHERE tenant_id='rewrite' AND seq=2;
          FOR r IN SELECT * FROM ledger_events WHERE tenant_id='rewrite' ORDER BY seq LOOP
            h := sha256(prev || ledger_lp(r.tenant_id) || int8send(r.seq) || ledger_lp(r.event_type)
                        || ledger_lp(ledger_ts(r.recorded_at)) || ledger_lp(r.payload));
            UPDATE ledger_events SET prev_hash = prev, hash = h WHERE tenant_id='rewrite' AND seq = r.seq;
            prev := h;
          END LOOP;
          UPDATE ledger_heads SET last_hash = prev WHERE tenant_id='rewrite';
        END $$;`);
      await db.owner.query('ALTER TABLE ledger_heads ENABLE TRIGGER USER');
    });
    expect((await verifyChain(db.verifier, 'rewrite')).ok).toBe(true); // the limit of a bare hash chain
    const withCheckpoint = await verifyChain(db.verifier, 'rewrite', checkpoint);
    expect(withCheckpoint.ok).toBe(false);
    expect(withCheckpoint.failure).toEqual({ kind: 'hash_mismatch', seq: 4 });
  });
});
