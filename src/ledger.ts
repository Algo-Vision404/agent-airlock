import { jcs, sha256 } from './canonical.js';
import { beforeCommit, txLocal, type Client, type Pool } from './db.js';
import { callTiming } from './timing.js';

export const GENESIS_HASH = Buffer.alloc(32);

export type JsonValue = string | number | boolean | null | JsonValue[] | { [k: string]: JsonValue };

interface PendingEvent {
  tenantId: string;
  actionId: string | null;
  eventType: string;
  payload: string;
}
const PENDING = Symbol('ledger.pending');

/**
 * Record one event in the caller's transaction. Inside tx() the event is buffered and all of the
 * transaction's events are written by one ledger_append_many call just before COMMIT (ADR-0020): the
 * tenant's head lock is then held only for that statement and the commit. Either every event of the
 * transaction is written and committed with it, or the transaction rolls back. Outside tx() the event
 * is written at once. The database assigns sequence, timestamp and hash.
 * Payload must already be redacted: callers build payloads from allowlisted fields only.
 */
export async function appendEvent(
  c: Client,
  tenantId: string,
  actionId: string | null,
  eventType: string,
  payload: Record<string, JsonValue>,
): Promise<void> {
  const ev: PendingEvent = { tenantId, actionId, eventType, payload: jcs(payload) };
  // The buffer belongs to this transaction only (it is dropped with the transaction on rollback).
  const buf = txLocal(c, PENDING, () => {
    const b: PendingEvent[] = [];
    beforeCommit(c, () => flushEvents(c, b));
    return b;
  });
  if (!buf) {
    await writeEvents(c, tenantId, [ev]);
    return;
  }
  buf.push(ev);
}

async function flushEvents(c: Client, buf: PendingEvent[]): Promise<void> {
  // One call per tenant chain, tenants in a fixed order so two transactions cannot deadlock on heads.
  const tenants = [...new Set(buf.map((e) => e.tenantId))].sort();
  for (const t of tenants) await writeEvents(c, t, buf.filter((e) => e.tenantId === t));
}

async function writeEvents(c: Client, tenantId: string, evs: PendingEvent[]): Promise<void> {
  for (let i = 0; i < evs.length; i += 256) {
    const part = evs.slice(i, i + 256);
    const r = await c.query<{ last_seq: number; lock_wait_us: number }>(
      'SELECT last_seq, lock_wait_us FROM ledger_append_many($1, $2::uuid[], $3::text[], $4::text[])',
      [tenantId, part.map((e) => e.actionId), part.map((e) => e.eventType), part.map((e) => e.payload)],
    );
    const row = r.rows[0];
    if (!row) throw new Error('ledger_append_many returned nothing');
    const s = callTiming.getStore();
    if (s) s.ledgerLockMs += Number(row.lock_wait_us) / 1000;
  }
}

function lp(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length);
  return Buffer.concat([len, b]);
}

/** Must match ledger_append in SQL byte for byte. A test asserts that it does. */
export function computeEventHash(
  prevHash: Uint8Array,
  tenantId: string,
  seq: number,
  eventType: string,
  recordedAtText: string,
  payload: string,
): Buffer {
  const seqBytes = Buffer.alloc(8);
  seqBytes.writeBigUInt64BE(BigInt(seq));
  return sha256(
    Buffer.concat([Buffer.from(prevHash), lp(tenantId), seqBytes, lp(eventType), lp(recordedAtText), lp(payload)]),
  );
}

export type VerifyFailure =
  | { kind: 'gap'; seq: number }
  | { kind: 'prev_hash_mismatch'; seq: number }
  | { kind: 'hash_mismatch'; seq: number }
  | { kind: 'payload_not_canonical'; seq: number }
  | { kind: 'head_mismatch'; seq: number }
  | { kind: 'truncated'; seq: number };

export interface VerifyResult {
  ok: boolean;
  checked: number;
  failure?: VerifyFailure;
}

/**
 * Recompute the whole chain for one tenant. Detects edited rows, deleted rows (gap or head mismatch),
 * and a truncated tail (head ahead of last row). It cannot detect a rewrite that recomputes every hash
 * and the head; that is what signed external checkpoints are for (ADR-0007).
 *
 * `expectedHead` lets a caller pass a checkpoint's (seq, hash). A shorter chain or different hash fails.
 */
export async function verifyChain(
  pool: Pool,
  tenantId: string,
  expectedHead?: { seq: number; hash: Buffer },
): Promise<VerifyResult> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const head = await c.query<{ last_seq: number; last_hash: Buffer }>(
      'SELECT last_seq, last_hash FROM ledger_heads WHERE tenant_id = $1',
      [tenantId],
    );
    const h = head.rows[0];
    if (!h) return { ok: false, checked: 0, failure: { kind: 'head_mismatch', seq: 0 } };

    const rows = await c.query<{
      seq: number;
      event_type: string;
      payload: string;
      ts: string;
      prev_hash: Buffer;
      hash: Buffer;
    }>(
      `SELECT seq, event_type, payload, ledger_ts(recorded_at) AS ts, prev_hash, hash
         FROM ledger_events WHERE tenant_id = $1 ORDER BY seq`,
      [tenantId],
    );
    let prev: Buffer = GENESIS_HASH;
    let expectedSeq = 1;
    let checked = 0;
    for (const r of rows.rows) {
      if (r.seq !== expectedSeq) return { ok: false, checked, failure: { kind: 'gap', seq: expectedSeq } };
      if (!Buffer.from(r.prev_hash).equals(prev))
        return { ok: false, checked, failure: { kind: 'prev_hash_mismatch', seq: r.seq } };
      let canonical: string;
      try {
        canonical = jcs(JSON.parse(r.payload));
      } catch {
        return { ok: false, checked, failure: { kind: 'payload_not_canonical', seq: r.seq } };
      }
      if (canonical !== r.payload) return { ok: false, checked, failure: { kind: 'payload_not_canonical', seq: r.seq } };
      const want = computeEventHash(prev, tenantId, r.seq, r.event_type, r.ts, r.payload);
      if (!want.equals(Buffer.from(r.hash))) return { ok: false, checked, failure: { kind: 'hash_mismatch', seq: r.seq } };
      prev = want;
      expectedSeq++;
      checked++;
    }
    const lastSeq = expectedSeq - 1;
    if (h.last_seq !== lastSeq) {
      return {
        ok: false,
        checked,
        failure: { kind: h.last_seq > lastSeq ? 'truncated' : 'head_mismatch', seq: lastSeq },
      };
    }
    if (!Buffer.from(h.last_hash).equals(prev)) return { ok: false, checked, failure: { kind: 'head_mismatch', seq: lastSeq } };
    if (expectedHead) {
      if (lastSeq < expectedHead.seq) return { ok: false, checked, failure: { kind: 'truncated', seq: lastSeq } };
      const at = rows.rows[expectedHead.seq - 1];
      if (expectedHead.seq > 0 && (!at || !Buffer.from(at.hash).equals(expectedHead.hash)))
        return { ok: false, checked, failure: { kind: 'hash_mismatch', seq: expectedHead.seq } };
    }
    return { ok: true, checked };
  } finally {
    try {
      await c.query('ROLLBACK');
    } catch {
      /* ignore */
    }
    c.release();
  }
}
