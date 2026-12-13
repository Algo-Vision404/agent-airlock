import { jcs, sha256 } from './canonical.js';
import type { Client, Pool } from './db.js';

export const GENESIS_HASH = Buffer.alloc(32);

export interface AppendResult {
  seq: number;
  hash: Buffer;
  recordedAt: Date;
}

export type JsonValue = string | number | boolean | null | JsonValue[] | { [k: string]: JsonValue };

/**
 * Append one event inside the caller's transaction. The database assigns the sequence, the
 * timestamp and the hash (see ledger_append in migrations/001_init.sql), under a per-tenant lock.
 * Payload must already be redacted: callers build payloads from allowlisted fields only.
 */
export async function appendEvent(
  c: Client,
  tenantId: string,
  actionId: string | null,
  eventType: string,
  payload: Record<string, JsonValue>,
): Promise<AppendResult> {
  const canonical = jcs(payload);
  const r = await c.query<{ seq: number; hash: Buffer; recorded_at: Date }>(
    'SELECT seq, hash, recorded_at FROM ledger_append($1, $2, $3, $4)',
    [tenantId, actionId, eventType, canonical],
  );
  const row = r.rows[0];
  if (!row) throw new Error('ledger_append returned nothing');
  return { seq: row.seq, hash: row.hash, recordedAt: row.recorded_at };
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
