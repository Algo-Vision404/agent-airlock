/**
 * Restore fence, detector 2 (ADR-0022): signed external checkpoints that the ledger no longer matches.
 * A checkpoint for a sequence the chain does not have, or with a different hash, means the database lost
 * events it once had (a restore) or was rewritten. Either way writes are fenced.
 *
 * After restore reconciliation, the checkpoints of the lost branch stay in write-once storage. A
 * `ledger.restored` event in the new chain acknowledges them: a checkpoint signed before that event, up
 * to the lost checkpoint the operator saw, may mismatch without being a problem. Verification reports
 * every such acknowledgement with the operator who made it.
 */
import type { KeyObject } from 'node:crypto';
import { acknowledgedBy, checkpointValid, restoreAcks, type CheckpointStore } from './checkpoints.js';
import type { Pool } from './db.js';

export interface Mismatch {
  tenant: string;
  seq: number;
  hash: string;
  at: string;
  why: 'missing' | 'hash_differs';
}

/**
 * Validly signed, unacknowledged checkpoints of a tenant that the chain does not match. Only the newest
 * `recent` checkpoints are checked: a restore loses the newest events, which only recent checkpoints cover.
 */
export async function checkpointMismatches(pool: Pool, tenant: string, store: CheckpointStore, publicKey: KeyObject, recent = 20): Promise<Mismatch[]> {
  const cps = (await store.list(tenant)).slice(-recent).filter((c) => c.tenant === tenant && checkpointValid(c, publicKey));
  if (!cps.length) return [];
  const acks = await restoreAcks(pool, tenant);
  const rows = await pool.query<{ seq: number; hash: Buffer }>(
    'SELECT seq, hash FROM ledger_events WHERE tenant_id = $1 AND seq = ANY($2::bigint[])', [tenant, cps.map((c) => c.seq)]);
  const bySeq = new Map(rows.rows.map((r) => [Number(r.seq), Buffer.from(r.hash).toString('hex')]));
  const out: Mismatch[] = [];
  for (const c of cps) {
    const h = bySeq.get(c.seq);
    if (h === c.hash) continue;
    if (acknowledgedBy(c, acks)) continue;
    out.push({ tenant, seq: c.seq, hash: c.hash, at: c.at, why: h === undefined ? 'missing' : 'hash_differs' });
  }
  return out;
}

/**
 * Detector 2 for every tenant, plus the persisted form of detector 1 (cluster identity). Fences writes on
 * any finding. Returns the findings (empty when all is well).
 */
export async function runFenceChecks(pool: Pool, by: string, checkpoints?: { store: CheckpointStore; publicKey: KeyObject }): Promise<string[]> {
  const findings: string[] = [];
  if ((await pool.query<{ f: boolean }>('SELECT fence_if_cluster_changed($1) AS f', [by])).rows[0]?.f) findings.push('cluster_changed');
  if (checkpoints) {
    const tenants = (await pool.query<{ id: string }>('SELECT id FROM tenants ORDER BY id')).rows.map((r) => r.id);
    for (const t of tenants) {
      const m = await checkpointMismatches(pool, t, checkpoints.store, checkpoints.publicKey);
      if (m.length) {
        const first = m[0]!;
        findings.push(`checkpoint_${first.why}:${t}:${first.seq}`);
        await pool.query('SELECT fence_writes($1, $2)', [`checkpoint_${first.why}:${t}:${first.seq}`, by]);
      }
    }
  }
  return findings;
}
