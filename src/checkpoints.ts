/**
 * Signed checkpoints of ledger heads, stored outside the database (ADR-0007, ADR-0018).
 * A hash chain alone does not stop someone with database superuser from recomputing it. A head signed with
 * a key the database operator does not hold, kept where the operator cannot rewrite it, does.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify, type KeyObject } from 'node:crypto';
import { jcs } from './canonical.js';
import type { Pool } from './db.js';
import { verifyChain, type VerifyFailure } from './ledger.js';

export interface Checkpoint {
  tenant: string;
  seq: number;
  hash: string; // hex
  at: string; // ISO time the head was read
  key_id: string;
}
export interface SignedCheckpoint extends Checkpoint {
  sig: string; // base64url Ed25519 over JCS(Checkpoint)
}

/** Production: a non-exportable KMS asymmetric key (sign only). Local: an Ed25519 key in memory. */
export interface CheckpointSigner {
  readonly keyId: string;
  sign(message: Buffer): Promise<Buffer>;
  publicKey(): KeyObject;
}

/** Production: write-once storage in a separate account (S3 Object Lock, compliance mode). */
export interface CheckpointStore {
  append(c: SignedCheckpoint): Promise<void>;
  list(tenant: string): Promise<SignedCheckpoint[]>;
}

export class LocalSigner implements CheckpointSigner {
  private readonly priv: KeyObject;
  private readonly pub: KeyObject;
  constructor(readonly keyId: string, privatePem?: string) {
    if (privatePem) {
      this.priv = createPrivateKey(privatePem);
      this.pub = createPublicKey(this.priv);
    } else {
      const k = generateKeyPairSync('ed25519');
      this.priv = k.privateKey;
      this.pub = k.publicKey;
    }
  }
  async sign(message: Buffer): Promise<Buffer> {
    return edSign(null, message, this.priv);
  }
  publicKey(): KeyObject {
    return this.pub;
  }
  publicPem(): string {
    return this.pub.export({ type: 'spki', format: 'pem' }).toString();
  }
}

/**
 * Append-only JSON-lines files, one per tenant. Development stand-in for write-once storage: it shows the
 * mechanism, and is NOT a security boundary against whoever controls the disk.
 */
export class FileCheckpointStore implements CheckpointStore {
  constructor(private readonly dir: string) {
    mkdirSync(dir, { recursive: true });
  }
  private file(tenant: string) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(tenant)) throw new Error('bad tenant id');
    return path.join(this.dir, `${tenant}.jsonl`);
  }
  async append(c: SignedCheckpoint): Promise<void> {
    appendFileSync(this.file(c.tenant), `${JSON.stringify(c)}\n`, { flag: 'a' });
  }
  async list(tenant: string): Promise<SignedCheckpoint[]> {
    const f = this.file(tenant);
    if (!existsSync(f)) return [];
    return readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l) as SignedCheckpoint);
  }
  /** Test helper: replace a tenant's file (simulates someone with disk access). */
  overwrite(tenant: string, cs: SignedCheckpoint[]): void {
    writeFileSync(this.file(tenant), cs.map((c) => JSON.stringify(c)).join('\n') + (cs.length ? '\n' : ''));
  }
}

function message(c: Checkpoint): Buffer {
  return Buffer.from(jcs({ tenant: c.tenant, seq: c.seq, hash: c.hash, at: c.at, key_id: c.key_id }), 'utf8');
}

export async function signCheckpoint(signer: CheckpointSigner, c: Checkpoint): Promise<SignedCheckpoint> {
  return { ...c, sig: (await signer.sign(message(c))).toString('base64url') };
}

/** True if the checkpoint carries a valid signature by this key. */
export function checkpointValid(c: SignedCheckpoint, publicKey: KeyObject): boolean {
  const { sig, ...body } = c;
  try {
    return edVerify(null, message(body), publicKey, Buffer.from(sig, 'base64url'));
  } catch {
    return false;
  }
}

/** A `ledger.restored` event: restore reconciliation acknowledging checkpoints of a lost branch (ADR-0022). */
export interface RestoreAck {
  seq: number;
  recordedAt: string;
  lostCheckpointSeq: number;
  operator: string;
}

export async function restoreAcks(pool: Pool, tenant: string): Promise<RestoreAck[]> {
  const r = await pool.query<{ seq: number; at: string; payload: string }>(
    `SELECT seq, ledger_ts(recorded_at) AS at, payload FROM ledger_events WHERE tenant_id = $1 AND event_type = 'ledger.restored' ORDER BY seq`,
    [tenant],
  );
  return r.rows.map((x) => {
    const p = JSON.parse(x.payload) as { lost_checkpoint_seq?: number; operator?: string };
    return { seq: Number(x.seq), recordedAt: x.at, lostCheckpointSeq: Number(p.lost_checkpoint_seq ?? -1), operator: String(p.operator ?? '') };
  });
}

/**
 * The acknowledgement covering a checkpoint, if any: the checkpoint was signed before the acknowledgement
 * and is not beyond the lost checkpoint it names. Later checkpoints are never covered, so an
 * acknowledgement cannot hide a rewrite that happens after it.
 */
export function acknowledgedBy(c: SignedCheckpoint, acks: RestoreAck[]): RestoreAck | undefined {
  return acks.find((a) => c.at <= a.recordedAt && c.seq <= a.lostCheckpointSeq);
}

/**
 * Read every tenant's head (as the signer role), sign it and store it. The store is the record of
 * checkpoints; writing one into the ledger would move the head it just signed.
 */
export async function publishCheckpoints(signerPool: Pool, signer: CheckpointSigner, store: CheckpointStore): Promise<SignedCheckpoint[]> {
  const heads = await signerPool.query<{ tenant_id: string; last_seq: number; last_hash: Buffer; at: string }>(
    `SELECT h.tenant_id, h.last_seq, h.last_hash, ledger_ts(now()) AS at FROM ledger_heads h WHERE h.last_seq > 0 ORDER BY h.tenant_id`,
  );
  const out: SignedCheckpoint[] = [];
  for (const h of heads.rows) {
    const prev = (await store.list(h.tenant_id)).at(-1);
    if (prev && prev.seq === h.last_seq) continue; // nothing new since the last one
    const c: Checkpoint = { tenant: h.tenant_id, seq: h.last_seq, hash: Buffer.from(h.last_hash).toString('hex'), at: h.at, key_id: signer.keyId };
    const sc = await signCheckpoint(signer, c);
    await store.append(sc);
    out.push(sc);
  }
  return out;
}

export interface LedgerReport {
  tenant: string;
  ok: boolean;
  events: number;
  chain: { ok: boolean; failure?: VerifyFailure };
  checkpoints: { count: number; latest_seq: number | null; problems: string[] };
  /** Restores acknowledged in this chain (ledger.restored), with how many lost-branch checkpoints each covers. */
  restores: { seq: number; at: string; operator: string; lost_checkpoints: number }[];
  /** Events after the newest checkpoint: protected only by the chain until the next checkpoint. */
  unanchored_events: number;
  projections: { checked: number; mismatches: { action: string; state: string; ledger_implies: string }[] };
}

/** What state an action's last state-changing event implies. Used to detect edited projections (T26). */
function impliedState(type: string, p: Record<string, unknown>): string | undefined {
  switch (type) {
    case 'action.denied':
    case 'action.shadow':
      return 'denied';
    case 'action.decided':
      return p['decision'] === 'approval_required' ? 'pending_approval' : p['decision'] === 'permit' || p['decision'] === 'compensation' ? 'authorized' : undefined;
    case 'approval.granted':
      return 'authorized';
    case 'approval.rejected':
      return 'rejected';
    case 'approval.expired':
    case 'action.expired':
      return 'expired';
    case 'action.intent':
      return 'dispatched';
    case 'action.unknown':
      return 'unknown';
    case 'action.outcome':
    case 'action.reconciled':
      return typeof p['outcome'] === 'string' ? (p['outcome'] as string) : undefined;
    case 'action.recovered':
      return 'succeeded';
    case 'compensation.started':
      return 'compensating';
    case 'compensation.completed':
      return 'compensated';
    case 'compensation.failed':
      return 'compensation_failed';
    default:
      return undefined; // approval.requested, approval.consumed, action.duplicate, email.*, needs_human ...
  }
}

/**
 * Full verification for one tenant: the hash chain, every checkpoint's signature and its match against the
 * chain, and the action projections against the states the ledger implies.
 */
export async function verifyTenant(verifierPool: Pool, tenant: string, publicKey: KeyObject, store: CheckpointStore): Promise<LedgerReport> {
  const problems: string[] = [];
  const all = await store.list(tenant);
  for (const c of all) {
    if (!checkpointValid(c, publicKey)) problems.push(`checkpoint seq ${c.seq}: bad signature`);
    if (c.tenant !== tenant) problems.push(`checkpoint seq ${c.seq}: wrong tenant`);
  }
  // Checkpoints of a lost branch, acknowledged by restore reconciliation, are reported, not compared.
  const acks = await restoreAcks(verifierPool, tenant);
  const rows = await verifierPool.query<{ seq: number; hash: Buffer; event_type: string; action_id: string | null; payload: string }>(
    'SELECT seq, hash, event_type, action_id, payload FROM ledger_events WHERE tenant_id = $1 ORDER BY seq', [tenant]);
  const bySeq = new Map(rows.rows.map((r) => [r.seq, r]));
  const matches = (c: SignedCheckpoint) => {
    const r = bySeq.get(c.seq);
    return !!r && Buffer.from(r.hash).toString('hex') === c.hash;
  };
  const lost = new Map<number, number>(); // ack seq -> lost checkpoints it covers
  const cps = all.filter((c) => {
    const ack = !matches(c) ? acknowledgedBy(c, acks) : undefined;
    if (ack) lost.set(ack.seq, (lost.get(ack.seq) ?? 0) + 1);
    return !ack;
  });
  for (let i = 1; i < cps.length; i++) if (cps[i]!.seq < cps[i - 1]!.seq) problems.push(`checkpoint seq ${cps[i]!.seq}: goes backwards`);
  const latest = cps.at(-1);

  // chain, plus each checkpoint's hash at its sequence
  const chain = await verifyChain(verifierPool, tenant, latest ? { seq: latest.seq, hash: Buffer.from(latest.hash, 'hex') } : undefined);
  for (const c of cps) {
    const r = bySeq.get(c.seq);
    if (!r) problems.push(`checkpoint seq ${c.seq}: no such ledger event (rows deleted or chain rewritten)`);
    else if (Buffer.from(r.hash).toString('hex') !== c.hash) problems.push(`checkpoint seq ${c.seq}: hash differs (chain rewritten)`);
  }

  // projections: actions.state must equal what the action's events imply
  const implied = new Map<string, string>();
  for (const r of rows.rows) {
    if (!r.action_id) continue;
    const s = impliedState(r.event_type, JSON.parse(r.payload) as Record<string, unknown>);
    if (s) implied.set(r.action_id, s);
  }
  const acts = await verifierPool.query<{ id: string; state: string }>('SELECT id, state FROM actions WHERE tenant_id = $1', [tenant]);
  const mismatches: LedgerReport['projections']['mismatches'] = [];
  let checked = 0;
  for (const a of acts.rows) {
    const s = implied.get(a.id);
    if (!s) continue;
    checked++;
    if (s !== a.state) mismatches.push({ action: a.id, state: a.state, ledger_implies: s });
  }
  const events = rows.rows.length;
  return {
    tenant,
    ok: chain.ok && problems.length === 0 && mismatches.length === 0,
    events,
    chain: chain.ok ? { ok: true } : { ok: false, ...(chain.failure ? { failure: chain.failure } : {}) },
    checkpoints: { count: cps.length, latest_seq: latest?.seq ?? null, problems },
    restores: acks.map((a) => ({ seq: a.seq, at: a.recordedAt, operator: a.operator, lost_checkpoints: lost.get(a.seq) ?? 0 })),
    unanchored_events: latest ? Math.max(0, events - latest.seq) : events,
    projections: { checked, mismatches },
  };
}
