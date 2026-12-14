/**
 * Recovery (ADR-0015, ADR-0016):
 *  - Reconciler: turns stuck `dispatched` actions into `unknown`, then resolves `unknown` only with proof:
 *    a same-key retry while the downstream still remembers the key, or a verifying read, or proof of
 *    non-execution after the in-flight horizon. Never a blind retry. Budget stays reserved until resolved.
 *  - Compensator: runs a tool's declared compensation as its own action through the same dispatch path and
 *    ledger, after reading live preconditions. Escalates to a human when the world changed.
 *  - Email outbox: email_send is queued with a hold; it can be cancelled until sent; once sent it cannot.
 */
import { randomUUID } from 'node:crypto';
import * as z from 'zod';
import type { Principal } from './authn.js';
import { hmacSha256, jcs } from './canonical.js';
import { ConnectorError, type Connector, type ConnectorCall, type ConnectorResult, type ConnectorTarget, type UpstreamTool } from './connector.js';
import { getContract, parseArgs, type Facts, type FactValue } from './contracts.js';
import { open, seal } from './crypto.js';
import { tx, type Client, type Pool } from './db.js';
import { appendEvent, type JsonValue } from './ledger.js';
import { classify, dispatch, loadFacts, loadTarget, markDispatched, tenantKey, writesFenced, Deadline, type CallOutcome, type PipelineDeps } from './pipeline.js';
import { getToolById } from './registry.js';
import type { KeyService } from './crypto.js';

// ------------------------------------------------------------------ shared loading

interface ActionRow {
  id: string;
  tenant_id: string;
  agent_id: string;
  grant_id: string;
  initiator_id: string;
  task_id: string;
  state: string;
  tool_definition_id: number;
  primary_subject: string | null;
  args_ciphertext: Buffer | null;
  facts_ciphertext: Buffer | null;
  result_ciphertext: Buffer | null;
  dispatched_at: Date | null;
  created_at: Date;
  reconcile_attempts: number;
  parent_action_id: string | null;
}
const ACTION_COLS = `id, tenant_id, agent_id, grant_id, initiator_id, task_id, state, tool_definition_id, primary_subject,
  args_ciphertext, facts_ciphertext, result_ciphertext, dispatched_at, created_at, reconcile_attempts, parent_action_id`;

const toolById = getToolById;

async function subjectKey(deps: PipelineDeps, tenant: string, pseudonym: string | null): Promise<Buffer | undefined> {
  if (!pseudonym) return undefined;
  const w = (await deps.pool.query<{ wrapped_dek: Buffer | null }>(
    `SELECT wrapped_dek FROM subjects WHERE tenant_id = $1 AND pseudonym = $2 AND status = 'active'`, [tenant, pseudonym])).rows[0]?.wrapped_dek;
  return w ? deps.keys.unwrap(w) : undefined;
}

function decrypt<T>(key: Buffer, ct: Buffer | null, aad: string): T | undefined {
  if (!ct) return undefined;
  return JSON.parse(open(key, ct, aad).toString('utf8')) as T;
}

/** A principal good enough for dispatch and ledger writes on behalf of an existing action. */
function principalOf(a: ActionRow): Principal {
  return { tenantId: a.tenant_id, agentId: a.agent_id, initiatorId: a.initiator_id, taskId: a.task_id, grantId: a.grant_id, allowedTools: [], limits: {}, grantExpiresAt: new Date(0) };
}

// ------------------------------------------------------------------ reconciler

export interface ReconcilerConfig {
  /** A `dispatched` action with no outcome after this long is treated as `unknown`. Must exceed the dispatch timeout. */
  stuckAfterMs: number;
  /** After this many attempts without proof, a human is asked (the action stays `unknown`). */
  maxAttempts: number;
  batch: number;
}

export type Reconciled = { actionId: string; result: 'succeeded' | 'failed' | 'partial' | 'still_unknown' | 'needs_human'; proof?: string };

export class Reconciler {
  private timer: NodeJS.Timeout | undefined;
  constructor(private readonly deps: PipelineDeps, private readonly cfg: ReconcilerConfig) {}

  start(intervalMs = 2000): void {
    const tick = async () => {
      try {
        await this.runOnce();
      } catch {
        /* next tick */
      }
      this.timer = setTimeout(tick, intervalMs);
    };
    this.timer = setTimeout(tick, intervalMs);
  }
  stop(): void {
    if (this.timer) clearTimeout(this.timer);
  }

  async runOnce(): Promise<Reconciled[]> {
    const deps = this.deps;
    // 1. dispatched with no outcome (crash, lost connection, failed outcome write) becomes unknown
    const stuck = await deps.pool.query<{ id: string; tenant_id: string }>(
      `UPDATE actions SET state = 'unknown', next_reconcile_at = now()
        WHERE id IN (SELECT id FROM actions WHERE state = 'dispatched' AND dispatched_at < now() - make_interval(secs => $1)
                      ORDER BY dispatched_at LIMIT $2 FOR UPDATE SKIP LOCKED)
        RETURNING id, tenant_id`,
      [this.cfg.stuckAfterMs / 1000, this.cfg.batch],
    );
    for (const s of stuck.rows) {
      await tx(deps.pool, (c) => appendEvent(c, s.tenant_id, s.id, 'action.unknown', { reason: 'no_outcome_recorded' }));
    }
    // 2. claim due unknowns with a lease (next_reconcile_at pushed out), so several workers never double up
    const due = await deps.pool.query<ActionRow>(
      `UPDATE actions SET next_reconcile_at = now() + interval '60 seconds', reconcile_attempts = reconcile_attempts + 1
        WHERE id IN (SELECT id FROM actions WHERE state = 'unknown' AND NOT needs_human
                        AND (next_reconcile_at IS NULL OR next_reconcile_at <= now())
                      ORDER BY next_reconcile_at NULLS FIRST LIMIT $1 FOR UPDATE SKIP LOCKED)
        RETURNING ${ACTION_COLS}`,
      [this.cfg.batch],
    );
    const out: Reconciled[] = [];
    for (const a of due.rows) out.push(await this.reconcileOne(a).catch(() => ({ actionId: a.id, result: 'still_unknown' as const })));
    return out;
  }

  private async reconcileOne(a: ActionRow): Promise<Reconciled> {
    const deps = this.deps;
    const tool = await toolById(deps.pool, a.tool_definition_id);
    const contract = tool && getContract(tool.contractId);
    const spec = tool?.reconciliationSpec;
    const key = await subjectKey(deps, a.tenant_id, a.primary_subject);
    if (!tool || !contract || !spec || !key || !a.args_ciphertext) return this.human(a, 'not_reconcilable');
    const args = decrypt<Record<string, unknown>>(key, a.args_ciphertext, `action:${a.id}`)!;
    const before = decrypt<Record<string, FactValue>>(key, a.facts_ciphertext, `facts:${a.id}`) ?? {};
    const target = await loadTarget(deps, principalOf(a), tool);
    if (!target) return this.later(a, 'target_unavailable');
    const ageS = a.dispatched_at ? (Date.now() - a.dispatched_at.getTime()) / 1000 : Number.POSITIVE_INFINITY;
    const call = (toolName: string, callArgs: Record<string, unknown>, idempotencyKey: string): Promise<ConnectorResult> =>
      deps.connector.call({ endpoint: target.endpoint, credential: target.credential, toolName, args: callArgs, idempotencyKey, timeoutMs: deps.config.dispatchTimeoutMs });

    // a) Same-key retry, only while the downstream still remembers the key. The downstream dedupes it.
    //    It is a write: not while fenced after a restore. A verifying read (b) may still resolve it;
    //    without one, wait for the fence to open.
    const retryable = spec.idempotency_support === 'by_key' && ageS < (spec.key_retention_seconds ?? 0);
    const fenced = retryable && (await writesFenced(deps.pool));
    if (fenced && !contract.verify) return this.later(a, 'writes_fenced');
    if (retryable && !fenced) {
      const facts: Facts = { owned: true, kind: 'ticket', resourceId: '', attrs: before };
      const upstream = contract.toUpstream ? contract.toUpstream(args, facts) : args;
      let r: ConnectorResult | undefined;
      let err: unknown;
      try {
        r = await call(contract.upstreamName, upstream, a.id);
      } catch (e) {
        err = e;
      }
      // a retry that was never sent tells us nothing about the original
      if (err instanceof ConnectorError && err.phase === 'before_send') return this.later(a, 'retry_not_sent');
      const c = classify(tool, r, err);
      if (c.state === 'succeeded' && r?.kind === 'ok') return this.resolve(a, 'succeeded', 'same_key_retry', key, r.structured);
      if (c.state === 'partial' && r?.kind === 'tool_error') return this.resolve(a, 'partial', 'same_key_retry', key, r.structured);
      if (c.state === 'failed') return this.resolve(a, 'failed', 'explicit_rejection_same_key', key);
      return this.later(a, 'retry_inconclusive');
    }
    // b) A verifying read.
    if (contract.verify) {
      const v = await contract.verify((t, x) => call(t, x, `verify-${randomUUID()}`), args, before, a.id).catch(() => undefined);
      if (v?.found) return this.resolve(a, 'succeeded', 'read_verified', key, v.result);
      if (v && !v.found) {
        const proofs = spec.non_execution_proof;
        const horizon = spec.horizon_seconds ?? Number.POSITIVE_INFINITY;
        if (ageS >= horizon && (proofs.includes('key_lookup_after_horizon') || proofs.includes('fenced')))
          return this.resolve(a, 'failed', proofs.includes('fenced') ? 'fenced_after_horizon' : 'key_lookup_after_horizon', key);
        return this.later(a, 'absent_within_horizon'); // a late arrival is still possible
      }
      return this.later(a, 'verify_inconclusive');
    }
    return this.human(a, 'no_proof_possible');
  }

  private async later(a: ActionRow, reason: string): Promise<Reconciled> {
    if (a.reconcile_attempts >= this.cfg.maxAttempts) return this.human(a, reason);
    const backoff = Math.min(300, 2 ** Math.min(a.reconcile_attempts, 8));
    await this.deps.pool.query(`UPDATE actions SET next_reconcile_at = now() + make_interval(secs => $2) WHERE id = $1 AND state = 'unknown'`, [a.id, backoff]);
    return { actionId: a.id, result: 'still_unknown', proof: reason };
  }

  private async human(a: ActionRow, reason: string): Promise<Reconciled> {
    await tx(this.deps.pool, async (c) => {
      const u = await c.query(`UPDATE actions SET needs_human = true WHERE id = $1 AND state = 'unknown' AND NOT needs_human`, [a.id]);
      if (u.rowCount) await appendEvent(c, a.tenant_id, a.id, 'action.needs_human', { reason, attempts: a.reconcile_attempts });
    });
    return { actionId: a.id, result: 'needs_human', proof: reason };
  }

  private async resolve(a: ActionRow, to: 'succeeded' | 'failed' | 'partial', proof: string, key: Buffer, result?: unknown): Promise<Reconciled> {
    await tx(this.deps.pool, async (c) => {
      const cur = (await c.query<{ state: string }>('SELECT state FROM actions WHERE id = $1 FOR UPDATE', [a.id])).rows[0]?.state;
      if (cur !== 'unknown') return; // resolved by someone else (a late response) meanwhile
      await c.query('UPDATE actions SET outcome_proof = $2 WHERE id = $1', [a.id, proof]);
      await c.query('UPDATE actions SET state = $2 WHERE id = $1', [a.id, to]);
      if (result !== undefined && to !== 'failed')
        await c.query('UPDATE actions SET result_ciphertext = $2 WHERE id = $1 AND result_ciphertext IS NULL', [a.id, seal(key, Buffer.from(JSON.stringify(result), 'utf8'), `result:${a.id}`)]);
      if (to === 'failed') await c.query('SELECT release_reservations($1)', [a.id]);
      else await c.query('SELECT commit_reservations($1)', [a.id]);
      if (to === 'partial') await c.query('UPDATE actions SET needs_human = true WHERE id = $1', [a.id]);
      await appendEvent(c, a.tenant_id, a.id, 'action.reconciled', { outcome: to, proof, attempts: a.reconcile_attempts });
      if (a.parent_action_id) await finishCompensation(c, a.tenant_id, a.parent_action_id, a.id, to);
    });
    return { actionId: a.id, result: to, proof };
  }
}

// ------------------------------------------------------------------ operator settlement

/**
 * What the downstream says about an `unknown` action now, from the tool's verifying read only. A human
 * settlement never sends the action again (no same-key retry) and never takes a person's word for it.
 */
export type SettleEvidence =
  | { outcome: 'succeeded'; proof: 'operator_read_verified'; result?: unknown }
  | { outcome: 'failed'; proof: 'operator_absent_after_horizon' | 'operator_fenced_after_horizon' }
  | { outcome: 'inconclusive'; reason: string };

/** A verified operator ID token (signature, issuer, audience and age checked by the caller). */
export interface OperatorToken {
  issuer: string;
  subject: string;
  jti: string;
  expiresAt: Date;
}

export type SettleResult =
  | { result: 'settled'; actionId: string; outcome: 'succeeded' | 'failed'; proof: string; operator: string }
  | { result: 'refused'; actionId: string; reason: string };

export class Settler {
  constructor(private readonly deps: PipelineDeps) {}

  private async load(actionId: string): Promise<ActionRow | undefined> {
    return (await this.deps.pool.query<ActionRow>(`SELECT ${ACTION_COLS} FROM actions WHERE id = $1`, [actionId])).rows[0];
  }

  /** Read-only. The tenant is returned so the caller can check the operator token against it. */
  async examine(actionId: string): Promise<{ tenant?: string; state?: string; evidence: SettleEvidence }> {
    const a = await this.load(actionId);
    if (!a) return { evidence: { outcome: 'inconclusive', reason: 'not_found' } };
    if (a.state !== 'unknown') return { tenant: a.tenant_id, state: a.state, evidence: { outcome: 'inconclusive', reason: `state_${a.state}` } };
    return { tenant: a.tenant_id, state: a.state, evidence: await this.evidence(a) };
  }

  private async evidence(a: ActionRow): Promise<SettleEvidence> {
    const deps = this.deps;
    const tool = await toolById(deps.pool, a.tool_definition_id);
    const contract = tool && getContract(tool.contractId);
    const spec = tool?.reconciliationSpec;
    const key = await subjectKey(deps, a.tenant_id, a.primary_subject);
    if (!tool || !contract || !spec || !key || !a.args_ciphertext) return { outcome: 'inconclusive', reason: 'not_reconcilable' };
    if (!contract.verify) return { outcome: 'inconclusive', reason: 'no_verifying_read' };
    const target = await loadTarget(deps, principalOf(a), tool);
    if (!target) return { outcome: 'inconclusive', reason: 'target_unavailable' };
    const args = decrypt<Record<string, unknown>>(key, a.args_ciphertext, `action:${a.id}`)!;
    const before = decrypt<Record<string, FactValue>>(key, a.facts_ciphertext, `facts:${a.id}`) ?? {};
    const read = (toolName: string, x: Record<string, unknown>) =>
      deps.connector.call({ endpoint: target.endpoint, credential: target.credential, toolName, args: x, idempotencyKey: `verify-${randomUUID()}`, timeoutMs: deps.config.dispatchTimeoutMs });
    const v = await contract.verify(read, args, before, a.id).catch(() => undefined);
    if (!v) return { outcome: 'inconclusive', reason: 'read_inconclusive' };
    if (v.found) return { outcome: 'succeeded', proof: 'operator_read_verified', ...(v.result !== undefined ? { result: v.result } : {}) };
    const ageS = a.dispatched_at ? (Date.now() - a.dispatched_at.getTime()) / 1000 : Number.POSITIVE_INFINITY;
    const horizon = spec.horizon_seconds ?? Number.POSITIVE_INFINITY;
    const proofs = spec.non_execution_proof;
    // Absence proves nothing while a late arrival is still possible, or if the tool does not declare it.
    if (ageS < horizon) return { outcome: 'inconclusive', reason: `absent_within_horizon_${Math.ceil(horizon - ageS)}s_left` };
    if (proofs.includes('fenced')) return { outcome: 'failed', proof: 'operator_fenced_after_horizon' };
    if (proofs.includes('key_lookup_after_horizon')) return { outcome: 'failed', proof: 'operator_absent_after_horizon' };
    return { outcome: 'inconclusive', reason: 'absence_is_not_proof_for_this_tool' };
  }

  /**
   * Settle one `unknown` action as a named operator. The evidence is read again here, just before the
   * write; nothing is settled without it. The operator check and the token's single use happen in the
   * same transaction as the state change, the budget settlement and the ledger event.
   */
  async settle(actionId: string, op: OperatorToken): Promise<SettleResult> {
    const refused = (reason: string): SettleResult => ({ result: 'refused', actionId, reason });
    const a = await this.load(actionId);
    if (!a) return refused('not_found');
    if (a.state !== 'unknown') return refused(`state_${a.state}`);
    const ev = await this.evidence(a);
    if (ev.outcome === 'inconclusive') return refused(ev.reason);
    const key = await subjectKey(this.deps, a.tenant_id, a.primary_subject);
    try {
      return await tx(this.deps.pool, async (c) => {
        const operator = (await c.query<{ who: string }>('SELECT operator_begin($1,$2,$3,$4,$5,$6) AS who',
          [a.tenant_id, op.issuer, op.subject, op.jti, op.expiresAt, 'settle'])).rows[0]!.who;
        const cur = (await c.query<{ state: string }>('SELECT state FROM actions WHERE id = $1 FOR UPDATE', [a.id])).rows[0]?.state;
        // A late response may have resolved it since the read; the token is then not spent (rollback).
        if (cur !== 'unknown') throw new SettleRefused(`state_${cur}`);
        await c.query('UPDATE actions SET outcome_proof = $2 WHERE id = $1', [a.id, ev.proof]);
        await c.query('UPDATE actions SET state = $2, needs_human = false WHERE id = $1', [a.id, ev.outcome]);
        if (ev.outcome === 'succeeded') {
          if (ev.result !== undefined && key)
            await c.query('UPDATE actions SET result_ciphertext = $2 WHERE id = $1 AND result_ciphertext IS NULL', [a.id, seal(key, Buffer.from(JSON.stringify(ev.result), 'utf8'), `result:${a.id}`)]);
          await c.query('SELECT commit_reservations($1)', [a.id]);
        } else {
          await c.query('SELECT release_reservations($1)', [a.id]);
        }
        await appendEvent(c, a.tenant_id, a.id, 'action.reconciled', { outcome: ev.outcome, proof: ev.proof, operator, attempts: a.reconcile_attempts });
        if (a.parent_action_id) await finishCompensation(c, a.tenant_id, a.parent_action_id, a.id, ev.outcome);
        return { result: 'settled' as const, actionId, outcome: ev.outcome, proof: ev.proof, operator };
      });
    } catch (e) {
      if (e instanceof SettleRefused) return refused(e.message);
      const m = /NOT_AN_OPERATOR|TOKEN_REPLAYED/.exec((e as Error)?.message ?? '');
      if (m) return refused(m[0].toLowerCase());
      throw e;
    }
  }
}

class SettleRefused extends Error {}

// ------------------------------------------------------------------ compensation

const Mapping = z.record(z.string(), z.object({ from: z.string(), when: z.string().optional() }));
export const RecoverySpec = z.object({
  compensating_tool: z.string(),
  arg_mapping: Mapping.default({}),
  preconditions: z.array(z.object({ live: z.string(), equals: z.string() })).default([]),
  window_seconds: z.number().int().positive(),
  residual_effects: z.array(z.string()).min(1),
});
export type RecoverySpec = z.infer<typeof RecoverySpec>;

export type CompensationResult =
  | { outcome: 'compensated'; child?: string }
  | { outcome: 'compensation_failed'; reason: string; child?: string }
  | { outcome: 'pending'; child: string }
  | { outcome: 'refused'; reason: string };

/** Close the parent once its compensation child is resolved. Runs inside the caller's transaction. */
async function finishCompensation(c: Client, tenant: string, parent: string, child: string, childState: string): Promise<void> {
  const p = (await c.query<{ state: string; spec: Record<string, unknown> | null }>(
    `SELECT a.state, t.recovery_spec AS spec FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id WHERE a.id = $1 FOR UPDATE OF a`, [parent])).rows[0];
  if (p?.state !== 'compensating') return;
  if (childState === 'succeeded') {
    await c.query(`UPDATE actions SET state = 'compensated' WHERE id = $1`, [parent]);
    await appendEvent(c, tenant, parent, 'compensation.completed', { child, residual_effects: ((p.spec?.['residual_effects'] as string[] | undefined) ?? []) as JsonValue });
  } else if (childState === 'failed' || childState === 'partial') {
    await c.query(`UPDATE actions SET state = 'compensation_failed', needs_human = true WHERE id = $1`, [parent]);
    await appendEvent(c, tenant, parent, 'compensation.failed', { child, reason: `child_${childState}` });
  }
}

/**
 * Compensation is an operator action (not reachable by agents). It is "compensate", never "undo": every
 * compensable tool declares residual effects, recorded with the completion.
 */
export class Compensator {
  constructor(private readonly deps: PipelineDeps) {}

  async compensate(actionId: string, requestedBy: string): Promise<CompensationResult> {
    const deps = this.deps;
    const a = (await deps.pool.query<ActionRow>(`SELECT ${ACTION_COLS} FROM actions WHERE id = $1`, [actionId])).rows[0];
    if (!a) return { outcome: 'refused', reason: 'not_found' };
    if (a.state !== 'succeeded' && a.state !== 'partial') return { outcome: 'refused', reason: `state_${a.state}` };
    const tool = await toolById(deps.pool, a.tool_definition_id);
    const parsed = RecoverySpec.safeParse(tool?.recoverySpec);
    if (!tool || tool.risk !== 'compensable' || !parsed.success) return { outcome: 'refused', reason: 'not_compensable' };
    const spec = parsed.data;
    if (Date.now() > a.created_at.getTime() + spec.window_seconds * 1000) {
      await tx(deps.pool, (c) => appendEvent(c, a.tenant_id, a.id, 'compensation.refused', { reason: 'window_passed', by: requestedBy }));
      return { outcome: 'refused', reason: 'window_passed' };
    }
    // start: the original is now compensating
    const started = await tx(deps.pool, async (c) => {
      const u = await c.query(`UPDATE actions SET state = 'compensating' WHERE id = $1 AND state IN ('succeeded','partial')`, [a.id]);
      if (!u.rowCount) return false;
      await appendEvent(c, a.tenant_id, a.id, 'compensation.started', { by: requestedBy, compensating_tool: spec.compensating_tool });
      return true;
    });
    if (!started) return { outcome: 'refused', reason: 'concurrent_change' };
    const fail = async (reason: string, child?: string): Promise<CompensationResult> => {
      await tx(deps.pool, async (c) => {
        await c.query(`UPDATE actions SET state = 'compensation_failed', needs_human = true WHERE id = $1 AND state = 'compensating'`, [a.id]);
        await appendEvent(c, a.tenant_id, a.id, 'compensation.failed', { reason, ...(child ? { child } : {}) });
      });
      return { outcome: 'compensation_failed', reason, ...(child ? { child } : {}) };
    };

    // gateway-local compensation: cancel a held email
    if (spec.compensating_tool === 'airlock:outbox_cancel') {
      const done = await tx(deps.pool, async (c) => {
        const u = await c.query(`UPDATE email_outbox SET status = 'cancelled' WHERE action_id = $1 AND status = 'held' AND send_after > now()`, [a.id]);
        if (!u.rowCount) return false;
        await c.query(`UPDATE actions SET state = 'compensated' WHERE id = $1`, [a.id]);
        await appendEvent(c, a.tenant_id, a.id, 'compensation.completed', { residual_effects: spec.residual_effects });
        return true;
      });
      return done ? { outcome: 'compensated' } : fail('already_sent');
    }

    // downstream compensation: a child action of the compensating tool
    const key = await subjectKey(deps, a.tenant_id, a.primary_subject);
    if (!key) return fail('subject_unavailable');
    const sources: Record<string, unknown> = {
      args: decrypt(key, a.args_ciphertext, `action:${a.id}`),
      before: decrypt(key, a.facts_ciphertext, `facts:${a.id}`),
      result: decrypt(key, a.result_ciphertext, `result:${a.id}`),
    };
    sources['applied'] = (sources['result'] as { applied?: unknown } | undefined)?.applied;
    const value = (ref: string, live?: Record<string, unknown>): unknown => {
      const m = /^(args|before|result|applied|live):\/(.*)$/.exec(ref);
      if (!m) return undefined;
      let v: unknown = m[1] === 'live' ? live : sources[m[1]!];
      for (const part of m[2]!.split('/').filter(Boolean)) v = v && typeof v === 'object' ? (v as Record<string, unknown>)[part] : undefined;
      return v;
    };
    const childArgs: Record<string, unknown> = {};
    for (const [k, m] of Object.entries(spec.arg_mapping)) {
      if (m.when && value(m.when) === undefined) continue;
      childArgs[k] = value(m.from);
    }
    const ctool = await deps.registry.resolve(spec.compensating_tool);
    const ccontract = ctool.kind === 'active' ? getContract(ctool.tool.contractId) : undefined;
    if (ctool.kind !== 'active' || !ccontract) return fail('compensating_tool_unavailable');
    const valid = parseArgs(ccontract, childArgs);
    if (!valid.ok) return fail('mapping_invalid');

    // live preconditions: has anyone changed the record since our write?
    const target = await loadTarget(deps, principalOf(a), ctool.tool);
    if (!target) return fail('target_unavailable');
    const live = await loadFacts(deps, ccontract, target, valid.args, new Deadline(deps.config.decisionDeadlineMs), principalOf(a)).catch(() => undefined);
    if (!live?.owned) return fail('resource_unavailable');
    for (const p of spec.preconditions) {
      if (value(p.live, live.attrs) !== value(p.equals)) return fail('precondition_failed');
    }

    // record the child and its intent, then dispatch it with its own idempotency key
    const childId = randomUUID();
    const p = principalOf(a);
    const ok = await tx(deps.pool, async (c) => {
      const t = (await c.query<{ status: string }>('SELECT tenant_lock($1) AS status', [a.tenant_id])).rows[0];
      if (t?.status !== 'active') return 'tenant_inactive';
      if (await writesFenced(c)) return 'writes_fenced';
      const k = tenantKey(deps, a.tenant_id, 'identity');
      await c.query(
        `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key, risk, policy_version,
                             state, identity_key, args_fingerprint, dedupe_mode, primary_subject, args_ciphertext, parent_action_id, resource_ref)
         SELECT $1, tenant_id, agent_id, grant_id, initiator_id, task_id, $2, $3, $4, 'compensation', 'authorized', $5, $6, 'unresolved',
                primary_subject, $7, id, resource_ref FROM actions WHERE id = $8`,
        [childId, ctool.tool.id, `${ctool.tool.serverId}:${ctool.tool.name}`, ctool.tool.risk,
         hmacSha256(k, `compensation:${childId}`), hmacSha256(k, jcs(valid.args as JsonValue)),
         seal(key, Buffer.from(jcs(valid.args as JsonValue), 'utf8'), `action:${childId}`), a.id],
      );
      await c.query('UPDATE actions SET facts_ciphertext = $2 WHERE id = $1', [childId, seal(key, Buffer.from(jcs(live.attrs as JsonValue), 'utf8'), `facts:${childId}`)]);
      await appendEvent(c, a.tenant_id, childId, 'action.decided', { decision: 'compensation', parent: a.id, by: requestedBy, tool: ctool.tool.gatewayName });
      await markDispatched(c, p, ctool.tool, childId);
      return 'ok';
    });
    if (ok !== 'ok') return fail(ok);
    const outcome: CallOutcome = await dispatch(deps, p, {
      kind: 'authorized', actionId: childId, tool: ctool.tool,
      args: ccontract.toUpstream ? ccontract.toUpstream(valid.args, live) : valid.args,
      endpoint: target.endpoint, credential: target.credential, upstreamName: ccontract.upstreamName, resultKey: key,
    });
    const childState = (await deps.pool.query<{ state: string }>('SELECT state FROM actions WHERE id = $1', [childId])).rows[0]!.state;
    await tx(deps.pool, (c) => finishCompensation(c, a.tenant_id, a.id, childId, childState));
    if (childState === 'succeeded') return { outcome: 'compensated', child: childId };
    if (outcome.kind === 'unknown' || childState === 'unknown' || childState === 'dispatched') return { outcome: 'pending', child: childId };
    return { outcome: 'compensation_failed', reason: `child_${childState}`, child: childId };
  }
}

// ------------------------------------------------------------------ email outbox

export interface MailMessage {
  messageId: string;
  to: string;
  subject: string;
  body: string;
}

export class RelayError extends Error {
  constructor(readonly phase: 'before_send' | 'after_send', message: string) {
    super(message);
  }
}

/** A mail provider. `idempotent` is true only if it dedupes on messageId, which most SMTP relays do not. */
export interface MailRelay {
  readonly idempotent: boolean;
  send(m: MailMessage, timeoutMs: number): Promise<{ id: string }>;
}

export const OUTBOX_TOOL: UpstreamTool = {
  name: 'email_send',
  description: 'Queue an email to the ticket requester. It is held for a while before sending and can be cancelled until then.',
  inputSchema: { type: 'object', properties: { to: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' }, ticket_id: { type: 'string' } } },
};

/**
 * Connector for the gateway-owned outbox (`native:outbox`). "Dispatching" email_send means queueing it,
 * encrypted under the recipient's subject key, with a hold. Idempotent on the action id.
 */
export class OutboxConnector implements Connector {
  constructor(private readonly pool: Pool, private readonly keys: KeyService, private readonly holdSeconds: number) {}

  async listTools(_t: ConnectorTarget): Promise<UpstreamTool[]> {
    return [OUTBOX_TOOL];
  }

  async call(input: ConnectorCall): Promise<ConnectorResult> {
    if (input.toolName !== 'email_send') return { kind: 'tool_error', content: [] };
    try {
      const existing = (await this.pool.query<{ send_after: Date }>('SELECT send_after FROM email_outbox WHERE action_id = $1', [input.idempotencyKey])).rows[0];
      if (existing) return ok({ queued: true, message_id: input.idempotencyKey, send_after: existing.send_after.toISOString() });
      const a = (await this.pool.query<{ tenant_id: string; primary_subject: string }>('SELECT tenant_id, primary_subject FROM actions WHERE id = $1', [input.idempotencyKey])).rows[0];
      const to = input.args['to'];
      if (!a || typeof to !== 'string' || !to.includes('@')) return { kind: 'tool_error', content: [] };
      const w = (await this.pool.query<{ wrapped_dek: Buffer | null }>(`SELECT wrapped_dek FROM subjects WHERE tenant_id = $1 AND pseudonym = $2 AND status = 'active'`, [a.tenant_id, a.primary_subject])).rows[0]?.wrapped_dek;
      if (!w) return { kind: 'tool_error', content: [] };
      const msg = seal(await this.keys.unwrap(w), Buffer.from(JSON.stringify({ to, subject: input.args['subject'], body: input.args['body'] }), 'utf8'), `outbox:${input.idempotencyKey}`);
      const r = await this.pool.query<{ send_after: Date }>(
        `INSERT INTO email_outbox(action_id, tenant_id, subject_pseudonym, message_ciphertext, send_after, status)
         VALUES ($1,$2,$3,$4, now() + make_interval(secs => $5), 'held') ON CONFLICT (action_id) DO NOTHING RETURNING send_after`,
        [input.idempotencyKey, a.tenant_id, a.primary_subject, msg, this.holdSeconds],
      );
      const sendAfter = r.rows[0]?.send_after ?? (await this.pool.query<{ send_after: Date }>('SELECT send_after FROM email_outbox WHERE action_id = $1', [input.idempotencyKey])).rows[0]!.send_after;
      return ok({ queued: true, message_id: input.idempotencyKey, send_after: sendAfter.toISOString() });
    } catch (e) {
      // the insert may or may not have committed: the reconciler retries with the same key, which finds it
      throw new ConnectorError('after_send', e instanceof Error ? e.message : 'outbox error');
    }
  }
}

function ok(structured: Record<string, unknown>): ConnectorResult {
  return { kind: 'ok', content: [{ type: 'text', text: JSON.stringify(structured) }], structured };
}

export type OutboxSent = { actionId: string; result: 'sent' | 'unknown' | 'failed' | 'held' | 'skipped' };

/**
 * Sends held messages whose hold has passed. Never sends for a killed agent or halted tenant (the message
 * stays held). A send that times out is `unknown`: retried with the same Message-ID only if the relay
 * dedupes on it, otherwise left for a human, because a blind resend could deliver twice.
 */
export class OutboxWorker {
  constructor(private readonly deps: PipelineDeps, private readonly relay: MailRelay) {}

  async runOnce(limit = 20): Promise<OutboxSent[]> {
    const deps = this.deps;
    const claimed = await deps.pool.query<{ action_id: string; tenant_id: string; subject_pseudonym: string; message_ciphertext: Buffer; status: string }>(
      `UPDATE email_outbox o SET status = 'sending', claimed_at = now(), attempts = attempts + 1
        WHERE action_id IN (
          SELECT o2.action_id FROM email_outbox o2
            JOIN actions a ON a.id = o2.action_id
            JOIN agents ag ON ag.tenant_id = a.tenant_id AND ag.id = a.agent_id
            JOIN tenants te ON te.id = a.tenant_id
           WHERE o2.status = 'held' AND o2.send_after <= now()
             AND a.state = 'succeeded' AND ag.status = 'active' AND te.status = 'active'
             AND (SELECT write_fence_check()) = 'ok'  -- nothing is sent while fenced after a restore
           ORDER BY o2.send_after LIMIT $1 FOR UPDATE OF o2 SKIP LOCKED)
        RETURNING o.action_id, o.tenant_id, o.subject_pseudonym, o.message_ciphertext, o.status`,
      [limit],
    );
    const out: OutboxSent[] = [];
    for (const m of claimed.rows) {
      const key = await subjectKey(deps, m.tenant_id, m.subject_pseudonym);
      if (!key) {
        await this.mark(m.action_id, m.tenant_id, 'failed', { reason: 'subject_unavailable' });
        out.push({ actionId: m.action_id, result: 'failed' });
        continue;
      }
      const msg = JSON.parse(open(key, m.message_ciphertext, `outbox:${m.action_id}`).toString('utf8')) as { to: string; subject: string; body: string };
      try {
        const r = await this.relay.send({ messageId: m.action_id, ...msg }, deps.config.dispatchTimeoutMs);
        await this.mark(m.action_id, m.tenant_id, 'sent', {}, r.id);
        out.push({ actionId: m.action_id, result: 'sent' });
      } catch (e) {
        if (e instanceof RelayError && e.phase === 'before_send') {
          await this.mark(m.action_id, m.tenant_id, 'failed', { reason: 'relay_unreachable' });
          out.push({ actionId: m.action_id, result: 'failed' });
        } else {
          await this.mark(m.action_id, m.tenant_id, 'unknown', { reason: 'send_timeout', relay_idempotent: this.relay.idempotent });
          out.push({ actionId: m.action_id, result: 'unknown' });
        }
      }
    }
    return out;
  }

  private async mark(actionId: string, tenant: string, status: 'sent' | 'failed' | 'unknown', detail: Record<string, string | boolean>, relayId?: string) {
    await tx(this.deps.pool, async (c) => {
      await c.query(`UPDATE email_outbox SET status = $2, sent_at = CASE WHEN $2 = 'sent' THEN now() ELSE sent_at END, relay_id = $3 WHERE action_id = $1`, [actionId, status, relayId ?? null]);
      if (status !== 'sent') await c.query('UPDATE actions SET needs_human = true WHERE id = $1', [actionId]);
      await appendEvent(c, tenant, actionId, `email.${status}`, detail);
    });
  }
}
