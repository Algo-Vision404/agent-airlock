/**
 * Restore reconciliation (ADR-0022). Writes are fenced after a restore; this finds what happened
 * downstream that the restored database does not know, records it, closes what is still open, and only
 * then opens the fence. Run by a platform operator (role `operator` in the `_system` tenant).
 *
 * For every tool whose contract can list its effects since a time (refunds), and every tenant with a
 * downstream account for it, each effect carrying an Airlock action id is matched against the database:
 *   - the action is open here (pending_approval, authorized, dispatched, unknown): it happened. Settle it
 *     as succeeded (restore_downstream_found), consume its approval, commit its budget;
 *   - the action is closed here without effect (denied, rejected, expired, failed): flag it for a person;
 *   - the action is missing here: it was taken in the lost window. Record it as a recovered, succeeded
 *     action on its resource, so any further write on that resource needs approval (cross-task floor);
 *   - final here already: nothing to do.
 * Then every open approval is voided and every unsent email is marked unknown (they may have been used or
 * sent in the lost window), lost ledger branches are acknowledged in each chain, and the fence opens.
 *
 * Refused unless the fence is up, the in-flight horizon has passed since it went up, and every effect list
 * is complete. Tools that cannot list their effects (ticket updates in v1) are reported, not reconciled.
 */
import type { KeyObject } from 'node:crypto';
import { pseudonym } from './canonical.js';
import type { CheckpointStore } from './checkpoints.js';
import { getContract, type DownstreamEffect } from './contracts.js';
import { tx, type Pool } from './db.js';
import { checkpointMismatches } from './fence.js';
import { loadTarget, tenantKey, type PipelineDeps } from './pipeline.js';
import type { OperatorToken } from './recovery.js';

export interface RestorePlan {
  fence: { state: string; reason: string | null; fenced_at: string | null; cluster_changed: boolean };
  since: string | null;
  wait_seconds: number;
  forks: { tenant: string; lost_checkpoint_seq: number; lost_checkpoint_hash: string; lost_checkpoint_at: string }[];
  found: { tenant: string; action: string; state: string; tool: string; ref: string }[];
  closed_but_found: { tenant: string; action: string; state: string; tool: string; ref: string }[];
  lost: { tenant: string; action: string; tool: string; tool_definition_id: number; resource_ref: string; amount_minor?: number; currency?: string; ref: string }[];
  foreign: { tenant: string; tool: string; ref: string }[];
  not_enumerable: string[];
  open: { actions: number; emails: number };
  blockers: string[];
}

const OPEN = new Set(['pending_approval', 'authorized', 'dispatched', 'unknown']);
const CLOSED_WITHOUT_EFFECT = new Set(['denied', 'rejected', 'expired', 'failed']);

export class RestoreReconciler {
  constructor(
    private readonly deps: PipelineDeps,
    private readonly checkpoints?: { store: CheckpointStore; publicKey: KeyObject },
    /** Largest in-flight horizon across write tools: effects can still appear this long after a dispatch. */
    private readonly horizonSeconds = 120,
  ) {}

  async plan(opts: { since?: Date } = {}): Promise<RestorePlan> {
    const pool: Pool = this.deps.pool;
    const blockers: string[] = [];
    const f = (await pool.query<{ state: string; reason: string | null; fenced_at: Date | null; cluster_id: string; timeline: number }>(
      'SELECT state, reason, fenced_at, cluster_id, timeline FROM write_fence')).rows[0]!;
    const live = (await pool.query<{ cluster_id: string; timeline: number }>('SELECT * FROM cluster_identity()')).rows[0]!;
    const clusterChanged = live.cluster_id !== f.cluster_id || live.timeline !== f.timeline;
    if (f.state !== 'fenced') blockers.push(clusterChanged ? 'cluster_changed_but_not_fenced_yet: start the gateway or run its fence check first' : 'not_fenced: nothing to reconcile');
    const fencedAt = f.fenced_at ?? new Date();
    const wait = Math.max(0, Math.ceil(this.horizonSeconds - (Date.now() - fencedAt.getTime()) / 1000));
    if (f.state === 'fenced' && wait > 0) blockers.push(`wait_${wait}s: effects dispatched before the fence may still appear downstream`);

    // Lost ledger branches: signed checkpoints the chains no longer match (newest per tenant).
    const tenants = (await pool.query<{ id: string }>('SELECT id FROM tenants ORDER BY id')).rows.map((r) => r.id);
    const forks: RestorePlan['forks'] = [];
    if (this.checkpoints) {
      for (const t of tenants) {
        const m = await checkpointMismatches(pool, t, this.checkpoints.store, this.checkpoints.publicKey, 1000);
        const newest = m.sort((a, b) => b.seq - a.seq)[0];
        if (newest) forks.push({ tenant: t, lost_checkpoint_seq: newest.seq, lost_checkpoint_hash: newest.hash, lost_checkpoint_at: newest.at });
      }
    }

    // Since when to look downstream: given, or an hour before the newest event the database had before the fence.
    let since = opts.since ?? null;
    if (!since) {
      const newest = (await pool.query<{ t: Date | null }>(
        `SELECT max(recorded_at) AS t FROM ledger_events WHERE tenant_id <> '_system' AND recorded_at < $1`, [fencedAt])).rows[0]?.t;
      since = new Date((newest ?? fencedAt).getTime() - 3600_000);
    }

    const plan: RestorePlan = {
      fence: { state: f.state, reason: f.reason, fenced_at: f.fenced_at?.toISOString() ?? null, cluster_changed: clusterChanged },
      since: since.toISOString(), wait_seconds: wait, forks,
      found: [], closed_but_found: [], lost: [], foreign: [], not_enumerable: [], open: { actions: 0, emails: 0 }, blockers,
    };

    // Downstream effects, per write tool and tenant.
    const tools = (await pool.query<{ id: number; server_id: string; gateway_name: string; contract_id: string; risk: string }>(
      `SELECT DISTINCT ON (gateway_name) id, server_id, gateway_name, contract_id, risk FROM tool_definitions
        WHERE risk <> 'read' ORDER BY gateway_name, id DESC`)).rows;
    for (const tool of tools) {
      const contract = getContract(tool.contract_id);
      if (!contract?.listEffects) {
        plan.not_enumerable.push(tool.gateway_name);
        continue;
      }
      for (const t of tenants.filter((x) => x !== '_system')) {
        const principal = { tenantId: t, agentId: '_restore', initiatorId: '_restore', taskId: '_restore', grantId: '_restore', allowedTools: [], limits: {}, grantExpiresAt: new Date(0) };
        const has = await pool.query('SELECT 1 FROM downstream_accounts WHERE tenant_id = $1 AND server_id = $2', [t, tool.server_id]);
        if (!has.rowCount) continue;
        const target = await loadTarget(this.deps, principal, { serverId: tool.server_id });
        if (!target) {
          blockers.push(`target_unavailable:${t}:${tool.gateway_name}`);
          continue;
        }
        const read = (name: string, args: Record<string, unknown>) =>
          this.deps.connector.call({ endpoint: target.endpoint, credential: target.credential, toolName: name, args, idempotencyKey: `restore-${Date.now()}`, timeoutMs: this.deps.config.dispatchTimeoutMs });
        const effects: DownstreamEffect[] | undefined = await contract.listEffects(read, since).catch(() => undefined);
        if (!effects) {
          blockers.push(`effects_incomplete:${t}:${tool.gateway_name}`);
          continue;
        }
        const pkey = tenantKey(this.deps, t, 'pseudonym');
        for (const e of effects) {
          if (!e.actionId) {
            plan.foreign.push({ tenant: t, tool: tool.gateway_name, ref: e.ref });
            continue;
          }
          const a = (await pool.query<{ state: string; tenant_id: string }>('SELECT state::text AS state, tenant_id FROM actions WHERE id = $1', [e.actionId])).rows[0];
          if (a && a.tenant_id !== t) {
            blockers.push(`action_in_other_tenant:${e.actionId}`);
          } else if (!a) {
            plan.lost.push({ tenant: t, action: e.actionId, tool: tool.gateway_name, tool_definition_id: Number(tool.id),
              resource_ref: pseudonym(pkey, e.resourceKind, e.resourceId), ...(e.amountMinor !== undefined ? { amount_minor: e.amountMinor } : {}),
              ...(e.currency ? { currency: e.currency } : {}), ref: e.ref });
          } else if (OPEN.has(a.state)) {
            plan.found.push({ tenant: t, action: e.actionId, state: a.state, tool: tool.gateway_name, ref: e.ref });
          } else if (CLOSED_WITHOUT_EFFECT.has(a.state)) {
            plan.closed_but_found.push({ tenant: t, action: e.actionId, state: a.state, tool: tool.gateway_name, ref: e.ref });
          }
        }
      }
    }
    const foundIds = new Set(plan.found.map((x) => x.action));
    const openRows = (await pool.query<{ id: string }>(`SELECT id FROM actions WHERE state IN ('pending_approval','authorized')`)).rows;
    plan.open.actions = openRows.filter((r) => !foundIds.has(r.id)).length;
    plan.open.emails = Number((await pool.query<{ n: number }>(`SELECT count(*)::int AS n FROM email_outbox WHERE status IN ('held','sending')`)).rows[0]!.n);
    return plan;
  }

  /** Apply a fresh plan as the signed-in platform operator. All of it commits together, or none of it. */
  async apply(op: OperatorToken, opts: { since?: Date } = {}): Promise<{ result: 'reconciled'; operator: string; plan: RestorePlan } | { result: 'refused'; reason: string; plan?: RestorePlan }> {
    const plan = await this.plan(opts);
    if (plan.blockers.length) return { result: 'refused', reason: plan.blockers.join('; '), plan };
    try {
      const operator = await tx(this.deps.pool, async (c) => {
        const who = (await c.query<{ who: string }>('SELECT operator_begin($1,$2,$3,$4,$5,$6) AS who',
          ['_system', op.issuer, op.subject, op.jti, op.expiresAt, 'restore'])).rows[0]!.who;
        for (const x of [...plan.found, ...plan.closed_but_found]) await c.query('SELECT restore_mark_found($1,$2,$3)', [x.tenant, x.action, who]);
        for (const x of plan.lost)
          await c.query('SELECT restore_record_lost($1,$2,$3,$4,$5,$6,$7)', [x.tenant, x.action, x.tool_definition_id, x.resource_ref, x.amount_minor ?? null, x.currency ?? null, who]);
        await c.query('SELECT * FROM restore_close_open($1)', [who]);
        const summary = {
          found: plan.found.length, closed_but_found: plan.closed_but_found.length, lost: plan.lost.length, foreign: plan.foreign.length,
          open_actions_closed: plan.open.actions, emails_unknown: plan.open.emails, since: plan.since ?? '',
          not_enumerable: plan.not_enumerable.join(','),
        };
        await c.query('SELECT restore_finish($1, $2::jsonb, $3::jsonb)', [who, JSON.stringify(plan.forks), JSON.stringify(summary)]);
        return who;
      });
      return { result: 'reconciled', operator, plan };
    } catch (e) {
      const m = /NOT_AN_OPERATOR|TOKEN_REPLAYED|NOT_FENCED/.exec((e as Error)?.message ?? '');
      if (m) return { result: 'refused', reason: m[0].toLowerCase(), plan };
      throw e;
    }
  }
}
