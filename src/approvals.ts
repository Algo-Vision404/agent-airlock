/**
 * Approval binding, display snapshots, the approved-action dispatcher, and the agent-facing status and
 * repeat tools (ADR-0006, ADR-0014).
 */
import { randomUUID } from 'node:crypto';
import type { Principal } from './authn.js';
import { hmacSha256, jcs } from './canonical.js';
import { getContract, type Facts, type FactValue } from './contracts.js';
import { open, seal } from './crypto.js';
import { localStatementTimeout, tx, type Client } from './db.js';
import { appendEvent, type JsonValue } from './ledger.js';
import {
  dispatch, handleToolCall, lockAuthority, loadFacts, loadTarget, tenantKey, writesFenced, Deadline,
  type Authorized, type CallOutcome, type Code, type PipelineDeps,
} from './pipeline.js';
import type { ToolRow } from './registry.js';

// ------------------------------------------------------------------ binding (ADR-0006)

export interface BindingFields {
  tenant: string;
  agent: string;
  toolKey: string;
  toolVersion: number;
  args: Record<string, unknown>;
  policyVersion: string;
  initiator: string;
  task: string;
}

/** Keyed, so it cannot be reversed by guessing arguments. Stored on the approval, never in the ledger. */
export function bindingHash(deps: PipelineDeps, f: BindingFields): Buffer {
  return hmacSha256(
    tenantKey(deps, f.tenant, 'binding'),
    jcs({ tenant: f.tenant, agent: f.agent, tool: f.toolKey, tool_version: f.toolVersion, args: f.args as JsonValue,
          policy_version: f.policyVersion, initiator: f.initiator, task: f.task }),
  );
}

// ------------------------------------------------------------------ what approvers see

export interface ApprovalDisplay {
  approval_id: string;
  action_id: string;
  tenant: string;
  tool: string;
  tool_version: number;
  tool_description: string;
  risk: string;
  /** The exact normalized arguments that will be sent, as RFC 8785 canonical JSON. */
  args_canonical: string;
  resource: { kind: string; id: string; facts: Record<string, FactValue> };
  /** The person this concerns, as the downstream reported it. */
  customer: string | null;
  requested_by: { agent: string; task: string; initiator: string; initiator_login: string | null };
  reason: 'policy' | 'differs_from_earlier' | 'cross_task_resource' | 'repeat';
  earlier: { action_id: string; state: string; at: string; args_canonical: string | null } | null;
  amount: { minor: number; currency: string } | null;
  expires_at: string;
  policy_version: string;
}

export interface ApprovalNotice {
  tenant: string;
  approvalId: string;
  display: ApprovalDisplay;
}

/** Where approval requests are announced. Best effort: the web page works without it. */
export interface ApprovalNotifier {
  approvalRequested(n: ApprovalNotice): Promise<void>;
}

export interface CreateApprovalInput {
  p: Principal;
  tool: ToolRow;
  actionId: string;
  args: Record<string, unknown>;
  facts: Facts;
  subjectKey: Buffer;
  policyVersion: string;
  forceReason: string | null;
  earlier: { id: string; state: string; created_at: Date; args_ciphertext: Buffer | null; primary_subject: string | null } | null;
  subject: string;
  cost?: { amountMinor: number; currency: string } | undefined;
}

/** Inside the decision transaction: record the bound approval request. Returns the notice to send after commit. */
export async function createApproval(c: Client, deps: PipelineDeps, x: CreateApprovalInput): Promise<ApprovalNotice> {
  const approvalId = randomUUID();
  const expires = new Date(Date.now() + deps.config.approvalTtlMs);
  const login = (
    await c.query<{ initiator_issuer: string | null; initiator_subject: string | null }>(
      'SELECT initiator_issuer, initiator_subject FROM tasks WHERE tenant_id = $1 AND id = $2',
      [x.p.tenantId, x.p.taskId],
    )
  ).rows[0];
  let earlierArgs: string | null = null;
  if (x.earlier?.args_ciphertext && x.earlier.primary_subject === x.subject) {
    try {
      earlierArgs = open(x.subjectKey, x.earlier.args_ciphertext, `action:${x.earlier.id}`).toString('utf8');
    } catch {
      earlierArgs = null;
    }
  }
  const display: ApprovalDisplay = {
    approval_id: approvalId,
    action_id: x.actionId,
    tenant: x.p.tenantId,
    tool: x.tool.gatewayName,
    tool_version: x.tool.version,
    tool_description: x.tool.description,
    risk: x.tool.risk,
    args_canonical: jcs(x.args as JsonValue),
    resource: { kind: x.facts.kind, id: x.facts.resourceId, facts: x.facts.attrs },
    customer: x.facts.subject?.identifier ?? null,
    requested_by: {
      agent: x.p.agentId,
      task: x.p.taskId,
      initiator: x.p.initiatorId,
      initiator_login: login?.initiator_subject ? `${login.initiator_subject} (${login.initiator_issuer})` : null,
    },
    reason: (x.forceReason as ApprovalDisplay['reason']) ?? 'policy',
    earlier: x.earlier ? { action_id: x.earlier.id, state: x.earlier.state, at: x.earlier.created_at.toISOString(), args_canonical: earlierArgs } : null,
    amount: x.cost ? { minor: x.cost.amountMinor, currency: x.cost.currency } : null,
    expires_at: expires.toISOString(),
    policy_version: x.policyVersion,
  };
  const hash = bindingHash(deps, {
    tenant: x.p.tenantId, agent: x.p.agentId, toolKey: `${x.tool.serverId}:${x.tool.name}`, toolVersion: x.tool.version,
    args: x.args, policyVersion: x.policyVersion, initiator: x.p.initiatorId, task: x.p.taskId,
  });
  await c.query(
    `INSERT INTO approvals(id, tenant_id, action_id, binding_hash, required_role, display_ciphertext, force_reason, status, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8)`,
    [approvalId, x.p.tenantId, x.actionId, hash, x.tool.approvalRole, seal(x.subjectKey, Buffer.from(JSON.stringify(display), 'utf8'), `approval:${approvalId}`), x.forceReason, expires],
  );
  await appendEvent(c, x.p.tenantId, x.actionId, 'approval.requested', {
    approval: approvalId,
    required_role: x.tool.approvalRole!,
    reason: display.reason,
    expires_at: display.expires_at,
  });
  return { tenant: x.p.tenantId, approvalId, display };
}

export function openDisplay(subjectKey: Buffer, approvalId: string, ciphertext: Buffer): ApprovalDisplay {
  return JSON.parse(open(subjectKey, ciphertext, `approval:${approvalId}`).toString('utf8')) as ApprovalDisplay;
}

// ------------------------------------------------------------------ dispatcher for approved actions

interface ApprovedRow {
  id: string;
  tenant_id: string;
  agent_id: string;
  grant_id: string;
  initiator_id: string;
  task_id: string;
  tool_definition_id: number;
  primary_subject: string;
  args_ciphertext: Buffer;
  approval_id: string;
}

/**
 * Picks up approved actions and dispatches them after re-checking everything that could have changed
 * since the request: authority (kill switch, grant), tool version and quarantine, live resource state,
 * policy (any change invalidates the binding), budget reservation, and the binding hash itself.
 * Each action is claimed in one transaction (compare-and-set to `dispatched`) before anything is sent.
 */
export class Dispatcher {
  private timer: NodeJS.Timeout | undefined;
  constructor(private readonly deps: PipelineDeps) {}

  start(intervalMs = 500): void {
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

  /** Expire stale approvals, then dispatch up to `limit` approved actions. Returns the outcomes. */
  async runOnce(limit = 20): Promise<{ actionId: string; outcome: CallOutcome }[]> {
    // Fenced after a restore: touch nothing. Expiring or re-checking approved actions now would hide what
    // happened to them in the lost window; restore reconciliation decides (ADR-0022).
    if (await writesFenced(this.deps.pool)) return [];
    await this.deps.pool.query('SELECT expire_approvals()');
    const rows = await this.deps.pool.query<ApprovedRow>(
      `SELECT a.id, a.tenant_id, a.agent_id, a.grant_id, a.initiator_id, a.task_id, a.tool_definition_id, a.primary_subject,
              a.args_ciphertext, ap.id AS approval_id
         FROM actions a JOIN approvals ap ON ap.action_id = a.id AND ap.status = 'approved'
        WHERE a.state = 'authorized' AND a.authorized_until > now()
        ORDER BY a.updated_at LIMIT $1`,
      [limit],
    );
    const out: { actionId: string; outcome: CallOutcome }[] = [];
    for (const r of rows.rows) out.push({ actionId: r.id, outcome: await this.process(r) });
    return out;
  }

  private async process(r: ApprovedRow): Promise<CallOutcome> {
    const deps = this.deps;
    const deadline = new Deadline(deps.config.decisionDeadlineMs);
    const fail = (code: Code) => this.deny(r, code);
    try {
      const g = (
        await deps.pool.query<{ allowed_tools: string[]; limits: Record<string, number>; expires_at: Date }>(
          'SELECT allowed_tools, limits, expires_at FROM grants WHERE tenant_id = $1 AND id = $2',
          [r.tenant_id, r.grant_id],
        )
      ).rows[0];
      if (!g) return fail('GRANT_INVALID');
      const p: Principal = {
        tenantId: r.tenant_id, agentId: r.agent_id, initiatorId: r.initiator_id, taskId: r.task_id, grantId: r.grant_id,
        allowedTools: g.allowed_tools, limits: g.limits, grantExpiresAt: g.expires_at,
      };
      // tool: the approved version must still be the active one, and its upstream must not have drifted
      const def = (await deps.pool.query<{ gateway_name: string }>('SELECT gateway_name FROM tool_definitions WHERE id = $1', [r.tool_definition_id])).rows[0];
      if (!def) return fail('TOOL_UNKNOWN');
      let res = await deps.registry.resolve(def.gateway_name);
      if (res.kind !== 'unknown') {
        try {
          await deps.registry.ensureFresh(res.tool.serverId, deps.config.driftCheckMaxAgeMs, deadline.remaining());
        } catch {
          return fail('TOOL_UNVERIFIED');
        }
        res = await deps.registry.resolve(def.gateway_name);
      }
      if (res.kind !== 'active' || res.tool.id !== r.tool_definition_id) return fail(res.kind === 'quarantined' ? 'TOOL_QUARANTINED' : 'APPROVAL_STALE');
      const tool = res.tool;
      if (!p.allowedTools.includes(tool.gatewayName)) return fail('TOOL_NOT_PERMITTED');
      const contract = getContract(tool.contractId);
      if (!contract) return fail('DECISION_ERROR');

      // arguments: decrypted from what was stored at request time, never from anywhere else
      const wrapped = (
        await deps.pool.query<{ wrapped_dek: Buffer | null }>(
          `SELECT wrapped_dek FROM subjects WHERE tenant_id = $1 AND pseudonym = $2 AND status = 'active'`,
          [r.tenant_id, r.primary_subject],
        )
      ).rows[0]?.wrapped_dek;
      if (!wrapped) return fail('SUBJECT_UNRESOLVED');
      const dek = await deps.keys.unwrap(wrapped);
      const args = JSON.parse(open(dek, r.args_ciphertext, `action:${r.id}`).toString('utf8')) as Record<string, unknown>;

      // live resource state and code floors
      const target = await loadTarget(deps, p, tool);
      if (!target) return fail('RESOURCE_UNAVAILABLE');
      const facts = await loadFacts(deps, contract, target, args, deadline, p).catch(() => undefined);
      if (!facts?.owned) return fail('RESOURCE_UNAVAILABLE');
      if (contract.preconditions && !contract.preconditions(args, facts)) return fail('RESOURCE_CONFLICT');
      const cost = contract.cost?.(args);
      if (cost && cost.amountMinor > (p.limits['money_per_call_minor'] ?? 0)) return fail('LIMIT_EXCEEDED');

      // policy, now: must still at least allow with a human; the version is part of the binding below
      const cedarArgs: Record<string, FactValue> = {};
      for (const k of Object.keys(contract.cedarArgs)) {
        const v = args[k];
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') cedarArgs[k] = v;
      }
      const decision = await deps.policy.evaluate({ principal: p, tool, args: cedarArgs, facts, eventInitiated: false });
      if (decision.effect === 'deny') return fail(decision.code === 'POLICY_ERROR' ? 'POLICY_ERROR' : 'APPROVAL_STALE');
      deadline.check();

      const hash = bindingHash(deps, {
        tenant: p.tenantId, agent: p.agentId, toolKey: `${tool.serverId}:${tool.name}`, toolVersion: tool.version,
        args, policyVersion: decision.policyVersion, initiator: p.initiatorId, task: p.taskId,
      });

      const claimed = await tx(deps.pool, async (c) => {
        await c.query(`SET LOCAL statement_timeout = ${localStatementTimeout(deps.pool, deadline.remaining())}`);
        const live = await lockAuthority(c, p, { write: true });
        if (live === 'WRITES_FENCED') return 'FENCED' as const;
        if (live !== 'ok') return live === 'shadow' ? 'AGENT_DISABLED' : live;
        const a = await c.query(`SELECT 1 FROM actions WHERE id = $1 AND state = 'authorized' AND authorized_until > now() FOR UPDATE`, [r.id]);
        if (!a.rowCount) return 'GONE' as const; // someone else claimed it, or it expired
        if ((await c.query<{ k: Buffer | null }>('SELECT subject_lock($1, $2) AS k', [p.tenantId, r.primary_subject])).rows[0]?.k == null)
          return 'SUBJECT_UNRESOLVED';
        if (cost) {
          const held = await c.query(`SELECT 1 FROM budget_reservations WHERE action_id = $1 AND status = 'reserved'`, [r.id]);
          if (!held.rowCount) return 'BUDGET_EXCEEDED';
        }
        // single use, unexpired, and bound to exactly this action as it is now
        const used = await c.query(
          `UPDATE approvals SET status = 'consumed', consumed_at = now()
            WHERE id = $1 AND action_id = $2 AND status = 'approved' AND binding_hash = $3 AND expires_at > now()`,
          [r.approval_id, r.id, hash],
        );
        if (used.rowCount !== 1) return 'APPROVAL_STALE';
        await appendEvent(c, p.tenantId, r.id, 'approval.consumed', { approval: r.approval_id });
        await c.query('UPDATE actions SET facts_ciphertext = $2 WHERE id = $1', [r.id, seal(dek, Buffer.from(jcs(facts.attrs as JsonValue), 'utf8'), `facts:${r.id}`)]);
        const u = await c.query(`UPDATE actions SET state = 'dispatched', dispatched_at = now() WHERE id = $1 AND state = 'authorized'`, [r.id]);
        if (u.rowCount !== 1) throw new Error('claim failed');
        await appendEvent(c, p.tenantId, r.id, 'action.intent', {
          idempotency_key: r.id, tool: tool.gatewayName, tool_version: tool.version, server: tool.serverId, approval: r.approval_id,
        });
        deadline.check();
        return 'ok' as const;
      });
      if (claimed === 'GONE') return { kind: 'denied', code: 'APPROVAL_STALE', actionId: r.id };
      // Fenced after a restore: leave the action as it is; restore reconciliation decides what happened.
      if (claimed === 'FENCED') return { kind: 'denied', code: 'WRITES_FENCED', actionId: r.id };
      if (claimed !== 'ok') return fail(claimed);

      const authorized: Authorized = {
        kind: 'authorized', actionId: r.id, tool, args: contract.toUpstream ? contract.toUpstream(args, facts) : args,
        endpoint: target.endpoint, credential: target.credential,
        upstreamName: contract.upstreamName, resultKey: dek,
      };
      return dispatch(deps, p, authorized);
    } catch {
      // Anything unexpected before the claim committed: nothing was sent. Leave it for the next tick or expiry.
      return { kind: 'denied', code: 'DECISION_ERROR', actionId: r.id };
    }
  }

  /** A re-check failed: the approved action is denied, its approval voided, its budget released. */
  private async deny(r: ApprovedRow, code: Code): Promise<CallOutcome> {
    await tx(this.deps.pool, async (c) => {
      const a = await c.query(`SELECT 1 FROM actions WHERE id = $1 AND state = 'authorized' FOR UPDATE`, [r.id]);
      if (!a.rowCount) return;
      await c.query('SELECT release_reservations($1)', [r.id]);
      await c.query(`UPDATE approvals SET status = 'invalidated' WHERE action_id = $1 AND status IN ('pending','approved')`, [r.id]);
      await c.query(`UPDATE actions SET state = 'denied', deny_code = $2 WHERE id = $1`, [r.id, code]);
      await appendEvent(c, r.tenant_id, r.id, 'action.denied', { code, at: 'pre_dispatch_recheck', agent: r.agent_id, task: r.task_id });
    });
    return { kind: 'denied', code, actionId: r.id };
  }
}

// ------------------------------------------------------------------ agent-facing gateway tools

/** In-process token bucket per (tenant, agent). Per gateway process: N processes allow N times the rate. */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();
  constructor(private readonly perSecond: number, private readonly burst: number) {}
  take(key: string): boolean {
    const now = Date.now();
    const b = this.buckets.get(key) ?? { tokens: this.burst, at: now };
    b.tokens = Math.min(this.burst, b.tokens + ((now - b.at) / 1000) * this.perSecond);
    b.at = now;
    if (b.tokens < 1) {
      this.buckets.set(key, b);
      return false;
    }
    b.tokens -= 1;
    this.buckets.set(key, b);
    return true;
  }
}

const ACTION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type StatusResult =
  | { found: false }
  | { found: true; action_id: string; tool: string; state: string; code: string | null; approval: string | null; expires_at: string | null; result: unknown };

/**
 * airlock_action_status: read-only, limited to the caller's own tenant, agent and task. An id from
 * anywhere else looks exactly like an id that does not exist.
 */
export async function actionStatus(deps: PipelineDeps, p: Principal, rawId: unknown): Promise<StatusResult> {
  if (typeof rawId !== 'string' || !ACTION_ID.test(rawId)) return { found: false };
  const r = (
    await deps.pool.query<{ id: string; state: string; deny_code: string | null; gateway_name: string; result_ciphertext: Buffer | null;
                            primary_subject: string | null; approval_status: string | null; expires_at: Date | null }>(
      `SELECT a.id, a.state, a.deny_code, t.gateway_name, a.result_ciphertext, a.primary_subject,
              ap.status AS approval_status, ap.expires_at
         FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id
         LEFT JOIN LATERAL (SELECT status, expires_at FROM approvals WHERE action_id = a.id ORDER BY requested_at DESC LIMIT 1) ap ON true
        WHERE a.id = $1 AND a.tenant_id = $2 AND a.agent_id = $3 AND a.task_id = $4`,
      [rawId, p.tenantId, p.agentId, p.taskId],
    )
  ).rows[0];
  if (!r) return { found: false };
  let result: unknown = null;
  if (r.state === 'succeeded' && r.result_ciphertext && r.primary_subject) {
    const w = (await deps.pool.query<{ wrapped_dek: Buffer | null }>(
      `SELECT wrapped_dek FROM subjects WHERE tenant_id = $1 AND pseudonym = $2 AND status = 'active'`, [p.tenantId, r.primary_subject])).rows[0]?.wrapped_dek;
    if (w) {
      try {
        result = JSON.parse(open(await deps.keys.unwrap(w), r.result_ciphertext, `result:${r.id}`).toString('utf8'));
      } catch {
        result = null;
      }
    }
  }
  return {
    found: true, action_id: r.id, tool: r.gateway_name, state: r.state, code: r.deny_code, approval: r.approval_status,
    expires_at: r.expires_at?.toISOString() ?? null, result,
  };
}

/**
 * airlock_request_repeat: the only way to repeat a write that succeeded. Arguments come from the stored
 * original, never from the agent. The repeat is a new action at the next generation and always needs a
 * human (floor `repeat`).
 */
export async function requestRepeat(deps: PipelineDeps, p: Principal, rawId: unknown): Promise<CallOutcome> {
  if (typeof rawId !== 'string' || !ACTION_ID.test(rawId)) return { kind: 'denied', code: 'ACTION_NOT_FOUND' };
  const r = (
    await deps.pool.query<{ id: string; state: string; risk: string; gateway_name: string; args_ciphertext: Buffer | null; primary_subject: string | null }>(
      `SELECT a.id, a.state, a.risk, t.gateway_name, a.args_ciphertext, a.primary_subject
         FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id
        WHERE a.id = $1 AND a.tenant_id = $2 AND a.agent_id = $3 AND a.task_id = $4`,
      [rawId, p.tenantId, p.agentId, p.taskId],
    )
  ).rows[0];
  if (!r || r.risk === 'read' || !r.args_ciphertext || !r.primary_subject) return { kind: 'denied', code: 'ACTION_NOT_FOUND' };
  if (r.state !== 'succeeded') return { kind: 'denied', code: 'ACTION_UNRESOLVED' };
  const w = (await deps.pool.query<{ wrapped_dek: Buffer | null }>(
    `SELECT wrapped_dek FROM subjects WHERE tenant_id = $1 AND pseudonym = $2 AND status = 'active'`, [p.tenantId, r.primary_subject])).rows[0]?.wrapped_dek;
  if (!w) return { kind: 'denied', code: 'SUBJECT_UNRESOLVED' };
  const args = JSON.parse(open(await deps.keys.unwrap(w), r.args_ciphertext, `action:${r.id}`).toString('utf8')) as unknown;
  return handleToolCall(deps, p, r.gateway_name, args, { repeatOf: r.id });
}
