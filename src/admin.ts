/**
 * Control-plane operations. Run as the owner role on behalf of an identified human (`by`). Every change
 * is a ledger event in the same transaction, so authority cannot be widened off the record.
 */
import { tx, type Pool } from './db.js';
import { appendEvent } from './ledger.js';
import { checkPolicySet } from './policy.js';

export class AdminError extends Error {}

export async function activatePolicy(owner: Pool, tenantId: string, text: string, by: string): Promise<string> {
  const check = checkPolicySet(text);
  if (!check.ok) throw new AdminError(`policy rejected: ${check.problems.join('; ')}`);
  await tx(owner, async (c) => {
    await c.query('SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE', [tenantId]);
    await c.query('UPDATE policy_sets SET active = false WHERE tenant_id = $1 AND active', [tenantId]);
    await c.query(
      `INSERT INTO policy_sets(tenant_id, version, cedar_policies, created_by, active) VALUES ($1,$2,$3,$4,true)
       ON CONFLICT (tenant_id, version) DO UPDATE SET active = true`,
      [tenantId, check.version, text, by],
    );
    await appendEvent(c, tenantId, null, 'policy.activated', { version: check.version, by });
  });
  return check.version;
}

/** Kill switch. Also sweeps pending and authorized-but-undispatched actions to denied, releasing budget. */
export async function setAgentStatus(
  owner: Pool,
  tenantId: string,
  agentId: string,
  status: 'active' | 'suspended' | 'killed',
  by: string,
): Promise<number> {
  return tx(owner, async (c) => {
    const r = await c.query<{ n: number }>('SELECT set_agent_status($1,$2,$3,$4) AS n', [tenantId, agentId, status, by]);
    return r.rows[0]!.n;
  });
}

export async function setTenantStatus(owner: Pool, tenantId: string, status: 'active' | 'halted', by: string): Promise<number> {
  return tx(owner, async (c) => {
    const r = await c.query<{ n: number }>('SELECT set_tenant_status($1,$2,$3) AS n', [tenantId, status, by]);
    return r.rows[0]!.n;
  });
}

/**
 * Shadow mode (ADR-0012): writes are evaluated and recorded, never dispatched. Refused when the gateway
 * environment is production.
 */
export async function setTenantMode(
  owner: Pool,
  tenantId: string,
  mode: 'enforce' | 'shadow',
  by: string,
  env: 'development' | 'test' | 'production',
): Promise<void> {
  if (mode === 'shadow' && env === 'production') throw new AdminError('shadow mode is not available in production');
  await tx(owner, async (c) => {
    const r = await c.query('UPDATE tenants SET mode = $2 WHERE id = $1', [tenantId, mode]);
    if (!r.rowCount) throw new AdminError('unknown tenant');
    await appendEvent(c, tenantId, null, 'tenant.mode_changed', { mode, by });
  });
}

export interface BudgetSpec {
  id: string;
  scopeType: 'tenant' | 'agent' | 'grant';
  scopeId: string;
  currency: string;
  limitMinor: number;
  periodStart: Date;
  periodEnd: Date;
}

export async function createBudgetAccount(owner: Pool, tenantId: string, b: BudgetSpec, by: string): Promise<void> {
  if (!/^[A-Z]{3}$/.test(b.currency) || !Number.isSafeInteger(b.limitMinor) || b.limitMinor < 0)
    throw new AdminError('invalid budget');
  await tx(owner, async (c) => {
    await c.query(
      `INSERT INTO budget_accounts(tenant_id, id, scope_type, scope_id, currency, period_start, period_end, limit_minor)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [tenantId, b.id, b.scopeType, b.scopeId, b.currency, b.periodStart, b.periodEnd, b.limitMinor],
    );
    await appendEvent(c, tenantId, null, 'budget.created', {
      account: b.id,
      scope: `${b.scopeType}:${b.scopeId}`,
      currency: b.currency,
      limit_minor: b.limitMinor,
      period_start: b.periodStart.toISOString(),
      period_end: b.periodEnd.toISOString(),
      by,
    });
  });
}
