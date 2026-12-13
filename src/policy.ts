import * as cedar from '@cedar-policy/cedar-wasm/nodejs';
import type { EntityJson } from '@cedar-policy/cedar-wasm/nodejs';
import type { Principal } from './authn.js';
import { sha256 } from './canonical.js';
import { allContracts, type CedarScalar, type FactValue, type Facts } from './contracts.js';
import type { Client, Pool } from './db.js';
import type { ToolRow } from './registry.js';

export interface PolicyInput {
  principal: Principal;
  tool: ToolRow;
  /** Only the arguments the contract exposes to Cedar. */
  args: Record<string, FactValue>;
  facts: Facts;
  eventInitiated: boolean;
}

export type Decision =
  | { effect: 'permit'; policyVersion: string }
  | { effect: 'deny'; code: 'POLICY_DENIED' | 'POLICY_ERROR' | 'POLICY_UNAVAILABLE'; policyVersion: string }
  | { effect: 'approval_required'; policyVersion: string };

export interface ActivePolicy {
  version: string;
  cedar_policies: string;
}

export interface PolicyEngine {
  evaluate(input: PolicyInput, c?: Client, preloaded?: Promise<ActivePolicy | undefined>): Promise<Decision>;
  preload?(tenant: string): Promise<ActivePolicy | undefined>;
}

// ------------------------------------------------------------------ schema, generated from contracts

function mergeTypes(pick: (c: ReturnType<typeof allContracts>[number]) => Record<string, CedarScalar>): Record<string, CedarScalar> {
  const out: Record<string, CedarScalar> = {};
  for (const c of allContracts()) {
    for (const [k, t] of Object.entries(pick(c))) {
      if (out[k] && out[k] !== t) throw new Error(`Cedar attribute ${k} has two types (${out[k]}, ${t})`);
      out[k] = t;
    }
  }
  return out;
}

function recordType(fields: Record<string, CedarScalar>): string {
  const parts = Object.entries(fields)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, t]) => `${k}?: ${t}`);
  return `{ ${parts.join(', ')} }`;
}

/**
 * The gateway owns the schema. Tenants write policies against it. Every argument and fact is optional
 * because each tool exposes a different subset; policies must test with `has` (strict validation enforces it).
 */
export function buildSchema(): string {
  const args = mergeTypes((c) => c.cedarArgs);
  const facts = mergeTypes((c) => c.facts.cedarAttrs);
  return `namespace Airlock {
  entity Tenant;
  entity Agent in [Tenant] { tenant: String };
  entity Tool { risk: String, category: String };
  type Args = ${recordType(args)};
  type Resource = { owned: Bool, kind: String, attrs: ${recordType(facts)} };
  action any_invoke;
  action invoke, invoke_unattended in [any_invoke] appliesTo {
    principal: Agent,
    resource: Tool,
    context: { args: Args, resource: Resource, initiator: String, task: String, event_initiated: Bool }
  };
}`;
}

export const SCHEMA = buildSchema();
const SCHEMA_NAME = `airlock-${sha256(SCHEMA).subarray(0, 8).toString('hex')}`;
{
  const r = cedar.preparseSchema(SCHEMA_NAME, SCHEMA);
  if (r.type !== 'success') throw new Error('gateway Cedar schema does not parse');
}

export function policyVersion(text: string): string {
  return sha256(`${SCHEMA}\u0000${text}`).toString('hex');
}

// ------------------------------------------------------------------ validation and lint (at activation)

export type PolicyCheck = { ok: true; version: string } | { ok: false; problems: string[] };

/**
 * A policy set is accepted only if it parses, validates strictly against the gateway schema with no
 * validation errors (Cedar reports those under type "success"), contains no templates, and every
 * `forbid` covers both actions: an `invoke`-only forbid would leave `invoke_unattended` permitted.
 */
export function checkPolicySet(text: string): PolicyCheck {
  const problems: string[] = [];
  const parts = cedar.policySetTextToParts(text);
  if (parts.type !== 'success') return { ok: false, problems: ['does not parse'] };
  if (parts.policy_templates.length > 0) problems.push('templates are not supported');
  if (parts.policies.length === 0) problems.push('empty policy set');
  for (const [i, p] of parts.policies.entries()) {
    const j = cedar.policyToJson(p);
    if (j.type !== 'success') {
      problems.push(`policy ${i}: cannot inspect`);
      continue;
    }
    if (j.json.effect === 'forbid') {
      const a = j.json.action as { op: string; entity?: { type: string; id: string } };
      const coversBoth = a.op === 'All' || (a.op === 'in' && a.entity?.type === 'Airlock::Action' && a.entity.id === 'any_invoke');
      if (!coversBoth) problems.push(`policy ${i}: forbid must apply to all actions or to 'action in Airlock::Action::"any_invoke"'`);
    }
  }
  const v = cedar.validate({ schema: SCHEMA, policies: { staticPolicies: text }, validationSettings: { mode: 'strict' } });
  if (v.type !== 'success') problems.push('validation failed');
  else for (const e of v.validationErrors) problems.push(`policy ${e.policyId}: ${e.error.message}`);
  return problems.length ? { ok: false, problems } : { ok: true, version: policyVersion(text) };
}

// ------------------------------------------------------------------ evaluation

export class CedarPolicyEngine implements PolicyEngine {
  private readonly prepared = new Set<string>();

  constructor(private readonly pool: Pool) {}

  /** Start reading the active policy early (in parallel with the facts read). Read fresh on every call. */
  preload(tenant: string, c?: Client): Promise<ActivePolicy | undefined> {
    return (c ?? this.pool)
      .query<ActivePolicy>('SELECT version, cedar_policies FROM policy_sets WHERE tenant_id = $1 AND active', [tenant])
      .then((r) => r.rows[0]);
  }

  async evaluate(input: PolicyInput, c?: Client, preloaded?: Promise<ActivePolicy | undefined>): Promise<Decision> {
    const tenant = input.principal.tenantId;
    const row = await (preloaded ?? this.preload(tenant, c));
    if (!row) return { effect: 'deny', code: 'POLICY_UNAVAILABLE', policyVersion: 'none' };
    const v = row.version;
    // The stored version must match the text we were given, or someone edited the row.
    if (policyVersion(row.cedar_policies) !== v) return { effect: 'deny', code: 'POLICY_ERROR', policyVersion: v };

    const id = `${tenant}:${v}`;
    if (!this.prepared.has(id)) {
      const p = cedar.preparsePolicySet(id, { staticPolicies: row.cedar_policies });
      if (p.type !== 'success') return { effect: 'deny', code: 'POLICY_ERROR', policyVersion: v };
      this.prepared.add(id);
    }

    const principal = { type: 'Airlock::Agent', id: `${tenant}/${input.principal.agentId}` };
    const resource = { type: 'Airlock::Tool', id: input.tool.gatewayName };
    const entities: EntityJson[] = [
      { uid: principal, attrs: { tenant }, parents: [{ type: 'Airlock::Tenant', id: tenant }] },
      { uid: { type: 'Airlock::Tenant', id: tenant }, attrs: {}, parents: [] },
      { uid: resource, attrs: { risk: input.tool.risk, category: input.tool.category }, parents: [] },
    ];
    const context = {
      args: input.args,
      resource: { owned: input.facts.owned, kind: input.facts.kind, attrs: input.facts.attrs },
      initiator: input.principal.initiatorId,
      task: input.principal.taskId,
      event_initiated: input.eventInitiated,
    };
    const ask = (action: string): 'allow' | 'deny' | 'error' => {
      try {
        const a = cedar.statefulIsAuthorized({
          principal,
          action: { type: 'Airlock::Action', id: action },
          resource,
          context,
          preparsedSchemaName: SCHEMA_NAME,
          validateRequest: true,
          preparsedPolicySetId: id,
          entities,
        });
        if (a.type !== 'success') return 'error';
        // Cedar skips a policy whose condition errors. A skipped forbid would fail open, so any error denies.
        if (a.response.diagnostics.errors.length > 0) return 'error';
        return a.response.decision;
      } catch {
        return 'error';
      }
    };
    const attended = ask('invoke');
    if (attended === 'error') return { effect: 'deny', code: 'POLICY_ERROR', policyVersion: v };
    if (attended === 'deny') return { effect: 'deny', code: 'POLICY_DENIED', policyVersion: v };
    const unattended = ask('invoke_unattended');
    if (unattended === 'error') return { effect: 'deny', code: 'POLICY_ERROR', policyVersion: v };
    return unattended === 'allow' ? { effect: 'permit', policyVersion: v } : { effect: 'approval_required', policyVersion: v };
  }
}
