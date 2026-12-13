import type { Principal } from './authn.js';
import type { ToolRow } from './registry.js';

export interface Facts {
  /** True only if the gateway itself verified the resource belongs to the caller's tenant. */
  resourceOwnedByTenant: boolean;
  /** Keyed pseudonym of the resource. The raw id never goes into the ledger. */
  resourcePseudonym: string;
}

export interface PolicyInput {
  principal: Principal;
  tool: ToolRow;
  facts: Facts;
}

export type Decision =
  | { effect: 'permit'; policyVersion: string }
  | { effect: 'deny'; code: DenyCode; policyVersion: string }
  | { effect: 'approval_required'; policyVersion: string };

export type DenyCode =
  | 'TOOL_NOT_PERMITTED'
  | 'RESOURCE_UNAVAILABLE'
  | 'WRITE_NOT_ENABLED'
  | 'POLICY_DENIED';

/** The seam where Cedar plugs in (Phase 2). Evaluation errors must deny. */
export interface PolicyEngine {
  evaluate(input: PolicyInput): Promise<Decision>;
}

/**
 * Phase 1 policy. Deny by default. Permit only a read tool the grant names, on a resource the
 * gateway verified belongs to the tenant. Every write is denied until Phase 2 (Cedar, budgets,
 * approvals, dedupe) exists.
 */
export class GrantOnlyPolicy implements PolicyEngine {
  static readonly VERSION = 'phase1-grant-only';

  async evaluate(input: PolicyInput): Promise<Decision> {
    const v = GrantOnlyPolicy.VERSION;
    if (!input.principal.allowedTools.includes(input.tool.gatewayName)) {
      return { effect: 'deny', code: 'TOOL_NOT_PERMITTED', policyVersion: v };
    }
    if (input.tool.risk !== 'read') return { effect: 'deny', code: 'WRITE_NOT_ENABLED', policyVersion: v };
    if (!input.facts.resourceOwnedByTenant) return { effect: 'deny', code: 'RESOURCE_UNAVAILABLE', policyVersion: v };
    return { effect: 'permit', policyVersion: v };
  }
}
