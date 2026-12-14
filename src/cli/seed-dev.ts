/**
 * Seeds two development tenants: tools registered from the mocks' live definitions (as a reviewer
 * would), a Cedar policy, budgets, and a host, IdP and agent workload for token exchange. Uses the
 * owner role. Idempotent: safe to run on every `docker compose up`.
 */
import { activatePolicy, createBudgetAccount } from '../admin.js';
import { McpUpstreamConnector } from '../connector.js';
import { contractJsonSchema, getContract } from '../contracts.js';
import { createPool } from '../db.js';
import { hashUpstreamDefinition, registerTool, type RegisterToolSpec } from '../registry.js';
import { EnvSecretProvider } from '../secrets.js';
import { OUTBOX_TOOL } from '../recovery.js';

function need(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`${name} is required`);
    process.exit(2);
  }
  return v;
}
const pool = createPool({ url: need('AIRLOCK_OWNER_DATABASE_URL'), statementTimeoutMs: 10_000 });
const ticketingUrl = need('MOCK_TICKETING_URL');
const billingUrl = need('MOCK_BILLING_URL');
const TOOLS = ['ticket_get', 'payment_get', 'refund_create', 'ticket_update', 'email_send'];

export const DEV_POLICY = `
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"ticket_get");
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"payment_get");
permit (principal, action == Airlock::Action::"invoke", resource == Airlock::Tool::"refund_create")
  when { context.args has currency && context.args.currency == "USD" };
permit (principal, action == Airlock::Action::"invoke_unattended", resource == Airlock::Tool::"refund_create")
  when { context.args has amount_minor && context.args.amount_minor <= 2000 };
forbid (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"refund_create")
  when { context.args has reason && context.args.reason == "fraudulent" };
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"ticket_update");
permit (principal, action in Airlock::Action::"any_invoke", resource == Airlock::Tool::"email_send");
`;

for (const n of ['a', 'b'] as const) {
  const tenant = `t-${n}`;
  await pool.query(`INSERT INTO tenants(id, status) VALUES ($1,'active') ON CONFLICT DO NOTHING`, [tenant]);
  await pool.query(
    `INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by)
     VALUES ($1,$2,'dev@local','active',$3,$4,'seed')
     ON CONFLICT (tenant_id, id) DO UPDATE SET ceiling = EXCLUDED.ceiling, workload_identity = EXCLUDED.workload_identity`,
    [tenant, `agent-${n}`, { tools: TOOLS, limits: { money_per_call_minor: 5000 } }, { kind: 'jwk', jwk: JSON.parse(need('AIRLOCK_DEV_AGENT_PUBLIC_JWK')) }],
  );
  // A static task for `pnpm dev:token`, which skips the exchange.
  await pool.query(
    `INSERT INTO tasks(tenant_id, id, agent_id, initiator_id, initiator_kind, status) VALUES ($1,$2,$3,$4,'idp_user','open') ON CONFLICT DO NOTHING`,
    [tenant, `task-${n}`, `agent-${n}`, `init-${n}`],
  );
  await pool.query(
    `INSERT INTO grants(tenant_id, id, agent_id, task_id, initiator_id, allowed_tools, resource_scope, limits, inputs, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,'{}','{"money_per_call_minor":5000}','{}', now() + interval '30 days')
     ON CONFLICT (tenant_id, id) DO UPDATE SET expires_at = EXCLUDED.expires_at, allowed_tools = EXCLUDED.allowed_tools, limits = EXCLUDED.limits`,
    [tenant, `grant-${n}`, `agent-${n}`, `task-${n}`, `init-${n}`, TOOLS],
  );
  await pool.query(
    `INSERT INTO hosts(tenant_id, id, public_jwk, allowed_agents, allowed_templates, status) VALUES ($1,'dev-host',$2,$3,ARRAY['support'],'active')
     ON CONFLICT (tenant_id, id) DO UPDATE SET public_jwk = EXCLUDED.public_jwk`,
    [tenant, JSON.parse(need('AIRLOCK_DEV_HOST_PUBLIC_JWK')), [`agent-${n}`]],
  );
  await pool.query(
    `INSERT INTO identity_providers(tenant_id, issuer, audience, jwks) VALUES ($1,'https://idp.airlock.local','airlock-sts',$2)
     ON CONFLICT (tenant_id, issuer) DO UPDATE SET jwks = EXCLUDED.jwks`,
    [tenant, { keys: [{ ...JSON.parse(need('AIRLOCK_DEV_IDP_PUBLIC_JWK')), kid: 'dev-idp', alg: 'EdDSA' }] }],
  );
  await pool.query(
    `INSERT INTO grant_templates(tenant_id, id, version, allowed_tools, limits, max_ttl_seconds, initiator_rights)
     VALUES ($1,'support',1,$2,'{"money_per_call_minor":5000}',3600,$3) ON CONFLICT DO NOTHING`,
    [tenant, TOOLS, { support_agent: { tools: ['ticket_get', 'payment_get'], limits: {} }, support_lead: { tools: TOOLS, limits: { money_per_call_minor: 3000 } } }],
  );
}
for (const tenant of ['t-a', 't-b']) {
  await pool.query(
    `INSERT INTO approver_idps(tenant_id, issuer, audience, operator_audience, jwks) VALUES ($1,'https://login.airlock.local','airlock-approvals','airlock-operator',$2)
     ON CONFLICT (tenant_id, issuer) DO UPDATE SET jwks = EXCLUDED.jwks, operator_audience = EXCLUDED.operator_audience`,
    [tenant, { keys: [{ ...JSON.parse(need('AIRLOCK_DEV_APPROVER_IDP_PUBLIC_JWK')), kid: 'dev-approver-idp', alg: 'EdDSA' }] }],
  );
  await pool.query(
    `INSERT INTO approvers(tenant_id, id, idp_issuer, idp_subject, roles, status)
     VALUES ($1,'dev-approver','https://login.airlock.local','approver@local',ARRAY['refund_approver'],'active'),
            ($1,'dev-operator','https://login.airlock.local','operator@local',ARRAY['operator'],'active') ON CONFLICT DO NOTHING`,
    [tenant],
  );
}
// Platform operators (restore reconciliation is deployment-wide) live in the _system tenant.
await pool.query(
  `INSERT INTO approver_idps(tenant_id, issuer, audience, operator_audience, jwks) VALUES ('_system','https://login.airlock.local','airlock-approvals','airlock-operator',$1)
   ON CONFLICT (tenant_id, issuer) DO UPDATE SET jwks = EXCLUDED.jwks, operator_audience = EXCLUDED.operator_audience`,
  [{ keys: [{ ...JSON.parse(need('AIRLOCK_DEV_APPROVER_IDP_PUBLIC_JWK')), kid: 'dev-approver-idp', alg: 'EdDSA' }] }],
);
await pool.query(
  `INSERT INTO approvers(tenant_id, id, idp_issuer, idp_subject, roles, status)
   VALUES ('_system','dev-root','https://login.airlock.local','root@local',ARRAY['operator'],'active') ON CONFLICT DO NOTHING`,
);
await pool.query(
  `INSERT INTO tool_servers(id, kind, endpoint, credential_ref) VALUES ('ticketing','mcp',$1,'srv-ticketing'), ('billing','mcp',$2,'srv-billing'),
     ('outbox','native','native:outbox','outbox')
   ON CONFLICT (id) DO UPDATE SET endpoint = EXCLUDED.endpoint`,
  [ticketingUrl, billingUrl],
);
await pool.query(
  `INSERT INTO downstream_accounts(tenant_id, server_id, account_ref, credential_ref) VALUES
     ('t-a','ticketing','acct-a','cred-a'), ('t-b','ticketing','acct-b','cred-b'),
     ('t-a','billing','acct-a','cred-a'), ('t-b','billing','acct-b','cred-b'),
     ('t-a','outbox','outbox','outbox'), ('t-b','outbox','outbox','outbox') ON CONFLICT DO NOTHING`,
);

const secrets = new EnvSecretProvider();
const probe = new McpUpstreamConnector();
const upstream = {
  ticketing: await probe.listTools({ endpoint: ticketingUrl, credential: await secrets.get('srv-ticketing') }, 5000),
  billing: await probe.listTools({ endpoint: billingUrl, credential: await secrets.get('srv-billing') }, 5000),
};
async function reg(server: 'ticketing' | 'billing', name: string, contractId: string, extra: Partial<RegisterToolSpec>) {
  if ((await pool.query(`SELECT 1 FROM tool_definitions WHERE gateway_name = $1`, [name])).rowCount) return;
  const live = upstream[server].find((t) => t.name === name);
  if (!live) throw new Error(`mock does not offer ${name}`);
  const contract = getContract(contractId)!;
  await registerTool(pool, {
    serverId: server, name, gatewayName: name, inputSchema: contractJsonSchema(contract), description: live.description ?? '',
    upstreamHash: hashUpstreamDefinition(live), contractId, risk: 'read', category: 'other', acceptedBy: 'dev-seed', ...extra,
  });
}
await reg('ticketing', 'ticket_get', 'ticket_get.v1', { category: 'ticket' });
await reg('billing', 'payment_get', 'payment_get.v1', { category: 'money' });
await reg('billing', 'refund_create', 'refund_create.v1', {
  risk: 'irreversible', category: 'money', identityFields: ['/payment_id'], dedupeMode: 'effect',
  approvalRole: 'refund_approver',
  reconciliationSpec: { idempotency_support: 'by_key', non_execution_proof: ['explicit_rejection', 'key_lookup_after_horizon'], key_retention_seconds: 82_800, horizon_seconds: 120 },
});
await reg('ticketing', 'ticket_update', 'ticket_update.v1', {
  risk: 'compensable', category: 'ticket', identityFields: ['/ticket_id', 'keys:'], dedupeMode: 'unresolved',
  reconciliationSpec: { idempotency_support: 'read_to_verify', non_execution_proof: ['explicit_rejection', 'fenced'], horizon_seconds: 60, reports_partial: true },
  recoverySpec: {
    compensating_tool: 'ticket_update',
    arg_mapping: { ticket_id: { from: 'args:/ticket_id' }, status: { from: 'before:/status', when: 'applied:/status' }, priority: { from: 'before:/priority', when: 'applied:/priority' } },
    preconditions: [{ live: 'live:/updated_at', equals: 'result:/updated_at' }],
    window_seconds: 86_400,
    residual_effects: ['The customer may already have been notified of the change.', 'Ticket history shows both the change and its compensation.'],
  },
});
if (!(await pool.query(`SELECT 1 FROM tool_definitions WHERE gateway_name = 'email_send'`)).rowCount) {
  await registerTool(pool, {
    serverId: 'outbox', name: 'email_send', gatewayName: 'email_send', inputSchema: contractJsonSchema(getContract('email_send.v1')!),
    description: OUTBOX_TOOL.description ?? '', upstreamHash: hashUpstreamDefinition(OUTBOX_TOOL), contractId: 'email_send.v1',
    risk: 'compensable', category: 'email', acceptedBy: 'dev-seed', identityFields: ['/ticket_id', 'facts:subject'], dedupeMode: 'effect',
    reconciliationSpec: { idempotency_support: 'by_key', non_execution_proof: ['explicit_rejection'], key_retention_seconds: 10 ** 9 },
    recoverySpec: { compensating_tool: 'airlock:outbox_cancel', arg_mapping: {}, preconditions: [], window_seconds: 3600,
      residual_effects: ['None if cancelled before the hold ends. Once sent, an email cannot be recalled.'] },
    approvalRole: 'email_approver',
  });
}

for (const tenant of ['t-a', 't-b']) {
  const active = await pool.query(`SELECT 1 FROM policy_sets WHERE tenant_id = $1 AND active`, [tenant]);
  if (!active.rowCount) await activatePolicy(pool, tenant, DEV_POLICY, 'dev-seed');
  const n = tenant.slice(2);
  const budget = await pool.query(`SELECT 1 FROM budget_accounts WHERE tenant_id = $1 AND id = $2`, [tenant, `agent-${n}-usd`]);
  if (!budget.rowCount)
    await createBudgetAccount(pool, tenant, {
      id: `agent-${n}-usd`, scopeType: 'agent', scopeId: `agent-${n}`, currency: 'USD', limitMinor: 50_000,
      periodStart: new Date(Date.now() - 60_000), periodEnd: new Date(Date.now() + 30 * 86_400_000),
    }, 'dev-seed');
}
await pool.end();
console.log('seeded');
