/**
 * Seeds a development tenant pair and registers ticket_get from the mock's live definition, as a
 * reviewer would. Uses the owner role. Idempotent: safe to run on every `docker compose up`.
 */
import { McpUpstreamConnector } from '../connector.js';
import { contractJsonSchema, getContract } from '../contracts.js';
import { createPool } from '../db.js';
import { hashUpstreamDefinition, registerTool } from '../registry.js';
import { EnvSecretProvider } from '../secrets.js';

const ownerUrl = process.env['AIRLOCK_OWNER_DATABASE_URL'];
const mockUrl = process.env['MOCK_TICKETING_URL'];
if (!ownerUrl || !mockUrl) {
  console.error('AIRLOCK_OWNER_DATABASE_URL and MOCK_TICKETING_URL are required');
  process.exit(2);
}
const pool = createPool({ url: ownerUrl, statementTimeoutMs: 10_000 });

for (const [tenant, n] of [['t-a', 'a'], ['t-b', 'b']] as const) {
  await pool.query(`INSERT INTO tenants(id, status) VALUES ($1,'active') ON CONFLICT DO NOTHING`, [tenant]);
  await pool.query(
    `INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by)
     VALUES ($1,$2,'dev@local','active','{}','{}','seed') ON CONFLICT DO NOTHING`,
    [tenant, `agent-${n}`],
  );
  await pool.query(
    `INSERT INTO tasks(tenant_id, id, agent_id, initiator_id, initiator_kind, status)
     VALUES ($1,$2,$3,$4,'idp_user','open') ON CONFLICT DO NOTHING`,
    [tenant, `task-${n}`, `agent-${n}`, `init-${n}`],
  );
  await pool.query(
    `INSERT INTO grants(tenant_id, id, agent_id, task_id, initiator_id, allowed_tools, resource_scope, limits, inputs, expires_at)
     VALUES ($1,$2,$3,$4,$5,ARRAY['ticket_get'],'{}','{}','{}', now() + interval '30 days')
     ON CONFLICT (tenant_id, id) DO UPDATE SET expires_at = EXCLUDED.expires_at`,
    [tenant, `grant-${n}`, `agent-${n}`, `task-${n}`, `init-${n}`],
  );
}
await pool.query(
  `INSERT INTO tool_servers(id, kind, endpoint, credential_ref) VALUES ('ticketing','mcp',$1,'srv-ticketing')
   ON CONFLICT (id) DO UPDATE SET endpoint = EXCLUDED.endpoint`,
  [mockUrl],
);
await pool.query(
  `INSERT INTO downstream_accounts(tenant_id, server_id, account_ref, credential_ref) VALUES
     ('t-a','ticketing','acct-a','cred-a'), ('t-b','ticketing','acct-b','cred-b') ON CONFLICT DO NOTHING`,
);

const existing = await pool.query(`SELECT 1 FROM tool_definitions WHERE gateway_name = 'ticket_get'`);
if (!existing.rowCount) {
  const secrets = new EnvSecretProvider();
  const tools = await new McpUpstreamConnector().listTools(
    { endpoint: mockUrl, credential: await secrets.get('srv-ticketing') },
    5000,
  );
  const live = tools.find((t) => t.name === 'ticket_get');
  if (!live) throw new Error('mock does not offer ticket_get');
  const contract = getContract('ticket_get.v1')!;
  await registerTool(pool, {
    serverId: 'ticketing',
    name: 'ticket_get',
    gatewayName: 'ticket_get',
    inputSchema: contractJsonSchema(contract),
    description: live.description ?? '',
    upstreamHash: hashUpstreamDefinition(live),
    contractId: contract.id,
    risk: 'read',
    category: 'ticket',
    acceptedBy: 'dev-seed',
  });
}
await pool.end();
console.log('seeded');
