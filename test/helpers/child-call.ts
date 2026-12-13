/**
 * A separate gateway process for the crash test (A5). It makes one tool call through the real pipeline
 * against the test database and mocks, then is killed by the parent at a chosen moment.
 * Everything it needs comes from environment variables set by the parent.
 */
import { McpUpstreamConnector, type Connector } from '../../src/connector.js';
import { LocalKeyService } from '../../src/crypto.js';
import { createPool } from '../../src/db.js';
import { DEFAULT_CONFIG, handleToolCall } from '../../src/pipeline.js';
import { CedarPolicyEngine } from '../../src/policy.js';
import { Registry } from '../../src/registry.js';
import { StaticSecretProvider } from '../../src/secrets.js';

const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} missing`);
  return v;
};
const pool = createPool({ url: env('CHILD_DB_URL') });
const secrets = new StaticSecretProvider(JSON.parse(env('CHILD_SECRETS')));
let connector: Connector = new McpUpstreamConnector();
if (process.env['CHILD_MODE'] === 'hang_before_send') {
  const inner = connector;
  connector = {
    listTools: (t, ms) => inner.listTools(t, ms),
    call: async (input) => {
      if (input.toolName === 'refund_create') {
        process.stdout.write('intent-committed\n');
        await new Promise(() => {}); // never sends; the parent kills us here
      }
      return inner.call(input);
    },
  };
}
const deps = {
  pool,
  registry: new Registry(pool, connector, secrets),
  policy: new CedarPolicyEngine(pool),
  connector,
  secrets,
  keys: new LocalKeyService(Buffer.from(env('CHILD_KEY_MASTER'), 'hex')),
  pseudonymMaster: Buffer.from(env('CHILD_PSEUDONYM_MASTER'), 'hex'),
  config: { ...DEFAULT_CONFIG, driftCheckMaxAgeMs: 60_000, dispatchTimeoutMs: 120_000, decisionDeadlineMs: 20_000 },
};
const principal = { ...JSON.parse(env('CHILD_PRINCIPAL')), grantExpiresAt: new Date(Date.now() + 3600_000) };
process.stdout.write('ready\n');
const out = await handleToolCall(deps, principal, 'refund_create', JSON.parse(env('CHILD_ARGS')));
process.stdout.write(`done ${JSON.stringify(out)}\n`);
await pool.end();
