import { TokenVerifier } from './authn.js';
import { loadConfig } from './config.js';
import { McpUpstreamConnector } from './connector.js';
import { createPool } from './db.js';
import { createGatewayServer } from './http.js';
import { createGatewayHandler } from './mcp.js';
import { LocalKeyService } from './crypto.js';
import { CedarPolicyEngine } from './policy.js';
import { Registry } from './registry.js';
import { EnvSecretProvider } from './secrets.js';

const cfg = await loadConfig();
const pool = createPool({ url: cfg.databaseUrl, max: 20 });
const connector = new McpUpstreamConnector();
const secrets = new EnvSecretProvider();
const registry = new Registry(pool, connector, secrets);

// Structured log lines. Never tokens, arguments, results or error messages (they can quote data).
const log = (event: string, fields: Record<string, unknown>) =>
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...fields })}\n`);

const handler = createGatewayHandler({
  pool,
  registry,
  policy: new CedarPolicyEngine(pool),
  connector,
  secrets,
  keys: new LocalKeyService(cfg.localWrapKey),
  pseudonymMaster: cfg.pseudonymMaster,
  config: cfg.pipeline,
  log: (step, info) => log('pipeline_error', { step, name: info.name, code: info.code }),
});

const server = createGatewayServer({
  handler,
  verifier: new TokenVerifier({ issuer: cfg.tokenIssuer, audience: cfg.tokenAudience, key: cfg.tokenPublicKey }),
  pool,
  onAuthFailure: (reason) => log('auth_failure', { reason }),
});

server.listen(cfg.port, () => log('listening', { port: cfg.port, env: cfg.env }));

const stop = () => {
  log('stopping', {});
  server.close(() => void pool.end().then(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
