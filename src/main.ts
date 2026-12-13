import { Dispatcher } from './approvals.js';
import { TokenVerifier } from './authn.js';
import { SlackNotifier } from './slack.js';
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

// Slack is optional. Channels per tenant come from AIRLOCK_SLACK_CHANNELS, e.g. {"t-a":"C0123"}.
const slackToken = process.env['AIRLOCK_SLACK_BOT_TOKEN'];
const channels = JSON.parse(process.env['AIRLOCK_SLACK_CHANNELS'] ?? '{}') as Record<string, string>;
const deps = {
  pool,
  registry,
  policy: new CedarPolicyEngine(pool),
  connector,
  secrets,
  keys: new LocalKeyService(cfg.localWrapKey),
  pseudonymMaster: cfg.pseudonymMaster,
  config: cfg.pipeline,
  ...(slackToken
    ? { notifier: new SlackNotifier({ botToken: slackToken, channelFor: (t) => channels[t], approvalsUrl: process.env['AIRLOCK_APPROVALS_URL'] ?? '' }) }
    : {}),
  log: (step: string, info: { name: string; code?: string }) => log('pipeline_error', { step, name: info.name, code: info.code }),
};
const handler = createGatewayHandler(deps);
// Approved actions are re-checked and dispatched here.
const dispatcher = new Dispatcher(deps);
dispatcher.start(500);

const server = createGatewayServer({
  handler,
  verifier: new TokenVerifier({ issuer: cfg.tokenIssuer, audience: cfg.tokenAudience, key: cfg.tokenPublicKey }),
  pool,
  onAuthFailure: (reason) => log('auth_failure', { reason }),
});

server.listen(cfg.port, () => log('listening', { port: cfg.port, env: cfg.env }));

const stop = () => {
  log('stopping', {});
  dispatcher.stop();
  server.close(() => void pool.end().then(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
