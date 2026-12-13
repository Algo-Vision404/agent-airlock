import { Dispatcher } from './approvals.js';
import { TokenVerifier } from './authn.js';
import { loadConfig } from './config.js';
import { buildDeps, DevLogRelay } from './deps.js';
import { createGatewayServer } from './http.js';
import { createGatewayHandler } from './mcp.js';
import { OutboxWorker, Reconciler } from './recovery.js';
import { SlackNotifier } from './slack.js';

const cfg = await loadConfig();

// Structured log lines. Never tokens, arguments, results or error messages (they can quote data).
const log = (event: string, fields: Record<string, unknown>) =>
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...fields })}\n`);

const { deps, pool } = buildDeps(cfg, (step, info) => log('pipeline_error', { step, name: info.name, code: info.code }));

// Slack is optional. Channels per tenant come from AIRLOCK_SLACK_CHANNELS, e.g. {"t-a":"C0123"}.
const slackToken = process.env['AIRLOCK_SLACK_BOT_TOKEN'];
if (slackToken) {
  const channels = JSON.parse(process.env['AIRLOCK_SLACK_CHANNELS'] ?? '{}') as Record<string, string>;
  deps.notifier = new SlackNotifier({ botToken: slackToken, channelFor: (t) => channels[t], approvalsUrl: process.env['AIRLOCK_APPROVALS_URL'] ?? '' });
}

const handler = createGatewayHandler(deps);
const dispatcher = new Dispatcher(deps); // approved actions: re-checked, then dispatched
dispatcher.start(500);
const reconciler = new Reconciler(deps, {
  // must exceed the dispatch timeout, so a slow but live call is not taken for a lost one
  stuckAfterMs: cfg.pipeline.dispatchTimeoutMs * 2 + 30_000,
  maxAttempts: 20,
  batch: 20,
});
reconciler.start(2000);
let outboxTimer: NodeJS.Timeout | undefined;
if (cfg.env === 'development') {
  const outbox = new OutboxWorker(deps, new DevLogRelay());
  const tick = async () => {
    await outbox.runOnce().catch(() => []);
    outboxTimer = setTimeout(tick, 1000);
  };
  outboxTimer = setTimeout(tick, 1000);
} else {
  log('outbox_disabled', { reason: 'no mail relay configured; emails stay held' });
}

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
  reconciler.stop();
  if (outboxTimer) clearTimeout(outboxTimer);
  server.close(() => void pool.end().then(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
