import { Dispatcher } from './approvals.js';
import { TokenVerifier } from './authn.js';
import { loadConfig } from './config.js';
import { buildDeps, DevLogRelay } from './deps.js';
import { createGatewayServer } from './http.js';
import { createGatewayHandler } from './mcp.js';
import { OutboxWorker, Reconciler } from './recovery.js';
import { SlackNotifier } from './slack.js';
import { createMetricsServer } from './metrics.js';
import { createPublicKey } from 'node:crypto';
import { FileCheckpointStore } from './checkpoints.js';
import { runFenceChecks } from './fence.js';

const cfg = await loadConfig();

// Structured log lines. Never tokens, arguments, results or error messages (they can quote data).
const log = (event: string, fields: Record<string, unknown>) =>
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...fields })}\n`);

const { deps, pool, metrics } = buildDeps(cfg, (step, info) => log('pipeline_error', { step, name: info.name, code: info.code }));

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
// reconciler loop with metrics (instead of reconciler.start, to count results)
let reconTimer: NodeJS.Timeout | undefined;
const reconTick = async () => {
  for (const r of await reconciler.runOnce().catch(() => [])) metrics.reconciled.inc({ result: r.result, proof: r.proof ?? '' });
  reconTimer = setTimeout(reconTick, 2000);
};
reconTimer = setTimeout(reconTick, 2000);
let outboxTimer: NodeJS.Timeout | undefined;
if (cfg.pipeline.emailEnabled) {
  const outbox = new OutboxWorker(deps, new DevLogRelay());
  const tick = async () => {
    for (const r of await outbox.runOnce().catch(() => [])) metrics.outbox.inc({ result: r.result });
    outboxTimer = setTimeout(tick, 1000);
  };
  outboxTimer = setTimeout(tick, 1000);
} else {
  log('email_disabled', { reason: 'no mail relay configured; email tools are not offered' });
}

const server = createGatewayServer({
  handler,
  verifier: new TokenVerifier({ issuer: cfg.tokenIssuer, audience: cfg.tokenAudience, key: cfg.tokenPublicKey }),
  pool,
  onAuthFailure: (reason) => {
    metrics.authFailures.inc({ reason });
    log('auth_failure', { reason });
  },
});

// Restore fence (ADR-0022): check before serving, then periodically. Writes are also checked against the
// cluster identity inside every write transaction; this persists that and adds the checkpoint detector.
const cpDir = process.env['AIRLOCK_CHECKPOINT_DIR'];
const cpPem = process.env['AIRLOCK_CHECKPOINT_PUBLIC_PEM'];
const checkpoints = cpDir && cpPem ? { store: new FileCheckpointStore(cpDir), publicKey: createPublicKey(cpPem.replace(/\\n/g, '\n')) } : undefined;
if (!checkpoints) log('checkpoint_fence_disabled', { reason: 'AIRLOCK_CHECKPOINT_DIR or AIRLOCK_CHECKPOINT_PUBLIC_PEM not set' });
const fenceCheck = async () => {
  const findings = await runFenceChecks(pool, 'gateway', checkpoints);
  if (findings.length) log('writes_fenced', { findings });
};
await fenceCheck().catch((e) => log('fence_check_error', { name: (e as Error).name }));
const fenceTimer = setInterval(() => void fenceCheck().catch((e) => log('fence_check_error', { name: (e as Error).name })), 30_000);
fenceTimer.unref();

server.listen(cfg.port, () => log('listening', { port: cfg.port, env: cfg.env }));
// Metrics on their own port. Not authenticated: expose it only on an internal network.
const metricsPort = Number(process.env['AIRLOCK_METRICS_PORT'] ?? 9464);
const metricsServer = createMetricsServer(metrics);
metricsServer.listen(metricsPort, () => log('metrics_listening', { port: metricsPort }));

const stop = () => {
  log('stopping', {});
  dispatcher.stop();
  if (reconTimer) clearTimeout(reconTimer);
  metricsServer.close();
  if (outboxTimer) clearTimeout(outboxTimer);
  server.close(() => void pool.end().then(() => process.exit(0)));
  setTimeout(() => process.exit(1), 10_000).unref();
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
