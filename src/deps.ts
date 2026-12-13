import { McpUpstreamConnector } from './connector.js';
import { RoutingConnector } from './connectors/router.js';
import { StripeConnector } from './connectors/stripe.js';
import { ZendeskConnector } from './connectors/zendesk.js';
import type { GatewayConfig } from './config.js';
import { LocalKeyService } from './crypto.js';
import { createPool, type Pool } from './db.js';
import type { PipelineDeps } from './pipeline.js';
import { CedarPolicyEngine } from './policy.js';
import { OutboxConnector, RelayError, type MailMessage, type MailRelay } from './recovery.js';
import { Registry } from './registry.js';
import { EnvSecretProvider } from './secrets.js';
import { MeteredConnector, Metrics } from './metrics.js';

/** Shared by the gateway process and operator CLIs, so both act as the same gateway. */
export function buildDeps(cfg: GatewayConfig, log: PipelineDeps['log']): { deps: PipelineDeps; pool: Pool; metrics: Metrics } {
  const pool = createPool({ url: cfg.databaseUrl, max: 20 });
  const keys = new LocalKeyService(cfg.localWrapKey);
  const metrics = new Metrics(pool);
  const routed = new RoutingConnector(new McpUpstreamConnector(), {
    outbox: new OutboxConnector(pool, keys, Number(process.env['AIRLOCK_EMAIL_HOLD_SECONDS'] ?? 300)),
    stripe: new StripeConnector({ allowLiveKeys: process.env['AIRLOCK_STRIPE_ALLOW_LIVE'] === 'yes' && cfg.env === 'production' }),
    zendesk: new ZendeskConnector(),
  });
  const connector = new MeteredConnector(routed, metrics);
  const secrets = new EnvSecretProvider();
  const deps: PipelineDeps = {
    pool,
    registry: new Registry(pool, connector, secrets),
    policy: new CedarPolicyEngine(pool),
    connector,
    secrets,
    keys,
    pseudonymMaster: cfg.pseudonymMaster,
    config: cfg.pipeline,
    metrics,
    ...(log ? { log } : {}),
  };
  return { deps, pool, metrics };
}

/**
 * Development only: records that a message would be sent, without its content. No real email provider
 * is wired yet (open question); in production the outbox worker is not started and messages stay held.
 */
export class DevLogRelay implements MailRelay {
  readonly idempotent = true;
  async send(m: MailMessage): Promise<{ id: string }> {
    if (!m.to.includes('@')) throw new RelayError('before_send', 'bad recipient');
    process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event: 'dev_email_not_sent', message_id: m.messageId })}\n`);
    return { id: `dev-${m.messageId}` };
  }
}
