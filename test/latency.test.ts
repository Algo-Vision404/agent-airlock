import { appendFileSync } from 'node:fs';
import { afterAll, beforeAll, expect, inject, it } from 'vitest';
import { McpUpstreamConnector, type Connector } from '../src/connector.js';
import { handleToolCall } from '../src/pipeline.js';
import { createWorld, type World } from './helpers/world.js';

/**
 * Measures gateway-added latency for the read path: time inside the pipeline minus time spent waiting
 * on the downstream (facts read, tool call, drift check). Not a load test (that is Phase 5). Printed,
 * not asserted against the 50 ms target, because this machine is not the target environment.
 */
let w: World;
let downstreamMs = 0;

class TimedConnector implements Connector {
  private readonly inner = new McpUpstreamConnector();
  async listTools(...a: Parameters<Connector['listTools']>) {
    const t = performance.now();
    try {
      return await this.inner.listTools(...a);
    } finally {
      downstreamMs += performance.now() - t;
    }
  }
  async call(...a: Parameters<Connector['call']>) {
    const t = performance.now();
    try {
      return await this.inner.call(...a);
    } finally {
      downstreamMs += performance.now() - t;
    }
  }
}

beforeAll(async () => {
  w = await createWorld({
    adminUrl: inject('pgAdminUrl'),
    connector: new TimedConnector(),
    config: { driftCheckMaxAgeMs: 30_000 },
  });
});
afterAll(async () => w.close());

const pct = (xs: number[], p: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]!;
};

async function measure(n: number, tool = 'ticket_get', args: (i: number) => unknown = () => ({ ticket_id: '1' })) {
  const principal = {
    tenantId: 't-a', agentId: 'agent-a', initiatorId: 'init-a', taskId: 'task-a', grantId: 'grant-a',
    allowedTools: ['ticket_get', 'refund_create'], limits: { money_per_call_minor: 5000 }, grantExpiresAt: new Date(Date.now() + 3600_000),
  };
  const added: number[] = [];
  for (let i = 0; i < n; i++) {
    const d0 = downstreamMs;
    const t0 = performance.now();
    const r = await handleToolCall(w.deps, principal, tool, args(i));
    const total = performance.now() - t0;
    expect(r.kind).toBe('ok');
    added.push(total - (downstreamMs - d0));
  }
  return added;
}
it('reports p50 and p99 added latency for ticket_get (pipeline only, downstream time excluded)', async () => {
  await measure(30); // warm up pools, JIT, registry check
  const seq = await measure(300);
  const line = `added latency, sequential, n=300: p50=${pct(seq, 50).toFixed(2)} ms  p99=${pct(seq, 99).toFixed(2)} ms  max=${Math.max(...seq).toFixed(2)} ms`;
  console.log(line);
  if (process.env['AIRLOCK_LATENCY_OUT']) appendFileSync(process.env['AIRLOCK_LATENCY_OUT'], line + '\n');
  expect(seq.length).toBe(300);
}, 120_000);

it('reports p50 and p99 added latency for refund_create (write path: dedupe, budget, encryption)', async () => {
  for (let i = 0; i < 230; i++)
    w.billing.payments.set(`pay_lat${i}`, { id: `pay_lat${i}`, account: 'acct-a', customer_email: `lat${i}@example.com`, amount_minor: 5000, currency: 'USD', refunded_minor: 0 });
  const args = (i: number) => ({ payment_id: `pay_lat${i}`, amount_minor: 100, currency: 'USD', reason: 'requested_by_customer' });
  await measure(30, 'refund_create', args);
  const seq = await measure(200, 'refund_create', (i) => args(i + 30));
  const line = `added latency, refund_create, sequential, n=200: p50=${pct(seq, 50).toFixed(2)} ms  p99=${pct(seq, 99).toFixed(2)} ms  max=${Math.max(...seq).toFixed(2)} ms`;
  console.log(line);
  if (process.env['AIRLOCK_LATENCY_OUT']) appendFileSync(process.env['AIRLOCK_LATENCY_OUT'], line + '\n');
}, 120_000);