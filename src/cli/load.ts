/**
 * Load test against a running stack (docker compose). N concurrent agents, each with its own task and token
 * from a real exchange, each keeping one MCP client. Mix: reads, 1-cent refunds on fresh payments, and
 * ticket updates on the agent's own tickets. Reports client-side latency and the gateway's own measure of
 * added latency (downstream waits excluded) from /metrics.
 *
 * Usage: load [agents=20] [seconds=30]
 */
import { randomUUID } from 'node:crypto';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { devExchange } from './devlib.js';

const agents = Number(process.argv[2] ?? 20);
const seconds = Number(process.argv[3] ?? 30);
const url = process.env['AIRLOCK_URL'] ?? 'http://127.0.0.1:8080/mcp';
const metricsUrl = process.env['AIRLOCK_METRICS_URL'] ?? 'http://127.0.0.1:9464/metrics';
const run = randomUUID().slice(0, 6);
const payOffset = Math.floor(Math.random() * 9000);

type Sample = { tool: string; ms: number; outcome: string };
const samples: Sample[] = [];
let payCounter = 0;
let calls = 0;

async function agent(i: number) {
  const token = await devExchange('a', 'support_lead', `load-${run}-${i}`);
  const client = new Client({ name: `load-${i}`, version: '1' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  const end = Date.now() + seconds * 1000;
  let n = 0;
  while (Date.now() < end) {
    const r = Math.random();
    let tool: string;
    let args: Record<string, unknown>;
    if (r < 0.7) [tool, args] = ['ticket_get', { ticket_id: '1' }];
    else if (r < 0.9) [tool, args] = ['refund_create', { payment_id: `pay_l${(payOffset + payCounter++) % 10_000}`, amount_minor: 1, currency: 'USD', reason: 'requested_by_customer' }];
    else [tool, args] = ['ticket_update', { ticket_id: String(1000 + i * 100 + (n % 100)), priority: n % 2 ? 'high' : 'low' }];
    n++;
    // Like a well-behaved agent: a `busy` result is retried after retry_after_ms (up to 5 times).
    // Each attempt is a sample; `calls` below counts end-to-end calls.
    for (let attempt = 0; ; attempt++) {
      const t0 = performance.now();
      let outcome = 'error';
      let retryAfter = 0;
      try {
        const res = (await client.callTool({ name: tool, arguments: args })) as { isError?: boolean; structuredContent?: Record<string, unknown> };
        const s = res.structuredContent ?? {};
        outcome = res.isError ? `${s['decision']}:${s['code']}` : String(s['decision'] ?? 'ok');
        if (s['decision'] === 'busy') retryAfter = Number(s['retry_after_ms'] ?? 250);
      } catch {
        outcome = 'transport_error';
      }
      samples.push({ tool, ms: performance.now() - t0, outcome });
      if (!retryAfter || attempt >= 5 || Date.now() >= end) break;
      await new Promise((r) => setTimeout(r, retryAfter));
    }
    calls++;
  }
  await client.close();
}

const pct = (xs: number[], p: number) => {
  if (!xs.length) return NaN;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]!;
};

const started = Date.now();
await Promise.all(Array.from({ length: agents }, (_, i) => agent(i)));
const elapsed = (Date.now() - started) / 1000;

const byTool: Record<string, { n: number; client_p50_ms: number; client_p99_ms: number; outcomes: Record<string, number> }> = {};
for (const tool of new Set(samples.map((s) => s.tool))) {
  const ss = samples.filter((s) => s.tool === tool);
  const outcomes: Record<string, number> = {};
  for (const s of ss) outcomes[s.outcome] = (outcomes[s.outcome] ?? 0) + 1;
  byTool[tool] = { n: ss.length, client_p50_ms: +pct(ss.map((s) => s.ms), 50).toFixed(2), client_p99_ms: +pct(ss.map((s) => s.ms), 99).toFixed(2), outcomes };
}

// the gateway's own measure: time inside the gateway minus downstream waits, over its recent window
const text = await (await fetch(metricsUrl)).text();
const server: Record<string, Record<string, number>> = {};
// ledger_lock_wait: per call, time waiting for the tenant's ledger head; budget: per write with a cost,
// time in the reserve and commit statements (waits on shared budget rows).
for (const m of text.matchAll(/^airlock_(added_latency|downstream|ledger_lock_wait|budget)_seconds_window_quantile\{tool="([^"]+)",quantile="([0-9.]+)"\} ([0-9.eE+-]+)$/gm)) {
  const k = `${m[1]}:${m[2]}`;
  server[k] = { ...server[k], [`p${Number(m[3]) * 100}_ms`]: +(Number(m[4]) * 1000).toFixed(2) };
}
console.log(JSON.stringify({
  agents, seconds, elapsed_s: +elapsed.toFixed(1), calls, attempts: samples.length,
  calls_per_s: +(calls / elapsed).toFixed(1), by_tool: byTool, gateway_measured: server,
}, null, 2));
