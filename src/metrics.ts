/**
 * Metrics in Prometheus text format (ADR-0019). Labels are low-cardinality and never carry tenant data,
 * ids or arguments: tool name, outcome kind, stable code.
 *
 * Added latency = time inside the gateway for a call minus time spent waiting on downstream calls,
 * attributed per call with AsyncLocalStorage.
 */
import { createServer, type Server } from 'node:http';
import type { Connector, ConnectorCall, ConnectorResult, ConnectorTarget, UpstreamTool } from './connector.js';
import type { Pool } from './db.js';
import { callTiming } from './timing.js';

export { callTiming } from './timing.js';

/** Wraps a connector so downstream time is charged to the current call. */
export class MeteredConnector implements Connector {
  constructor(private readonly inner: Connector, private readonly metrics?: Metrics) {}
  private async time<T>(f: () => Promise<T>, tool: string): Promise<T> {
    const t0 = performance.now();
    try {
      return await f();
    } finally {
      const ms = performance.now() - t0;
      const s = callTiming.getStore();
      if (s) s.downstreamMs += ms;
      this.metrics?.downstream.observe(ms / 1000, { tool });
    }
  }
  listTools(t: ConnectorTarget, ms: number): Promise<UpstreamTool[]> {
    return this.time(() => this.inner.listTools(t, ms), 'tools/list');
  }
  call(input: ConnectorCall): Promise<ConnectorResult> {
    return this.time(() => this.inner.call(input), input.toolName);
  }
}

type Labels = Record<string, string>;
const key = (l: Labels) => Object.entries(l).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}="${v.replace(/["\\\n]/g, '_')}"`).join(',');

export class Counter {
  private readonly v = new Map<string, number>();
  constructor(readonly name: string, readonly help: string) {}
  inc(l: Labels = {}, n = 1): void {
    const k = key(l);
    this.v.set(k, (this.v.get(k) ?? 0) + n);
  }
  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} counter`];
    for (const [k, n] of this.v) lines.push(`${this.name}${k ? `{${k}}` : ''} ${n}`);
    return lines.join('\n');
  }
}

export class Histogram {
  private readonly data = new Map<string, { counts: number[]; sum: number; n: number }>();
  /** Recent samples per label set, for exact quantiles over a sliding window. */
  private readonly window = new Map<string, { labels: Labels; samples: number[] }>();
  constructor(readonly name: string, readonly help: string, readonly buckets: number[], readonly windowSize = 5000) {}
  observe(v: number, l: Labels = {}): void {
    const k = key(l);
    const d = this.data.get(k) ?? { counts: this.buckets.map(() => 0), sum: 0, n: 0 };
    this.buckets.forEach((b, i) => {
      if (v <= b) d.counts[i]!++;
    });
    d.sum += v;
    d.n++;
    this.data.set(k, d);
    const w = this.window.get(k) ?? { labels: l, samples: [] };
    w.samples.push(v);
    if (w.samples.length > this.windowSize) w.samples.shift();
    this.window.set(k, w);
  }
  quantile(q: number, l: Labels = {}): number | undefined {
    const w = this.window.get(key(l))?.samples;
    if (!w?.length) return undefined;
    const s = [...w].sort((a, b) => a - b);
    return s[Math.min(s.length - 1, Math.ceil(q * s.length) - 1)];
  }
  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} histogram`];
    for (const [k, d] of this.data) {
      const sep = k ? `${k},` : '';
      this.buckets.forEach((b, i) => lines.push(`${this.name}_bucket{${sep}le="${b}"} ${d.counts[i]}`));
      lines.push(`${this.name}_bucket{${sep}le="+Inf"} ${d.n}`, `${this.name}_sum${k ? `{${k}}` : ''} ${d.sum}`, `${this.name}_count${k ? `{${k}}` : ''} ${d.n}`);
    }
    // exact quantiles over the recent window, as a separate gauge family
    lines.push(`# HELP ${this.name}_window_quantile Exact quantile over the last ${this.windowSize} samples`, `# TYPE ${this.name}_window_quantile gauge`);
    for (const [k, w] of this.window) {
      const sep = k ? `${k},` : '';
      for (const q of [0.5, 0.99]) lines.push(`${this.name}_window_quantile{${sep}quantile="${q}"} ${this.quantile(q, w.labels) ?? 'NaN'}`);
    }
    return lines.join('\n');
  }
}

const LAT_BUCKETS = [0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.25, 0.5, 1, 2.5, 5];

export class Metrics {
  readonly decisions = new Counter('airlock_tool_calls_total', 'Tool calls by tool, outcome kind and code');
  readonly added = new Histogram('airlock_added_latency_seconds', 'Gateway time per tool call, excluding downstream waits', LAT_BUCKETS);
  readonly downstream = new Histogram('airlock_downstream_seconds', 'Time waiting on downstream calls', LAT_BUCKETS);
  readonly ledgerLock = new Histogram('airlock_ledger_lock_wait_seconds', 'Per call: time waiting for the tenant ledger head lock', LAT_BUCKETS);
  readonly budget = new Histogram('airlock_budget_seconds', 'Per call: time in budget reserve and commit statements (waits on shared budget rows)', LAT_BUCKETS);
  readonly authFailures = new Counter('airlock_auth_failures_total', 'Rejected bearer tokens by reason');
  readonly reconciled = new Counter('airlock_reconciled_total', 'Reconciler results by result and proof');
  readonly outbox = new Counter('airlock_outbox_total', 'Outbox send results');

  constructor(private readonly gaugePool?: Pool) {}

  async render(): Promise<string> {
    const parts = [this.decisions, this.added, this.downstream, this.ledgerLock, this.budget, this.authFailures, this.reconciled, this.outbox].map((m) => m.render());
    // State gauges read from the database at scrape time. A failed read shows as NaN, not as zero.
    const names = ['unknown_actions', 'stuck_dispatched', 'needs_human', 'pending_approvals', 'oldest_unknown_seconds', 'emails_held', 'reserved_minor_total'];
    let values = new Map<string, number>();
    if (this.gaugePool) {
      try {
        const r = await this.gaugePool.query<{ name: string; value: number }>('SELECT name, value FROM ops_gauges()');
        values = new Map(r.rows.map((x) => [x.name, Number(x.value)]));
      } catch {
        values = new Map();
      }
    }
    for (const n of names) parts.push(`# TYPE airlock_${n} gauge\nairlock_${n} ${values.get(n) ?? 'NaN'}`);
    return parts.join('\n') + '\n';
  }
}

/** Separate listener for metrics. Bind it to an internal interface only; it needs no credentials. */
export function createMetricsServer(m: Metrics): Server {
  return createServer((req, res) => {
    if (req.method !== 'GET' || req.url !== '/metrics') return void res.writeHead(404).end();
    void m.render().then((body) => res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' }).end(body));
  });
}
