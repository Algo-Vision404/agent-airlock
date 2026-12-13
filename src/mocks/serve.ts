import { createServer, type IncomingMessage, type Server } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, McpServer, type AuthInfo } from '@modelcontextprotocol/server';

export interface Faults {
  /** Delay before every tool response. */
  latencyMs: number;
  /** Do the work, then wait this long before answering (timeout after success). 0 disables. */
  hangAfterSuccessMs: number;
  /** Serve this many tool calls normally before the hang applies. */
  hangSkipCalls: number;
  /** Ignore account scoping. */
  permissive: boolean;
  /** Reply 500 to every request. */
  failAll: boolean;
  /** Deliver every write twice (as a retrying network or client would). */
  duplicateDelivery: boolean;
  /** Apply part of a multi-field write, then fail (ticketing). */
  partialFailure: boolean;
}

export interface RecordedRequest {
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

export interface MockBase {
  url: string;
  apiKeys: Map<string, string>;
  faults: Faults;
  requests: RecordedRequest[];
  toolCallsServed(): number;
  close(): Promise<void>;
}

export interface ToolCtx {
  /** The account the caller's API key belongs to. */
  account: string;
  /** Idempotency key the gateway sent in _meta, if any. */
  idempotencyKey: string | undefined;
  faults: Faults;
  /** Call after doing the work: applies latency and timeout-after-success faults. */
  settle(): Promise<void>;
}

export type Register = (server: McpServer, ctx: () => ToolCtx) => void;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Serves an MCP server (spec 2026-07-28, stateless) behind API-key auth, with request recording and
 * fault injection. `register` adds the tools; it is called once per request with that request's context.
 */
export async function serveMock(name: string, register: Register, opts: { port?: number; host?: string } = {}): Promise<MockBase> {
  const apiKeys = new Map<string, string>();
  const faults: Faults = { latencyMs: 0, hangAfterSuccessMs: 0, hangSkipCalls: 0, permissive: false, failAll: false, duplicateDelivery: false, partialFailure: false };
  const requests: RecordedRequest[] = [];
  let toolCalls = 0;

  const handler = createMcpHandler(
    (rc) => {
      const server = new McpServer({ name, version: '1.0.0' });
      const account = rc.authInfo?.clientId ?? '';
      const idem = (rc.authInfo?.extra?.['idempotencyKey'] as string | undefined) ?? undefined;
      register(server, () => {
        const n = ++toolCalls;
        return {
          account,
          idempotencyKey: idem,
          faults,
          async settle() {
            if (faults.latencyMs) await sleep(faults.latencyMs);
            if (faults.hangAfterSuccessMs && n > faults.hangSkipCalls) await sleep(faults.hangAfterSuccessMs);
          },
        };
      });
      return server;
    },
    { legacy: 'reject', responseMode: 'json' },
  );
  const node = toNodeHandler(handler);

  const http: Server = createServer((req: IncomingMessage & { auth?: AuthInfo }, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      let body: unknown = undefined;
      try {
        body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined;
      } catch {
        /* the handler rejects it */
      }
      requests.push({ headers: { ...req.headers }, body });
      if (faults.failAll) return void res.writeHead(500).end('injected failure');
      const auth = req.headers['authorization'];
      const key = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
      const account = key ? apiKeys.get(key) : undefined;
      if (!account) return void res.writeHead(401).end('unauthorized');
      const meta = (body as { params?: { _meta?: Record<string, unknown> } } | undefined)?.params?._meta;
      const idem = typeof meta?.['airlock/idempotency-key'] === 'string' ? (meta['airlock/idempotency-key'] as string) : undefined;
      req.auth = { token: 'redacted', clientId: account, scopes: [], extra: { idempotencyKey: idem } };
      void node(req, res, body);
    });
  });
  const host = opts.host ?? '127.0.0.1';
  await new Promise<void>((resolve) => http.listen(opts.port ?? 0, host, resolve));
  const addr = http.address();
  if (!addr || typeof addr === 'string') throw new Error('no address');
  return {
    url: `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${addr.port}/mcp`,
    apiKeys,
    faults,
    requests,
    toolCallsServed: () => toolCalls,
    close: () =>
      new Promise<void>((resolve) => {
        http.closeAllConnections();
        http.close(() => resolve());
        void handler.close();
      }),
  };
}
