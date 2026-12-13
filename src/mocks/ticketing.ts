/**
 * Mock downstream ticketing server (an MCP server) with fault injection.
 * Used by tests and by `docker compose`. It is a stand-in for Zendesk-like systems.
 *
 * Authentication: `Authorization: Bearer <api key>`; each key belongs to one account. In normal mode a
 * ticket from another account is "not found", as a real multi-tenant API would behave. In `permissive`
 * mode the mock ignores account scoping, to prove the gateway enforces ownership by itself.
 */
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { createMcpHandler, McpServer, type AuthInfo } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import * as z from 'zod';

export interface MockTicket {
  id: string;
  account: string;
  subject: string;
  status: 'open' | 'pending' | 'solved';
  body: string;
}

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
}

export interface RecordedRequest {
  headers: Record<string, string | string[] | undefined>;
  body: unknown;
}

export interface MockTicketing {
  url: string;
  tickets: Map<string, MockTicket>;
  apiKeys: Map<string, string>;
  faults: Faults;
  requests: RecordedRequest[];
  /** Number of tools/call requests the tool handler has started serving. */
  toolCallsServed(): number;
  /** Description shown in tools/list. Change it to simulate a rug pull. */
  setDescription(text: string): void;
  close(): Promise<void>;
}

export async function startMockTicketing(opts: { port?: number; host?: string } = {}): Promise<MockTicketing> {
  const tickets = new Map<string, MockTicket>();
  const apiKeys = new Map<string, string>();
  const faults: Faults = { latencyMs: 0, hangAfterSuccessMs: 0, hangSkipCalls: 0, permissive: false, failAll: false };
  const requests: RecordedRequest[] = [];
  let description = 'Fetch one support ticket by id.';
  let toolCalls = 0;

  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  const handler = createMcpHandler(
    (ctx) => {
      const server = new McpServer({ name: 'mock-ticketing', version: '1.0.0' });
      const account = ctx.authInfo?.clientId;
      server.registerTool(
        'ticket_get',
        {
          description,
          inputSchema: z.object({ ticket_id: z.string() }),
          outputSchema: z.object({
            id: z.string(),
            account: z.string(),
            subject: z.string(),
            status: z.string(),
            body: z.string(),
          }),
        },
        async ({ ticket_id }) => {
          const n = ++toolCalls;
          if (faults.latencyMs) await sleep(faults.latencyMs);
          const t = tickets.get(ticket_id);
          const visible = t && (faults.permissive || t.account === account);
          if (faults.hangAfterSuccessMs && n > faults.hangSkipCalls) await sleep(faults.hangAfterSuccessMs);
          if (!visible) return { isError: true, content: [{ type: 'text', text: 'ticket not found' }] };
          return { content: [{ type: 'text', text: JSON.stringify(t) }], structuredContent: { ...t } };
        },
      );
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
        /* leave undefined; the handler will reject */
      }
      requests.push({ headers: { ...req.headers }, body });
      if (faults.failAll) {
        res.writeHead(500).end('injected failure');
        return;
      }
      const auth = req.headers['authorization'];
      const key = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
      const account = key ? apiKeys.get(key) : undefined;
      if (!account) {
        res.writeHead(401).end('unauthorized');
        return;
      }
      req.auth = { token: 'redacted', clientId: account, scopes: [] };
      void node(req, res, body);
    });
  });
  const host = opts.host ?? '127.0.0.1';
  await new Promise<void>((resolve) => http.listen(opts.port ?? 0, host, resolve));
  const addr = http.address();
  if (!addr || typeof addr === 'string') throw new Error('no address');

  return {
    url: `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${addr.port}/mcp`,
    tickets,
    apiKeys,
    faults,
    requests,
    toolCallsServed: () => toolCalls,
    setDescription(text) {
      description = text;
    },
    close: () =>
      new Promise<void>((resolve) => {
        http.closeAllConnections();
        http.close(() => resolve());
        void handler.close();
      }),
  };
}
