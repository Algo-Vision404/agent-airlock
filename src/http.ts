import { createServer, type IncomingMessage, type Server } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { AuthInfo, McpHttpHandler } from '@modelcontextprotocol/server';
import { AuthError, AuthUnavailable, bearerFrom, loadPrincipal, type TokenVerifier } from './authn.js';
import type { Pool } from './db.js';
import { PRINCIPAL_KEY } from './mcp.js';

export interface GatewayHttpOptions {
  handler: McpHttpHandler;
  verifier: TokenVerifier;
  pool: Pool;
  /** Called for auth failures. Receives a reason code, never the token. */
  onAuthFailure?: (reason: string) => void;
}

const MAX_BODY = 64 * 1024;

/**
 * Authentication happens here, before any MCP parsing or tool logic. The bearer token is verified
 * and bound to database state, then discarded: it is not stored on the request, not logged, and
 * the SDK never sees it. Only the resolved principal travels on.
 */
export function createGatewayServer(opts: GatewayHttpOptions): Server {
  const node = toNodeHandler(opts.handler, { maxRequestBodySize: MAX_BODY });

  const server = createServer((req: IncomingMessage & { auth?: AuthInfo }, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/healthz' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
        return;
      }
      if (url.pathname !== '/mcp') {
        res.writeHead(404).end();
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { allow: 'POST' }).end();
        return;
      }
      // Tokens in the query string end up in logs and referrers. Refuse them outright.
      if (url.search) {
        res.writeHead(400).end();
        return;
      }
      const token = bearerFrom(req.headers['authorization']);
      if (!token) return unauthorized(res, opts, 'no_bearer');
      try {
        const claims = await opts.verifier.verify(token);
        const principal = await loadPrincipal(opts.pool, claims);
        req.auth = {
          token: claims.jti, // the jti, not the bearer token
          clientId: principal.agentId,
          scopes: [],
          extra: { [PRINCIPAL_KEY]: principal },
        };
      } catch (e) {
        if (e instanceof AuthUnavailable) {
          res.writeHead(503, { 'retry-after': '5' }).end();
          return;
        }
        return unauthorized(res, opts, e instanceof AuthError ? e.reason : 'error');
      }
      // The Authorization header is not forwarded anywhere. Remove it so nothing downstream can read it.
      delete req.headers['authorization'];
      const body = await readJsonBody(req);
      if (body.kind === 'too_large') {
        // The rest of the body is unread. Close the connection so it cannot be reused mid-stream.
        res.writeHead(413, { connection: 'close' }).end(() => req.destroy());
        return;
      }
      if (body.kind === 'rejected') {
        res.writeHead(400, { 'content-type': 'application/json' }).end(
          '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}',
        );
        return;
      }
      if (isTaskAugmented(body.value)) {
        // The tasks extension is not offered (ADR-0001). Left to the SDK, such a request was held open
        // for seconds; answer it here instead.
        const id = (body.value as { id?: unknown }).id ?? null;
        res.writeHead(400, { 'content-type': 'application/json' }).end(
          JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32602, message: 'Task-augmented requests are not supported' } }),
        );
        return;
      }
      await node(req, res, body.value);
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end();
      else res.end();
    });
  });
  // Bound slow clients. Each request is one short exchange (no long-lived streams are served).
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  return server;
}

type BodyResult = { kind: 'ok'; value: unknown } | { kind: 'too_large' } | { kind: 'rejected' };

/**
 * Read and parse the body ourselves, before the SDK. JSON parsers keep an own __proto__ key, and
 * schema validators may silently drop it, which would turn an invented argument into an accepted call.
 * Any __proto__ key anywhere in the body rejects the request.
 */
async function readJsonBody(req: IncomingMessage): Promise<BodyResult> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > MAX_BODY) return { kind: 'too_large' };
    chunks.push(b);
  }
  let poisoned = false;
  let value: unknown;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString('utf8'), (k, v: unknown) => {
      if (k === '__proto__') poisoned = true;
      return v;
    });
  } catch {
    return { kind: 'rejected' };
  }
  return poisoned ? { kind: 'rejected' } : { kind: 'ok', value };
}

function isTaskAugmented(v: unknown): boolean {
  if (!v || typeof v !== 'object') return false;
  const params = (v as { params?: unknown }).params;
  return !!params && typeof params === 'object' && 'task' in params;
}

function unauthorized(res: import('node:http').ServerResponse, opts: GatewayHttpOptions, reason: string): void {
  opts.onAuthFailure?.(reason);
  res
    .writeHead(401, { 'www-authenticate': 'Bearer', 'content-type': 'application/json', connection: 'close' })
    .end('{"error":"unauthorized"}');
}
