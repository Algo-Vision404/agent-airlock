import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

export interface UpstreamTool {
  name: string;
  title?: string | undefined;
  description?: string | undefined;
  inputSchema: unknown;
  outputSchema?: unknown;
  annotations?: unknown;
  execution?: unknown;
}

export interface ConnectorTarget {
  endpoint: string;
  /** The gateway's own downstream credential. The agent's token never reaches this layer. */
  credential: string;
}

export interface ConnectorCall extends ConnectorTarget {
  toolName: string;
  args: Record<string, unknown>;
  /** Stable per action. Retried calls of one action reuse it. */
  idempotencyKey: string;
  timeoutMs: number;
}

export type ConnectorResult =
  | { kind: 'ok'; content: unknown[]; structured: unknown }
  | { kind: 'tool_error'; content: unknown[]; structured?: unknown };

/**
 * Where a failure happened relative to the request leaving the process. `before_send` is proof of
 * non-execution. `after_send` is ambiguous: the downstream may or may not have acted.
 */
export class ConnectorError extends Error {
  constructor(
    readonly phase: 'before_send' | 'after_send',
    message: string,
    readonly timedOut = false,
  ) {
    super(message);
  }
}

export interface Connector {
  listTools(target: ConnectorTarget, timeoutMs: number): Promise<UpstreamTool[]>;
  call(input: ConnectorCall): Promise<ConnectorResult>;
}

const PROTOCOL = '2026-07-28';

/** Connector for downstream MCP servers over stateless Streamable HTTP (spec 2026-07-28). */
export class McpUpstreamConnector implements Connector {
  private async connect(target: ConnectorTarget, timeoutMs: number): Promise<Client> {
    const transport = new StreamableHTTPClientTransport(new URL(target.endpoint), {
      requestInit: { headers: { Authorization: `Bearer ${target.credential}` } },
    });
    const client = new Client(
      { name: 'agent-airlock', version: '0.1.0' },
      { versionNegotiation: { mode: { pin: PROTOCOL }, probe: { timeoutMs } } },
    );
    await client.connect(transport);
    return client;
  }

  async listTools(target: ConnectorTarget, timeoutMs: number): Promise<UpstreamTool[]> {
    let client: Client | undefined;
    try {
      client = await this.connect(target, timeoutMs);
      const out: UpstreamTool[] = [];
      let cursor: string | undefined;
      do {
        const page = await client.listTools(cursor ? { cursor } : {}, { timeout: timeoutMs });
        out.push(...(page.tools as UpstreamTool[]));
        cursor = page.nextCursor;
      } while (cursor && out.length < 500);
      return out;
    } finally {
      await client?.close().catch(() => {});
    }
  }

  async call(input: ConnectorCall): Promise<ConnectorResult> {
    let client: Client;
    try {
      client = await this.connect(input, input.timeoutMs);
    } catch (e) {
      // The tools/call request was never sent.
      throw new ConnectorError('before_send', errMsg(e));
    }
    try {
      const r = await client.callTool(
        {
          name: input.toolName,
          arguments: input.args,
          _meta: { 'airlock/idempotency-key': input.idempotencyKey },
        },
        { timeout: input.timeoutMs },
      );
      const content = Array.isArray((r as { content?: unknown }).content) ? ((r as { content: unknown[] }).content) : [];
      if ((r as { isError?: boolean }).isError) return { kind: 'tool_error', content, structured: (r as { structuredContent?: unknown }).structuredContent };
      return { kind: 'ok', content, structured: (r as { structuredContent?: unknown }).structuredContent };
    } catch (e) {
      const timedOut = /timed? ?out|timeout|abort/i.test(errMsg(e));
      throw new ConnectorError('after_send', errMsg(e), timedOut);
    } finally {
      await client.close().catch(() => {});
    }
  }
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
