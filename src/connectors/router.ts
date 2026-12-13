import type { Connector, ConnectorCall, ConnectorResult, ConnectorTarget, UpstreamTool } from '../connector.js';

/**
 * Picks a connector by the server endpoint: `native:<name>[:...]` goes to a registered native connector,
 * anything else (an http(s) URL) to the MCP upstream connector. An unknown native name fails before send.
 */
export class RoutingConnector implements Connector {
  constructor(private readonly mcp: Connector, private readonly native: Record<string, Connector>) {}

  private pick(t: ConnectorTarget): Connector {
    const m = /^native:([a-z]+)/.exec(t.endpoint);
    if (!m) return this.mcp;
    const c = this.native[m[1]!];
    if (!c) throw new Error(`no native connector '${m[1]}'`);
    return c;
  }
  listTools(t: ConnectorTarget, timeoutMs: number): Promise<UpstreamTool[]> {
    return this.pick(t).listTools(t, timeoutMs);
  }
  call(input: ConnectorCall): Promise<ConnectorResult> {
    return this.pick(input).call(input);
  }
}
