/**
 * Smoke test against a running gateway (docker compose). Calls ticket_get as tenant A for its own
 * ticket, for tenant B's ticket, and with an invented argument, and prints the decisions.
 * Usage: pnpm smoke  (reads .env for the dev signing key)
 */
import { execFileSync } from 'node:child_process';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const url = process.env['AIRLOCK_URL'] ?? 'http://127.0.0.1:8080/mcp';
const token = execFileSync(process.execPath, ['--import', 'tsx', '--env-file=.env', 'src/cli/dev-token.ts', 'a'], {
  encoding: 'utf8',
}).trim();

async function call(args: Record<string, unknown>) {
  const client = new Client({ name: 'smoke', version: '1' }, { versionNegotiation: { mode: { pin: '2026-07-28' } } });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  try {
    const r = (await client.callTool({ name: 'ticket_get', arguments: args })) as {
      isError?: boolean;
      structuredContent?: Record<string, unknown>;
    };
    return r.isError ? { decision: r.structuredContent?.['decision'], code: r.structuredContent?.['code'] } : { decision: 'permit', subject: r.structuredContent?.['subject'] };
  } finally {
    await client.close();
  }
}

const results = {
  own_ticket: await call({ ticket_id: '1' }),
  other_tenant_ticket: await call({ ticket_id: '2' }),
  invented_argument: await call({ ticket_id: '1', tenant_id: 't-b' }),
};
console.log(JSON.stringify(results, null, 2));
const ok =
  results.own_ticket.decision === 'permit' &&
  results.other_tenant_ticket.code === 'RESOURCE_UNAVAILABLE' &&
  results.invented_argument.code === 'ARGS_INVALID';
process.exit(ok ? 0 : 1);
