/**
 * Mock downstream ticketing server (an MCP server) with fault injection. Stand-in for Zendesk-like systems.
 * Authentication: `Authorization: Bearer <api key>`; each key belongs to one account. A ticket from
 * another account is "not found", unless `faults.permissive` is set, which proves the gateway checks
 * ownership itself.
 */
import * as z from 'zod';
import { serveMock, type MockBase } from './serve.js';

export type { Faults, RecordedRequest } from './serve.js';

export interface MockTicket {
  id: string;
  account: string;
  subject: string;
  status: 'open' | 'pending' | 'solved';
  body: string;
  requester_email: string;
}

export interface MockTicketing extends MockBase {
  tickets: Map<string, MockTicket>;
  /** Description shown in tools/list. Change it to simulate a rug pull. */
  setDescription(text: string): void;
}

export async function startMockTicketing(opts: { port?: number; host?: string } = {}): Promise<MockTicketing> {
  const tickets = new Map<string, MockTicket>();
  let description = 'Fetch one support ticket by id.';

  const base = await serveMock(
    'mock-ticketing',
    (server, ctx) => {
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
            requester_email: z.string(),
          }),
        },
        async ({ ticket_id }) => {
          const c = ctx();
          const t = tickets.get(ticket_id);
          const visible = t && (c.faults.permissive || t.account === c.account);
          await c.settle();
          if (!visible) return { isError: true, content: [{ type: 'text', text: 'ticket not found' }] };
          return { content: [{ type: 'text', text: JSON.stringify(t) }], structuredContent: { ...t } };
        },
      );
    },
    opts,
  );
  return {
    ...base,
    tickets,
    setDescription(text) {
      description = text;
    },
  };
}
