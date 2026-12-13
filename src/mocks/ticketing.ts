/**
 * Mock downstream ticketing server (an MCP server) with fault injection. Stand-in for Zendesk-like systems.
 * Authentication: `Authorization: Bearer <api key>`; each key belongs to one account. A ticket from
 * another account is "not found", unless `faults.permissive` is set.
 *
 * ticket_update honours `expected_updated_at` the way Zendesk honours safe_update + updated_stamp: if the
 * ticket changed since, nothing is applied and a conflict is returned.
 */
import * as z from 'zod';
import { serveMock, type MockBase } from './serve.js';

export type { Faults, RecordedRequest } from './serve.js';

export interface MockTicket {
  id: string;
  account: string;
  subject: string;
  status: 'new' | 'open' | 'pending' | 'hold' | 'solved' | 'closed';
  priority?: 'low' | 'normal' | 'high' | 'urgent';
  body: string;
  requester_email: string;
  updated_at?: string;
}

export interface MockTicketing extends MockBase {
  tickets: Map<string, MockTicket>;
  /** Every update actually applied, in order. */
  updates: { ticket_id: string; fields: Record<string, string> }[];
  /** Description shown in tools/list. Change it to simulate a rug pull. */
  setDescription(text: string): void;
}

export async function startMockTicketing(opts: { port?: number; host?: string } = {}): Promise<MockTicketing> {
  const tickets = new Map<string, MockTicket>();
  const updates: MockTicketing['updates'] = [];
  let description = 'Fetch one support ticket by id.';
  let clock = Date.parse('2026-01-01T00:00:00Z');
  const stamp = () => new Date((clock += 1000)).toISOString();
  const view = (t: MockTicket) => ({ ...t, priority: t.priority ?? 'normal', updated_at: t.updated_at ?? (t.updated_at = stamp()) });

  const base = await serveMock(
    'mock-ticketing',
    (server, ctx) => {
      server.registerTool(
        'ticket_get',
        {
          description,
          inputSchema: z.object({ ticket_id: z.string() }),
          outputSchema: z.object({
            id: z.string(), account: z.string(), subject: z.string(), status: z.string(), priority: z.string(),
            body: z.string(), requester_email: z.string(), updated_at: z.string(),
          }),
        },
        async ({ ticket_id }) => {
          const c = ctx();
          const t = tickets.get(ticket_id);
          const visible = t && (c.faults.permissive || t.account === c.account);
          await c.settle();
          if (!visible) return { isError: true, content: [{ type: 'text', text: 'ticket not found' }] };
          const v = view(t);
          return { content: [{ type: 'text', text: JSON.stringify(v) }], structuredContent: v };
        },
      );
      server.registerTool(
        'ticket_update',
        {
          description: 'Update the status and/or priority of a ticket, if it has not changed since expected_updated_at.',
          inputSchema: z.object({
            ticket_id: z.string(),
            status: z.string().optional(),
            priority: z.string().optional(),
            expected_updated_at: z.string(),
          }),
        },
        async ({ ticket_id, status, priority, expected_updated_at }) => {
          const c = ctx();
          const apply = () => {
            const t = tickets.get(ticket_id);
            if (!t || t.account !== c.account) return { isError: true, content: [{ type: 'text' as const, text: 'ticket not found' }] };
            if (view(t).updated_at !== expected_updated_at)
              return { isError: true, content: [{ type: 'text' as const, text: 'conflict: ticket changed' }], structuredContent: { conflict: true } };
            const fields: Record<string, string> = {};
            if (status) {
              t.status = status as MockTicket['status'];
              fields['status'] = status;
            }
            if (priority && c.faults.partialFailure) {
              // status was applied, priority was not: a proven partial effect
              t.updated_at = stamp();
              updates.push({ ticket_id, fields });
              return { isError: true, content: [{ type: 'text' as const, text: 'priority update failed' }], structuredContent: { partial: true, applied: fields, updated_at: t.updated_at } };
            }
            if (priority) {
              t.priority = priority as MockTicket['priority'];
              fields['priority'] = priority;
            }
            t.updated_at = stamp();
            updates.push({ ticket_id, fields });
            const out = { ticket_id, applied: fields, updated_at: t.updated_at };
            return { content: [{ type: 'text' as const, text: JSON.stringify(out) }], structuredContent: out };
          };
          const first = apply();
          // duplicate delivery: the same request arrives again; the fence makes the second one a no-op conflict
          if (c.faults.duplicateDelivery) apply();
          await c.settle();
          return first;
        },
      );
    },
    opts,
  );
  return {
    ...base,
    tickets,
    updates,
    setDescription(text) {
      description = text;
    },
  };
}
