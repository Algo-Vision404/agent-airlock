import * as z from 'zod';
import type { Connector } from './connector.js';
import type { Facts } from './policy.js';
import { pseudonym } from './canonical.js';

const TicketFacts = z.object({ id: z.string(), account: z.string() }).loose();

export interface FactTarget {
  endpoint: string;
  credential: string;
  /** The downstream's id for this tenant's account. Comes from our table, never from the agent. */
  accountRef: string;
  timeoutMs: number;
}

/**
 * Resolve ownership of a ticket by asking the downstream under this tenant's credential, then
 * checking the account in the answer ourselves. A permissive or buggy downstream that returns
 * another tenant's ticket is still caught here. Not found and not yours look identical.
 */
export async function loadTicketFacts(
  connector: Connector,
  target: FactTarget,
  upstreamTool: string,
  ticketId: string,
  pseudoKey: Uint8Array,
  factsCallId: string,
): Promise<Facts> {
  const resourcePseudonym = pseudonym(pseudoKey, 'ticket', ticketId);
  const r = await connector.call({
    endpoint: target.endpoint,
    credential: target.credential,
    toolName: upstreamTool,
    args: { ticket_id: ticketId },
    idempotencyKey: factsCallId,
    timeoutMs: target.timeoutMs,
  });
  if (r.kind !== 'ok') return { resourceOwnedByTenant: false, resourcePseudonym };
  const parsed = TicketFacts.safeParse(r.structured);
  if (!parsed.success) return { resourceOwnedByTenant: false, resourcePseudonym };
  const owned = parsed.data.id === ticketId && parsed.data.account === target.accountRef;
  return { resourceOwnedByTenant: owned, resourcePseudonym };
}
