import * as z from 'zod';
import type { IdentifierKind } from './subjects.js';

/** Values Cedar may see. Kept to scalars so the generated schema stays simple and typed. */
export type CedarScalar = 'Long' | 'String' | 'Bool';
export type FactValue = number | string | boolean;

export interface Facts {
  /** True only if the gateway verified the resource belongs to the caller's tenant. */
  owned: boolean;
  kind: 'ticket' | 'payment';
  /** Raw downstream id. Never written to the ledger; pseudonymized first. */
  resourceId: string;
  attrs: Record<string, FactValue>;
  /** The person this action concerns, as the downstream reports it. Never taken from agent arguments. */
  subject?: { kind: IdentifierKind; identifier: string };
  /** For money resources: the most that may ever be moved against this resource. */
  resourceLimit?: { amountMinor: number; currency: string };
}

export interface FactsSpec {
  /** Upstream read tool that returns the resource. */
  readTool: string;
  /** Server to read from, when it is not the tool's own server (email is sent by the outbox, about a ticket). */
  server?: string;
  readArgs(args: Record<string, unknown>): Record<string, unknown>;
  /** Parse the downstream answer. `accountRef` is this tenant's downstream account, from our own table. */
  parse(structured: unknown, accountRef: string, args: Record<string, unknown>): Facts | undefined;
  /** Typed Cedar view of the facts (context.resource). */
  cedarAttrs: Record<string, CedarScalar>;
}

export interface ToolContract {
  id: string;
  upstreamName: string;
  schema: z.ZodObject;
  facts: FactsSpec;
  /** Which arguments Cedar sees (context.args), with their types. */
  cedarArgs: Record<string, CedarScalar>;
  /** Money moved by this call, for budgets and per-call limits. */
  cost?: (args: Record<string, unknown>) => { amountMinor: number; currency: string };
  /** Code-level checks against live facts that no policy can relax. False denies with RESOURCE_CONFLICT. */
  preconditions?: (args: Record<string, unknown>, facts: Facts) => boolean;
  /**
   * What is actually sent downstream, from the validated arguments and server-side facts. Lets the gateway
   * add fields the agent must never set: a version fence, a recipient resolved from the ticket.
   */
  toUpstream?: (args: Record<string, unknown>, facts: Facts) => Record<string, unknown>;
  /**
   * Reconciliation read (ADR-0002): did this action's effect happen? ound true or false is a definite
   * answer from the downstream; undefined means the read could not tell.
   */
  verify?: (read: (tool: string, args: Record<string, unknown>) => Promise<{ kind: string; structured?: unknown }>,
            args: Record<string, unknown>, before: Record<string, FactValue>, actionId: string) => Promise<{ found: boolean; result?: unknown } | undefined>;
  /**
   * Restore reconciliation (ADR-0022): every effect of this tool downstream since a time, with the action id
   * it carries (null if it was not made by Airlock). Undefined means the list is incomplete or the
   * downstream could not answer; reconciliation then refuses to finish.
   */
  listEffects?: (read: (tool: string, args: Record<string, unknown>) => Promise<{ kind: string; structured?: unknown }>,
                 since: Date) => Promise<DownstreamEffect[] | undefined>;
}

export interface DownstreamEffect {
  actionId: string | null;
  /** The resource the effect is on, by the id the facts read uses (a payment id). */
  resourceKind: string;
  resourceId: string;
  amountMinor?: number;
  currency?: string;
  /** The downstream object id (a refund id), for the report. Never written to the ledger raw. */
  ref: string;
  createdAt: string;
}

// ------------------------------------------------------------------ resources

const TicketRow = z.object({ id: z.string(), account: z.string(), status: z.string(), requester_email: z.string(),
                              priority: z.string().optional(), updated_at: z.string().optional() }).loose();
const ticketFacts: FactsSpec = {
  readTool: 'ticket_get',
  readArgs: (a) => ({ ticket_id: a['ticket_id'] }),
  parse(structured, accountRef, args) {
    const r = TicketRow.safeParse(structured);
    if (!r.success) return undefined;
    return {
      owned: r.data.id === args['ticket_id'] && r.data.account === accountRef,
      kind: 'ticket',
      resourceId: r.data.id,
      attrs: { status: r.data.status, priority: r.data.priority ?? 'normal', updated_at: r.data.updated_at ?? '' },
      subject: { kind: 'email', identifier: r.data.requester_email },
    };
  },
  cedarAttrs: { status: 'String', priority: 'String', updated_at: 'String' },
};

const PaymentRow = z
  .object({
    id: z.string(),
    account: z.string(),
    customer_email: z.string(),
    amount_minor: z.number().int().nonnegative(),
    refunded_minor: z.number().int().nonnegative(),
    currency: z.string().regex(/^[A-Z]{3}$/),
  })
  .loose();
const paymentFacts: FactsSpec = {
  readTool: 'payment_get',
  readArgs: (a) => ({ payment_id: a['payment_id'] }),
  parse(structured, accountRef, args) {
    const r = PaymentRow.safeParse(structured);
    if (!r.success || r.data.refunded_minor > r.data.amount_minor) return undefined;
    const remaining = r.data.amount_minor - r.data.refunded_minor;
    return {
      owned: r.data.id === args['payment_id'] && r.data.account === accountRef,
      kind: 'payment',
      resourceId: r.data.id,
      attrs: { remaining_minor: remaining, amount_minor: r.data.amount_minor, currency: r.data.currency },
      subject: { kind: 'email', identifier: r.data.customer_email },
      resourceLimit: { amountMinor: remaining, currency: r.data.currency },
    };
  },
  cedarAttrs: { remaining_minor: 'Long', amount_minor: 'Long', currency: 'String' },
};

// ------------------------------------------------------------------ tools

const ticketId = z.string().regex(/^[0-9]{1,12}$/);
// pay_: the mock billing server. pi_: Stripe PaymentIntents.
const paymentId = z.string().regex(/^(pay|pi)_[A-Za-z0-9]{1,40}$/);

const ticketGet: ToolContract = {
  id: 'ticket_get.v1',
  upstreamName: 'ticket_get',
  schema: z.strictObject({ ticket_id: ticketId }),
  facts: ticketFacts,
  cedarArgs: {},
};

const paymentGet: ToolContract = {
  id: 'payment_get.v1',
  upstreamName: 'payment_get',
  schema: z.strictObject({ payment_id: paymentId }),
  facts: paymentFacts,
  cedarArgs: {},
};

const refundCreate: ToolContract = {
  id: 'refund_create.v1',
  upstreamName: 'refund_create',
  schema: z.strictObject({
    payment_id: paymentId,
    amount_minor: z.number().int().min(1).max(100_000_000),
    currency: z.string().regex(/^[A-Z]{3}$/),
    reason: z.enum(['duplicate', 'fraudulent', 'requested_by_customer']),
  }),
  facts: paymentFacts,
  cedarArgs: { amount_minor: 'Long', currency: 'String', reason: 'String' },
  cost: (a) => ({ amountMinor: a['amount_minor'] as number, currency: a['currency'] as string }),
  preconditions: (a, f) =>
    a['currency'] === f.attrs['currency'] && (a['amount_minor'] as number) <= (f.attrs['remaining_minor'] as number),
};

// Refunds: a lookup by idempotency key answers "did this refund happen" after an unknown outcome.
refundCreate.verify = async (read, args, _before, actionId) => {
  const r = await read('refund_lookup', { payment_id: args['payment_id'], idempotency_key: actionId });
  if (r.kind !== 'ok') return undefined;
  const s = r.structured as { found?: unknown; refund?: unknown } | undefined;
  if (typeof s?.found !== 'boolean') return undefined;
  return s.found ? { found: true, result: s.refund } : { found: false };
};

const RefundListRow = z.object({
  id: z.string(),
  payment_id: z.string(),
  amount_minor: z.number().int(),
  currency: z.string(),
  idempotency_key: z.string().nullable(),
  created_at: z.string(),
});
refundCreate.listEffects = async (read, since) => {
  const r = await read('refund_list', { created_after: since.toISOString() });
  if (r.kind !== 'ok') return undefined;
  const parsed = z.object({ refunds: z.array(RefundListRow) }).safeParse(r.structured);
  if (!parsed.success) return undefined;
  return parsed.data.refunds.map((x) => ({
    // Only an id we could have issued counts as ours; anything else is someone else's refund.
    actionId: x.idempotency_key && /^[0-9a-f-]{36}$/.test(x.idempotency_key) ? x.idempotency_key : null,
    resourceKind: 'payment', resourceId: x.payment_id, amountMinor: x.amount_minor, currency: x.currency, ref: x.id, createdAt: x.created_at,
  }));
};

const ticketStatus = z.enum(['new', 'open', 'pending', 'hold', 'solved']);
const ticketPriority = z.enum(['low', 'normal', 'high', 'urgent']);
const ticketUpdate: ToolContract = {
  id: 'ticket_update.v1',
  upstreamName: 'ticket_update',
  schema: z
    .strictObject({ ticket_id: ticketId, status: ticketStatus.optional(), priority: ticketPriority.optional() })
    .refine((a) => a.status !== undefined || a.priority !== undefined) as unknown as z.ZodObject,
  facts: ticketFacts,
  cedarArgs: { status: 'String', priority: 'String' },
  // The version fence comes from the gateway's own read, never from the agent.
  toUpstream: (a, f) => ({ ...a, expected_updated_at: f.attrs['updated_at'] }),
  // Did our update land? Read the ticket: our values present means yes. Unchanged since the fence and the
  // in-flight horizon passed means no (a late arrival would now fail the fence only if the ticket changed,
  // so the caller also waits out the horizon). Anything else cannot be told apart.
  async verify(read, args, before) {
    const r = await read('ticket_get', { ticket_id: args['ticket_id'] });
    if (r.kind !== 'ok') return undefined;
    const live = r.structured as Record<string, unknown>;
    const wanted = (['status', 'priority'] as const).filter((k) => args[k] !== undefined);
    if (wanted.every((k) => live[k] === args[k])) return { found: true, result: { ticket_id: args['ticket_id'], applied: Object.fromEntries(wanted.map((k) => [k, args[k]])), updated_at: live['updated_at'] } };
    if (live['updated_at'] === before['updated_at']) return { found: false };
    return undefined;
  },
};

const emailSend: ToolContract = {
  id: 'email_send.v1',
  upstreamName: 'email_send',
  schema: z.strictObject({
    ticket_id: ticketId,
    // No recipient field: the gateway sends only to the ticket's requester (ADR-0007).
    subject: z.string().min(1).max(200).regex(/^[^\r\n]*$/),
    body: z.string().min(1).max(10_000),
  }),
  facts: { ...ticketFacts, server: 'ticketing' },
  cedarArgs: {},
  toUpstream: (a, f) => ({ to: f.subject?.identifier, subject: a['subject'], body: a['body'], ticket_id: a['ticket_id'] }),
};

const registry = new Map<string, ToolContract>([ticketGet, paymentGet, refundCreate, ticketUpdate, emailSend].map((c) => [c.id, c]));

export function getContract(id: string): ToolContract | undefined {
  return registry.get(id);
}

export function allContracts(): ToolContract[] {
  return [...registry.values()];
}

export function contractJsonSchema(c: ToolContract): Record<string, unknown> {
  const { $schema: _ignored, ...rest } = z.toJSONSchema(c.schema) as Record<string, unknown>;
  return rest;
}

export type ParseResult = { ok: true; args: Record<string, unknown> } | { ok: false };

/** Parse without leaking which field was wrong. The caller returns a fixed code. */
export function parseArgs(c: ToolContract, raw: unknown): ParseResult {
  if (raw === undefined || raw === null) raw = {};
  // Own keys only, plain object only. This also catches an own `__proto__` key, which some parsers skip.
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ok: false };
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) return { ok: false };
  const allowed = new Set(Object.keys(c.schema.shape));
  for (const k of Reflect.ownKeys(raw)) if (typeof k !== 'string' || !allowed.has(k)) return { ok: false };
  const r = c.schema.safeParse(raw);
  return r.success ? { ok: true, args: r.data as Record<string, unknown> } : { ok: false };
}

/**
 * Identity values for dedupe (ADR-0005), from the pointers stored with the accepted tool definition.
 * `/name` reads a validated argument. `facts:subject` reads the server-resolved subject.
 * Any pointer that does not resolve throws: a write without a complete identity is not dispatched.
 */
export function identityValues(pointers: readonly string[], args: Record<string, unknown>, subject: string): string[] {
  return pointers.map((p) => {
    if (p === 'facts:subject') return `subject=${subject}`;
    // keys: the set of fields being written (ticket_update: changing status and changing priority are different identities)
    if (p === 'keys:') return `keys=${Object.keys(args).filter((k) => !/_id$/.test(k)).sort().join(',')}`;
    const m = /^\/([a-z_][a-z0-9_]*)$/.exec(p);
    if (!m) throw new Error('bad identity pointer');
    const v = args[m[1]!];
    if (v === undefined || v === null || typeof v === 'object') throw new Error('identity field missing');
    return `${m[1]}=${String(v)}`;
  });
}
