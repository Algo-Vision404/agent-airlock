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
}

// ------------------------------------------------------------------ resources

const TicketRow = z.object({ id: z.string(), account: z.string(), status: z.string(), requester_email: z.string() }).loose();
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
      attrs: { status: r.data.status },
      subject: { kind: 'email', identifier: r.data.requester_email },
    };
  },
  cedarAttrs: { status: 'String' },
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
const paymentId = z.string().regex(/^pay_[A-Za-z0-9]{1,32}$/);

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

const registry = new Map<string, ToolContract>([ticketGet, paymentGet, refundCreate].map((c) => [c.id, c]));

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
    const m = /^\/([a-z_][a-z0-9_]*)$/.exec(p);
    if (!m) throw new Error('bad identity pointer');
    const v = args[m[1]!];
    if (v === undefined || v === null || typeof v === 'object') throw new Error('identity field missing');
    return `${m[1]}=${String(v)}`;
  });
}
