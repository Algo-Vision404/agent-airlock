import * as z from 'zod';

/**
 * Argument contracts live in code, are versioned with the gateway, and reject unknown fields.
 * The agent never supplies tenant, identity, initiator, task or idempotency fields. They cannot
 * be expressed here, so a call that tries is rejected by `strictObject`.
 */
export interface ToolContract {
  id: string;
  schema: z.ZodObject;
  /** Upstream tool this contract calls. */
  upstreamName: string;
  /** Name of the argument that identifies the resource whose ownership we verify. */
  resourceArg?: string;
}

const ticketGet: ToolContract = {
  id: 'ticket_get.v1',
  upstreamName: 'ticket_get',
  resourceArg: 'ticket_id',
  schema: z.strictObject({
    // Digits only. Rejects path tricks, whitespace and anything that is not a plain id.
    ticket_id: z.string().regex(/^[0-9]{1,12}$/),
  }),
};

const registry = new Map<string, ToolContract>([[ticketGet.id, ticketGet]]);

export function getContract(id: string): ToolContract | undefined {
  return registry.get(id);
}

export function registerContract(c: ToolContract): void {
  if (registry.has(c.id)) throw new Error(`contract ${c.id} already registered`);
  registry.set(c.id, c);
}

export function contractJsonSchema(c: ToolContract): Record<string, unknown> {
  const { $schema: _ignored, ...rest } = z.toJSONSchema(c.schema) as Record<string, unknown>;
  return rest;
}

export type ParseResult = { ok: true; args: Record<string, unknown> } | { ok: false };

/** Parse without leaking which field was wrong. The caller returns a fixed code. */
export function parseArgs(c: ToolContract, raw: unknown): ParseResult {
  if (raw === undefined || raw === null) raw = {};
  // Own keys only, plain object only. This also catches an own __proto__ key, which some parsers skip.
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ok: false };
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) return { ok: false };
  const allowed = new Set(Object.keys(c.schema.shape));
  for (const k of Reflect.ownKeys(raw)) if (typeof k !== 'string' || !allowed.has(k)) return { ok: false };
  const r = c.schema.safeParse(raw);
  return r.success ? { ok: true, args: r.data as Record<string, unknown> } : { ok: false };
}
