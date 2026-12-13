import canonicalize from 'canonicalize';
import { createHash, createHmac } from 'node:crypto';

/** RFC 8785 (JCS) canonical JSON. Throws on values JSON cannot represent. */
export function jcs(value: unknown): string {
  const out = canonicalize(value);
  if (out === undefined) throw new Error('value is not canonicalizable');
  return out;
}

export function sha256(data: string | Uint8Array): Buffer {
  return createHash('sha256').update(data).digest();
}

export function hmacSha256(key: Uint8Array, data: string): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

/**
 * Pseudonymous id for a value that must not appear raw in the ledger (resource ids, unknown tool names).
 * Keyed, so a ledger reader cannot confirm a guess without the tenant key. Truncated to 128 bits.
 */
export function pseudonym(key: Uint8Array, kind: string, value: string): string {
  return `${kind}_${hmacSha256(key, `${kind}\u0000${value}`).subarray(0, 16).toString('hex')}`;
}
