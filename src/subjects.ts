import { randomBytes } from 'node:crypto';
import { hmacSha256 } from './canonical.js';
import type { KeyService } from './crypto.js';
import type { Client } from './db.js';

export type IdentifierKind = 'email' | 'ticket_customer_id' | 'billing_customer_id';

/** Normalization so one person maps to one pseudonym however the identifier was written. */
function normalize(kind: IdentifierKind, value: string): string {
  return kind === 'email' ? value.trim().toLowerCase() : value.trim();
}

/**
 * Find or create the pseudonymous subject for a server-resolved identifier (never an agent argument).
 * Creates a fresh data key for a new subject, wrapped by the key service. Two racing creators converge
 * on the identifier row that wins; the loser's empty subject row is harmless.
 */
export async function resolveSubject(
  c: Client,
  tenantId: string,
  kind: IdentifierKind,
  identifier: string,
  identifierKey: Buffer,
  keys: KeyService,
): Promise<string> {
  const mac = hmacSha256(identifierKey, `${kind}\u0000${normalize(kind, identifier)}`);
  const found = await c.query<{ pseudonym: string }>(
    'SELECT pseudonym FROM subject_identifiers WHERE tenant_id = $1 AND kind = $2 AND identifier_hmac = $3',
    [tenantId, kind, mac],
  );
  if (found.rows[0]) return found.rows[0].pseudonym;

  const pseudonym = `subj_${randomBytes(16).toString('hex')}`;
  const wrapped = await keys.wrap(randomBytes(32));
  await c.query(`INSERT INTO subjects(tenant_id, pseudonym, status, wrapped_dek) VALUES ($1,$2,'active',$3)`, [
    tenantId,
    pseudonym,
    wrapped,
  ]);
  await c.query(
    `INSERT INTO subject_identifiers(tenant_id, kind, identifier_hmac, pseudonym) VALUES ($1,$2,$3,$4)
     ON CONFLICT DO NOTHING`,
    [tenantId, kind, mac, pseudonym],
  );
  const winner = await c.query<{ pseudonym: string }>(
    'SELECT pseudonym FROM subject_identifiers WHERE tenant_id = $1 AND kind = $2 AND identifier_hmac = $3',
    [tenantId, kind, mac],
  );
  return winner.rows[0]!.pseudonym;
}

/** Share-lock the subject for this transaction and return its data key, or undefined if not active. */
export async function lockSubjectKey(
  c: Client,
  tenantId: string,
  pseudonym: string,
  keys: KeyService,
): Promise<Buffer | undefined> {
  const r = await c.query<{ k: Buffer | null }>('SELECT subject_lock($1, $2) AS k', [tenantId, pseudonym]);
  const wrapped = r.rows[0]?.k;
  return wrapped ? keys.unwrap(wrapped) : undefined;
}
