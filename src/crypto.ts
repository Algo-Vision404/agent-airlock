import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * Wraps per-subject data keys. Production uses a KMS (non-exportable key, wrap/unwrap only).
 * LocalKeyService exists for development and tests and holds the master key in process memory.
 */
export interface KeyService {
  wrap(dek: Buffer): Promise<Buffer>;
  unwrap(wrapped: Buffer): Promise<Buffer>;
}

const VERSION = 1;

/** AES-256-GCM. Layout: version(1) | iv(12) | tag(16) | ciphertext. AAD binds the ciphertext to its use. */
export function seal(key: Buffer, plaintext: Buffer, aad: string): Buffer {
  if (key.length !== 32) throw new Error('key must be 32 bytes');
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([Buffer.from([VERSION]), iv, c.getAuthTag(), ct]);
}

export function open(key: Buffer, sealed: Buffer, aad: string): Buffer {
  if (sealed[0] !== VERSION || sealed.length < 29) throw new Error('bad ciphertext');
  const d = createDecipheriv('aes-256-gcm', key, sealed.subarray(1, 13));
  d.setAAD(Buffer.from(aad, 'utf8'));
  d.setAuthTag(sealed.subarray(13, 29));
  return Buffer.concat([d.update(sealed.subarray(29)), d.final()]);
}

export class LocalKeyService implements KeyService {
  constructor(private readonly master: Buffer) {
    if (master.length !== 32) throw new Error('master key must be 32 bytes');
  }
  async wrap(dek: Buffer): Promise<Buffer> {
    return seal(this.master, dek, 'airlock:dek');
  }
  async unwrap(wrapped: Buffer): Promise<Buffer> {
    return open(this.master, wrapped, 'airlock:dek');
  }
}
