import { generateKeyPair, SignJWT, type CryptoKey } from 'jose';
import { randomUUID } from 'node:crypto';

export const ISSUER = 'https://sts.airlock.test';
export const AUDIENCE = 'https://gateway.airlock.test';

export interface Minted {
  tenant: string;
  agent: string;
  initiator: string;
  task: string;
  grant: string;
}

export async function makeIssuer() {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { extractable: true });
  async function mint(
    c: Minted,
    o: { lifetimeSeconds?: number; audience?: string; issuer?: string; key?: CryptoKey; omit?: string[] } = {},
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const jwt = new SignJWT({
      tenant: c.tenant,
      task: c.task,
      grant: c.grant,
      act: { sub: c.agent },
    })
      .setProtectedHeader({ alg: 'EdDSA' })
      .setIssuer(o.issuer ?? ISSUER)
      .setAudience(o.audience ?? AUDIENCE)
      .setSubject(c.initiator)
      .setJti(randomUUID())
      .setIssuedAt(now)
      .setExpirationTime(now + (o.lifetimeSeconds ?? 120));
    return jwt.sign(o.key ?? privateKey);
  }
  return { publicKey, privateKey, mint };
}
