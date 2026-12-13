import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { inject } from 'vitest';
import { createPool, type Pool } from '../../src/db.js';
import { migrate } from '../../src/migrate.js';

export interface TestDb {
  name: string;
  ownerUrl: string;
  appUrl: string;
  verifierUrl: string;
  /** Superuser pool. Fixtures and tamper tests only. Never handed to code under test. */
  owner: Pool;
  /** The runtime role. This is what the gateway uses. */
  app: Pool;
  verifier: Pool;
  /** The token exchange service's role. */
  sts: Pool;
  /** The approver service's role. */
  approver: Pool;
  /** The checkpoint signer's role. */
  signer: Pool;
  close(): Promise<void>;
}

function withDb(url: string, db: string, user?: string, password?: string): string {
  const u = new URL(url);
  u.pathname = `/${db}`;
  if (user) u.username = user;
  if (password) u.password = password;
  return u.toString();
}

export async function createTestDb(adminUrl: string): Promise<TestDb> {
  const name = `t_${randomBytes(6).toString('hex')}`;
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  await admin.query(`CREATE DATABASE ${name}`);
  await admin.end();

  const { app: appPw, verifier: verifierPw, sts: stsPw, approver: approverPw, signer: signerPw } = inject('rolePasswords');
  const ownerUrl = withDb(adminUrl, name);
  await migrate({ ownerUrl });

  const appUrl = withDb(adminUrl, name, 'airlock_app', appPw);
  const verifierUrl = withDb(adminUrl, name, 'airlock_verifier', verifierPw);
  const owner = createPool({ url: ownerUrl, max: 4, statementTimeoutMs: 10_000 });
  const app = createPool({ url: appUrl, max: 20 });
  const verifier = createPool({ url: verifierUrl, max: 2 });
  const sts = createPool({ url: withDb(adminUrl, name, 'airlock_sts', stsPw), max: 4 });
  const approver = createPool({ url: withDb(adminUrl, name, 'airlock_approver', approverPw), max: 4 });
  const signer = createPool({ url: withDb(adminUrl, name, 'airlock_signer', signerPw), max: 2 });
  return {
    name,
    ownerUrl,
    appUrl,
    verifierUrl,
    owner,
    app,
    verifier,
    sts,
    approver,
    signer,
    async close() {
      await Promise.allSettled([app.end(), verifier.end(), sts.end(), approver.end(), signer.end(), owner.end()]);
      const a = new pg.Client({ connectionString: adminUrl });
      await a.connect();
      await a.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      await a.end();
    },
  };
}
