import { randomBytes } from 'node:crypto';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import type { TestProject } from 'vitest/node';

let container: StartedPostgreSqlContainer | undefined;

declare module 'vitest' {
  export interface ProvidedContext {
    pgAdminUrl: string;
    /** Roles are cluster-wide, so they are created once per run with one password each. */
    rolePasswords: { app: string; verifier: string; sts: string; approver: string; signer: string };
  }
}

/** One Postgres for the whole run. Each test file creates its own database inside it. */
export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  container = await new PostgreSqlContainer('postgres:16-alpine').start();
  const url = container.getConnectionUri();
  const rolePasswords = {
    app: randomBytes(16).toString('hex'),
    verifier: randomBytes(16).toString('hex'),
    sts: randomBytes(16).toString('hex'),
    approver: randomBytes(16).toString('hex'),
    signer: randomBytes(16).toString('hex'),
  };
  const admin = new pg.Client({ connectionString: url });
  await admin.connect();
  await admin.query(`CREATE ROLE airlock_app LOGIN PASSWORD ${pg.escapeLiteral(rolePasswords.app)}`);
  await admin.query(`CREATE ROLE airlock_verifier LOGIN PASSWORD ${pg.escapeLiteral(rolePasswords.verifier)}`);
  await admin.query(`CREATE ROLE airlock_sts LOGIN PASSWORD ${pg.escapeLiteral(rolePasswords.sts)}`);
  await admin.query(`CREATE ROLE airlock_approver LOGIN PASSWORD ${pg.escapeLiteral(rolePasswords.approver)}`);
  await admin.query(`CREATE ROLE airlock_signer LOGIN PASSWORD ${pg.escapeLiteral(rolePasswords.signer)}`);
  await admin.end();
  project.provide('pgAdminUrl', url);
  project.provide('rolePasswords', rolePasswords);
  return async () => {
    await container?.stop();
  };
}
