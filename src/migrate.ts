import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const here = path.dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_DIR = path.resolve(here, '..', 'migrations');

export interface MigrateOptions {
  /** Connection as the owner role. Not the runtime role. */
  ownerUrl: string;
  /** Passwords for LOGIN roles, taken from the environment by the caller. Never written to a file. */
  rolePasswords?: Partial<Record<'airlock_app' | 'airlock_verifier' | 'airlock_sts' | 'airlock_approver' | 'airlock_signer', string>>;
}

export async function migrate(opts: MigrateOptions): Promise<string[]> {
  const client = new pg.Client({ connectionString: opts.ownerUrl });
  await client.connect();
  const applied: string[] = [];
  try {
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    // One migrator at a time.
    await client.query('SELECT pg_advisory_lock(727001)');
    const files = (await readdir(MIGRATIONS_DIR)).filter((f) => f.endsWith('.sql')).sort();
    for (const f of files) {
      const done = await client.query('SELECT 1 FROM schema_migrations WHERE name = $1', [f]);
      if (done.rowCount) continue;
      const sql = await readFile(path.join(MIGRATIONS_DIR, f), 'utf8');
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f]);
        await client.query('COMMIT');
      } catch (e) {
        await client.query('ROLLBACK');
        throw new Error(`migration ${f} failed: ${(e as Error).message}`);
      }
      applied.push(f);
    }
    for (const [role, pw] of Object.entries(opts.rolePasswords ?? {})) {
      if (!pw) continue;
      if (!/^[a-z_]+$/.test(role)) throw new Error('bad role name');
      // Passwords cannot be bound as parameters in ALTER ROLE; escape as a literal.
      await client.query(`ALTER ROLE ${role} PASSWORD ${pg.escapeLiteral(pw)}`);
    }
    await client.query('SELECT pg_advisory_unlock(727001)');
  } finally {
    await client.end();
  }
  return applied;
}
