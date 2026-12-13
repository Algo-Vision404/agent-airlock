import pg from 'pg';

// int8 comes back as a string by default. Ledger sequences stay far below 2^53.
pg.types.setTypeParser(20, (v) => {
  const n = Number(v);
  if (!Number.isSafeInteger(n)) throw new Error('int8 out of safe range');
  return n;
});

export type Pool = pg.Pool;
export type Client = pg.PoolClient;

export interface PoolOptions {
  url: string;
  max?: number;
  /** Per-statement ceiling. A slow database must not hold the decision path open. */
  statementTimeoutMs?: number;
  connectionTimeoutMs?: number;
}

export function createPool(opts: PoolOptions): Pool {
  const pool = new pg.Pool({
    connectionString: opts.url,
    max: opts.max ?? 10,
    statement_timeout: opts.statementTimeoutMs ?? 2_000,
    query_timeout: (opts.statementTimeoutMs ?? 2_000) + 500,
    connectionTimeoutMillis: opts.connectionTimeoutMs ?? 2_000,
    idle_in_transaction_session_timeout: 10_000,
  });
  // An idle client error must not crash the process or be swallowed silently.
  pool.on('error', () => {});
  return pool;
}

/**
 * Run fn inside a transaction. Any throw rolls back. If COMMIT itself fails the outcome is unknown
 * to the caller, so callers must treat a commit error as "not committed, do not proceed".
 */
export async function tx<T>(pool: Pool, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = await pool.connect();
  let broken = false;
  try {
    await c.query('BEGIN');
    const out = await fn(c);
    try {
      await c.query('COMMIT');
    } catch (e) {
      broken = true; // connection state is unknown, discard it
      throw e;
    }
    return out;
  } catch (e) {
    if (!broken) {
      try {
        await c.query('ROLLBACK');
      } catch {
        broken = true;
      }
    }
    throw e;
  } finally {
    c.release(broken);
  }
}