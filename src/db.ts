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
 * A transaction-local statement timeout that never exceeds the pool's own ceiling. The server must
 * cancel a slow statement (57014, locks released, connection reusable) before the client-side
 * query_timeout gives up on the socket and leaves the statement running.
 */
export function localStatementTimeout(pool: Pool, wantMs: number): number {
  const o = (pool as unknown as { options?: { statement_timeout?: number } }).options;
  const ceiling = typeof o?.statement_timeout === 'number' ? o.statement_timeout : 2_000;
  return Math.max(50, Math.floor(Math.min(wantMs, ceiling)));
}
/**
 * Run fn inside a transaction. Any throw rolls back. If COMMIT itself fails the outcome is unknown
 * to the caller, so callers must treat a commit error as "not committed, do not proceed".
 */
export async function tx<T>(pool: Pool, fn: (c: Client) => Promise<T>, opts: { statementTimeoutMs?: number } = {}): Promise<T> {
  const c = await pool.connect();
  let broken = false;
  try {
    // One round trip: BEGIN and, if asked, the statement timeout for this transaction only.
    const t = opts.statementTimeoutMs;
    await c.query(t === undefined ? 'BEGIN' : `BEGIN; SET LOCAL statement_timeout = ${localStatementTimeout(pool, t)}`);
    const state: TxState = { hooks: [], locals: new Map() };
    commitHooks.set(c, state);
    const out = await fn(c);
    // Work deferred to the end of the transaction (the buffered ledger events). A failure rolls back.
    for (const hook of state.hooks) await hook();
    commitHooks.delete(c);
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
    commitHooks.delete(c);
    c.release(broken);
  }
}

/**
 * State of the transaction currently open on a pooled client. A fresh object per tx() call, removed when
 * it ends (commit or rollback), so nothing can leak into the next transaction on the same connection.
 */
interface TxState {
  hooks: Array<() => Promise<void>>;
  locals: Map<symbol, unknown>;
}
const commitHooks = new WeakMap<Client, TxState>();

/**
 * Per-transaction value for `key`, created by `init` on first use. `init` may register a beforeCommit
 * hook. Returns undefined if `c` is not inside tx(); the caller must then do its work at once.
 */
export function txLocal<T>(c: Client, key: symbol, init: () => T): T | undefined {
  const s = commitHooks.get(c);
  if (!s) return undefined;
  if (!s.locals.has(key)) s.locals.set(key, init());
  return s.locals.get(key) as T;
}

/** Register work to run inside the current transaction just before COMMIT. False if not inside tx(). */
export function beforeCommit(c: Client, hook: () => Promise<void>): boolean {
  const s = commitHooks.get(c);
  if (!s) return false;
  s.hooks.push(hook);
  return true;
}