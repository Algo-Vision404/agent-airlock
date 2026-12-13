import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * Per-call timing, carried through async calls. `downstreamMs` is subtracted from the gateway's own time
 * ("added latency"). The waits show where queueing happens under load (ADR-0020):
 * - `ledgerLockMs`: waiting for the tenant's ledger head row (measured inside the database);
 * - `budgetMs`: the budget reserve and commit statements, which wait on shared budget rows.
 */
export interface CallTiming {
  downstreamMs: number;
  ledgerLockMs: number;
  budgetMs: number;
}

export const callTiming = new AsyncLocalStorage<CallTiming>();

export function newCallTiming(): CallTiming {
  return { downstreamMs: 0, ledgerLockMs: 0, budgetMs: 0 };
}

/** Run a database step and add its duration to the current call's budget time. */
export async function timedBudget<T>(fn: () => Promise<T>): Promise<T> {
  const t0 = performance.now();
  try {
    return await fn();
  } finally {
    const s = callTiming.getStore();
    if (s) s.budgetMs += performance.now() - t0;
  }
}
