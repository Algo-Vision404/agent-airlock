/**
 * Checkpoint signer process: own database role (airlock_signer, reads ledger heads only), own key, own
 * storage. In production the key is a non-exportable KMS key and the store is write-once storage in a
 * separate account; here both are local stand-ins (ADR-0018).
 */
import { FileCheckpointStore, LocalSigner, publishCheckpoints } from './checkpoints.js';
import { createPool } from './db.js';

function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}
if ((process.env['AIRLOCK_ENV'] ?? 'production') === 'production') throw new Error('no KMS signer configured; refusing to start in production');
const pool = createPool({ url: req('AIRLOCK_SIGNER_DATABASE_URL'), max: 2 });
const signer = new LocalSigner(process.env['AIRLOCK_CHECKPOINT_KEY_ID'] ?? 'local-1', req('AIRLOCK_CHECKPOINT_PRIVATE_PEM').replace(/\\n/g, '\n'));
const store = new FileCheckpointStore(req('AIRLOCK_CHECKPOINT_DIR'));
const every = Number(process.env['AIRLOCK_CHECKPOINT_INTERVAL_SECONDS'] ?? 60) * 1000;
const log = (event: string, f: Record<string, unknown>) => process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...f })}\n`);
const tick = async () => {
  try {
    const done = await publishCheckpoints(pool, signer, store);
    if (done.length) log('checkpoints_published', { count: done.length });
  } catch (e) {
    log('checkpoint_error', { name: (e as Error).name });
  }
  setTimeout(tick, every);
};
log('checkpointer_started', { interval_seconds: every / 1000 });
void tick();
