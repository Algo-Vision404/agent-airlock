/** Approver service process: own port, own database role (airlock_approver), no agent credentials. */
import { createApproverServer } from './approver.js';
import { LocalKeyService } from './crypto.js';
import { createPool } from './db.js';

function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}
const env = process.env['AIRLOCK_ENV'] ?? 'production';
if (env === 'production') throw new Error('no production KeyService is configured yet; refusing to start in production');
const wrap = Buffer.from(req('AIRLOCK_LOCAL_WRAP_KEY'), 'hex');
const log = (event: string, fields: Record<string, string>) =>
  process.stdout.write(`${JSON.stringify({ at: new Date().toISOString(), event, ...fields })}\n`);
const server = createApproverServer({
  pool: createPool({ url: req('AIRLOCK_APPROVER_DATABASE_URL'), max: 10 }),
  keys: new LocalKeyService(wrap),
  publicOrigin: req('AIRLOCK_APPROVALS_URL'),
  // Plain http on localhost in development; Secure + __Host- cookies everywhere else.
  secureCookies: env !== 'development',
  ...(process.env['AIRLOCK_SLACK_SIGNING_SECRET'] ? { slack: { signingSecret: process.env['AIRLOCK_SLACK_SIGNING_SECRET'] } } : {}),
  log,
});
const port = Number(process.env['PORT'] ?? 8082);
server.listen(port, () => log('approver_listening', { port: String(port) }));
