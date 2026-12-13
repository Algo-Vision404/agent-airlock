/**
 * Plays the trusted host for development and prints a gateway token from a real RFC 8693 exchange.
 * Usage: dev-exchange <tenant a|b> <role support_lead|support_agent> <task ref> [scope...]
 */
import { randomUUID } from 'node:crypto';
import { ALL_DEV_TOOLS, devExchange } from './devlib.js';

const [tenantShort = 'a', role = 'support_lead', taskRef = `ticket-${randomUUID()}`, ...scope] = process.argv.slice(2);
try {
  process.stdout.write((await devExchange(tenantShort, role, taskRef, scope.length ? scope : ALL_DEV_TOOLS)) + '\n');
} catch (e) {
  console.error((e as Error).message);
  process.exit(1);
}
