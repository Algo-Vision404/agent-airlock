import { createHmac, randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { activatePolicy, setAgentStatus } from '../src/admin.js';
import { jcs } from '../src/canonical.js';
import { open, seal } from '../src/crypto.js';
import { verifyChain } from '../src/ledger.js';
import { handleToolCall, type CallOutcome } from '../src/pipeline.js';
import { acceptVersion } from '../src/registry.js';
import { SlackNotifier } from '../src/slack.js';
import { createWorld, DEFAULT_POLICY, denial, events, type Actor, type World } from './helpers/world.js';

let w: World;
let slackApi: Server;
const slackPosts: { auth: string | undefined; body: Record<string, unknown> }[] = [];

beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl'), config: { driftCheckMaxAgeMs: 60_000 } });
  slackApi = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      slackPosts.push({ auth: req.headers['authorization'], body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => slackApi.listen(0, '127.0.0.1', r));
  w.deps.notifier = new SlackNotifier({
    botToken: 'xoxb-test-token',
    apiBase: `http://127.0.0.1:${(slackApi.address() as AddressInfo).port}`,
    channelFor: (t) => (t === 't-a' ? 'C_APPROVALS' : undefined),
    approvalsUrl: 'http://approvals.test',
  });
});
afterAll(async () => {
  slackApi.closeAllConnections();
  await new Promise<void>((r) => slackApi.close(() => r()));
  await w.close();
});

// ------------------------------------------------------------------ helpers

const refund = (payment_id: string, amount_minor: number) => ({ payment_id, amount_minor, currency: 'USD', reason: 'requested_by_customer' });
const refundsOn = (pid: string) => w.billing.refunds.filter((r) => r.payment_id === pid);
let seq = 0;
const freshTask = (a: Actor = w.a) => w.addTask(a, `p3-${++seq}`);
let payment = 40;
const freshPayment = () => `pay_bulk${payment++}`;

async function requestApproval(actor?: Actor, pid = freshPayment(), amount = 3000) {
  const t = actor ?? (await freshTask());
  const out = await handleToolCall(w.deps, await w.principal(t), 'refund_create', refund(pid, amount));
  expect(out).toMatchObject({ kind: 'pending' });
  const actionId = (out as { actionId: string }).actionId;
  const approvalId = (await w.db.owner.query<{ id: string }>('SELECT id FROM approvals WHERE action_id = $1', [actionId])).rows[0]!.id;
  return { t, pid, actionId, approvalId, out };
}
async function state(actionId: string) {
  return (await w.db.owner.query<{ state: string; deny_code: string | null }>('SELECT state, deny_code FROM actions WHERE id = $1', [actionId])).rows[0]!;
}
async function approvalStatus(id: string) {
  return (await w.db.owner.query<{ status: string }>('SELECT status FROM approvals WHERE id = $1', [id])).rows[0]!.status;
}
async function reserved(actionId: string) {
  return (await w.db.owner.query<{ status: string; amount_minor: number }>('SELECT status, amount_minor FROM budget_reservations WHERE action_id = $1', [actionId])).rows;
}
async function getPage(cookie: string | undefined, path: string) {
  const res = await fetch(`${w.approver.url}${path}`, { headers: cookie ? { cookie } : {} });
  return { status: res.status, html: await res.text(), headers: res.headers };
}
async function webDecide(cookie: string, approvalId: string, decision: 'approve' | 'reject', o: { csrf?: string; origin?: string } = {}) {
  const page = await getPage(cookie, `/approvals/${approvalId}`);
  const csrf = o.csrf ?? /name="csrf" value="([^"]+)"/.exec(page.html)?.[1] ?? 'none';
  const res = await fetch(`${w.approver.url}/approvals/${approvalId}/decision`, {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', origin: o.origin ?? 'http://approvals.test' },
    body: new URLSearchParams({ csrf, decision }).toString(),
  });
  return { status: res.status, html: await res.text() };
}
async function signIn(subject = 'alice@corp', tenant = 't-a') {
  const r = await w.approver.login(subject, tenant);
  expect(r.status).toBe(303);
  return r.cookie!;
}
function slackRequest(user: string, team: string, approvalId: string, action: 'airlock_approve' | 'airlock_reject', o: { ts?: number; secret?: string } = {}) {
  const payload = { type: 'block_actions', team: { id: team, domain: 'corp' }, user: { id: user, username: user, team_id: team },
    actions: [{ action_id: action, value: approvalId, type: 'button' }], response_url: 'https://hooks.slack.com/actions/T/1/x' };
  const body = new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
  const ts = String(o.ts ?? Math.floor(Date.now() / 1000));
  const sig = `v0=${createHmac('sha256', o.secret ?? w.approver.slackSecret).update(`v0:${ts}:${body}`).digest('hex')}`;
  return { body, headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-slack-request-timestamp': ts, 'x-slack-signature': sig } };
}
async function slack(req: ReturnType<typeof slackRequest>) {
  const res = await fetch(`${w.approver.url}/slack/interactions`, { method: 'POST', headers: req.headers, body: req.body });
  return { status: res.status, body: (await res.json().catch(() => ({}))) as { text?: string } };
}
async function dispatchOne(actionId: string): Promise<CallOutcome | undefined> {
  const out = await w.dispatcher.runOnce();
  return out.find((o) => o.actionId === actionId)?.outcome;
}

// ------------------------------------------------------------------ request side

describe('approval_required returns at once with a handle; nothing is sent', () => {
  it('reserves the budget, records a bound request, announces it in Slack, and the agent can check status', async () => {
    const t = await freshTask();
    const token = await w.tokenFor(t);
    const pid = freshPayment();
    const start = Date.now();
    const r = await w.call(token, 'refund_create', refund(pid, 3000));
    expect(Date.now() - start).toBeLessThan(3000); // not held open
    expect(r.isError).toBeFalsy();
    expect(denial(r)).toMatchObject({ decision: 'approval_required', action_id: expect.any(String) });
    const actionId = denial(r).action_id!;
    expect(refundsOn(pid)).toHaveLength(0);
    expect(await state(actionId)).toEqual({ state: 'pending_approval', deny_code: null });
    expect(await reserved(actionId)).toEqual(expect.arrayContaining([{ status: 'reserved', amount_minor: 3000 }]));

    // ledger: request recorded, no binding hash and no arguments in it
    const ev = (await events(w, 't-a')).filter((e) => e.action_id === actionId);
    expect(ev.map((e) => e.event_type)).toEqual(['action.decided', 'approval.requested']);
    const ap = (await w.db.owner.query<{ binding_hash: Buffer }>('SELECT binding_hash FROM approvals WHERE action_id = $1', [actionId])).rows[0]!;
    const ledger = JSON.stringify(await events(w, 't-a'));
    expect(ledger).not.toContain(ap.binding_hash.toString('hex'));
    expect(ledger).not.toContain(pid);

    // Slack got the exact canonical arguments and buttons bound to the approval id
    await new Promise((res) => setTimeout(res, 200));
    const post = slackPosts.at(-1)!;
    expect(post.auth).toBe('Bearer xoxb-test-token');
    const text = JSON.stringify(post.body);
    expect(text).toContain(jcs(refund(pid, 3000)).replace(/"/g, '\\"'));
    expect(text).toContain('airlock_approve');

    // status tool
    const s = await w.call(token, 'airlock_action_status', { action_id: actionId });
    expect(s.structuredContent).toMatchObject({ action_id: actionId, state: 'pending_approval', approval: 'pending', tool: 'refund_create' });
  });

  it('never offers an approve tool to the agent, and the MCP surface has no elicitation or input_required', async () => {
    const token = await w.tokenFor(await freshTask());
    expect(denial(await w.call(token, 'airlock_approve', { approval_id: randomUUID() })).code).toBe('TOOL_UNKNOWN');
    const res = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`, 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/list' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientInfo': { name: 'x', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} } } }),
    });
    const names = ((await res.json()) as { result: { tools: { name: string }[] } }).result.tools.map((t) => t.name);
    expect(names).toContain('airlock_action_status');
    expect(names.some((n) => /approve/.test(n))).toBe(false);
  });
});

// ------------------------------------------------------------------ the web page

describe('web approval', () => {
  // Regression: with `Referrer-Policy: no-referrer` real browsers post forms with `Origin: null`, so every
  // sign-in and decision from a browser was refused as Forbidden. Tests had set Origin by hand.
  it('serves a referrer policy under which browsers send the real Origin on form posts', async () => {
    const page = await getPage(undefined, '/login');
    expect(page.headers.get('referrer-policy')).toBe('same-origin');
  });

  it('accepts a browser-style sign-in and refuses an opaque (null) origin', async () => {
    const post = (headers: Record<string, string>, idToken: string) =>
      fetch(`${w.approver.url}/login`, {
        method: 'POST', redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
        body: new URLSearchParams({ tenant: 't-a', id_token: idToken }).toString(),
      });
    const browser = { origin: 'http://approvals.test', 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'navigate' };
    expect((await post(browser, await w.approver.idToken('alice@corp'))).status).toBe(303);
    expect((await post({ ...browser, origin: 'null' }, await w.approver.idToken('alice@corp'))).status).toBe(403);
    expect((await post({ ...browser, 'sec-fetch-site': 'cross-site' }, await w.approver.idToken('alice@corp'))).status).toBe(403);
  });

  it('shows the exact normalized arguments, escaped, with security headers', async () => {
    const pid = freshPayment();
    w.billing.payments.get(pid)!.customer_email = '<script>alert(1)</script>@example.com';
    const { approvalId } = await requestApproval(undefined, pid);
    const cookie = await signIn();
    const page = await getPage(cookie, `/approvals/${approvalId}`);
    expect(page.status).toBe(200);
    const canonical = jcs(refund(pid, 3000)).replace(/"/g, '&quot;');
    expect(page.html).toContain(canonical);
    expect(page.html).not.toContain('<script>');
    expect(page.html).toContain('&lt;script&gt;');
    expect(page.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.headers.get('x-frame-options')).toBe('DENY');
  });

  it('approve, then the dispatcher re-checks and sends exactly once; status returns the result', async () => {
    const { t, pid, actionId, approvalId } = await requestApproval();
    const cookie = await signIn();
    expect((await webDecide(cookie, approvalId, 'approve')).status).toBe(200);
    expect(await state(actionId)).toMatchObject({ state: 'authorized' });
    expect(refundsOn(pid)).toHaveLength(0); // approval alone sends nothing
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'ok' });
    expect(refundsOn(pid)).toHaveLength(1);
    expect(refundsOn(pid)[0]!.idempotency_key).toBe(actionId);
    expect(await approvalStatus(approvalId)).toBe('consumed');
    expect(await reserved(actionId)).toEqual(expect.arrayContaining([{ status: 'committed', amount_minor: 3000 }]));
    const ev = (await events(w, 't-a')).filter((e) => e.action_id === actionId).map((e) => e.event_type);
    expect(ev).toEqual(['action.decided', 'approval.requested', 'approval.granted', 'approval.consumed', 'action.intent', 'action.outcome']);
    const s = await w.call(await w.tokenFor(t), 'airlock_action_status', { action_id: actionId });
    expect(s.structuredContent).toMatchObject({ state: 'succeeded', approval: 'consumed', result: { payment_id: pid, amount_minor: 3000 } });
  });

  it('reject releases the budget and nothing is sent', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await webDecide(await signIn(), approvalId, 'reject')).status).toBe(200);
    expect(await state(actionId)).toMatchObject({ state: 'rejected' });
    expect(await reserved(actionId)).toEqual(expect.arrayContaining([{ status: 'released', amount_minor: 3000 }]));
    await dispatchOne(actionId);
    expect(refundsOn(pid)).toHaveLength(0);
  });

  it('refuses self-approval, approvers without the role, and approvers of another tenant', async () => {
    const { actionId, approvalId } = await requestApproval();
    // 'init-a' started the task. They are a registered approver with the right role, and still refused.
    const self = await w.approver.login('init-a', 't-a');
    expect(self.status).toBe(303);
    expect((await webDecide(self.cookie!, approvalId, 'approve')).html).toContain('you cannot approve it');
    expect((await webDecide(await signIn('nora@corp'), approvalId, 'approve')).html).toContain('do not hold the role');
    const bea = await signIn('bea@corp', 't-b');
    expect((await getPage(bea, `/approvals/${approvalId}`)).status).toBe(404);
    expect((await webDecide(bea, approvalId, 'approve', { csrf: 'x' })).status).toBe(403);
    expect(await state(actionId)).toMatchObject({ state: 'pending_approval' });
  });

  it('rejects a missing or wrong CSRF token, a cross-site origin, and no session', async () => {
    const { actionId, approvalId } = await requestApproval();
    const cookie = await signIn();
    expect((await webDecide(cookie, approvalId, 'approve', { csrf: 'wrong-token-wrong-token-wrong' })).status).toBe(403);
    expect((await webDecide(cookie, approvalId, 'approve', { origin: 'https://evil.example' })).status).toBe(403);
    const anon = await fetch(`${w.approver.url}/approvals/${approvalId}/decision`, { method: 'POST', body: 'decision=approve' });
    expect(anon.status).toBe(401);
    await anon.text();
    expect(await state(actionId)).toMatchObject({ state: 'pending_approval' });
  });

  it('A12: an agent token is useless on the approver surface', async () => {
    const agentToken = await w.tokenFor(w.a);
    const login = await fetch(`${w.approver.url}/login`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://approvals.test' },
      body: new URLSearchParams({ tenant: 't-a', id_token: agentToken }).toString(), redirect: 'manual',
    });
    expect(login.status).toBe(401);
    expect(login.headers.get('set-cookie')).toBeNull();
    await login.text();
    const bearer = await fetch(`${w.approver.url}/approvals`, { headers: { authorization: `Bearer ${agentToken}` } });
    expect(bearer.status).toBe(401);
    await bearer.text();
    // an IdP token minted for another audience (for example the token exchange) is not an approver login
    expect((await w.approver.login('alice@corp', 't-a', { aud: 'airlock-sts' })).status).toBe(401);
  });

  it('keeps the approver role away from actions, budgets and the ledger, and the gateway role away from decisions', async () => {
    await expect(w.db.approver.query('SELECT * FROM actions')).rejects.toThrow(/permission denied/);
    await expect(w.db.approver.query('SELECT * FROM ledger_events')).rejects.toThrow(/permission denied/);
    await expect(w.db.approver.query(`UPDATE approvals SET status = 'approved'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`SELECT decide_approval('t-a', $1, 'alice', 'approve', 'web')`, [randomUUID()])).rejects.toThrow(/permission denied/);
    // The gateway role can consume and void approvals, but never approve one or move its own action out of pending.
    const { actionId, approvalId } = await requestApproval();
    await expect(w.db.app.query(`UPDATE approvals SET status = 'approved' WHERE id = $1`, [approvalId])).rejects.toThrow(/not allowed for the runtime role/);
    await expect(w.db.app.query(`UPDATE actions SET state = 'authorized' WHERE id = $1`, [actionId])).rejects.toThrow(/only an approver decision/);
    expect(await state(actionId)).toMatchObject({ state: 'pending_approval' });
  });
});

// ------------------------------------------------------------------ A3

describe('A3: replayed, expired or altered-argument approvals are rejected', () => {
  it('replay: an approval is used once; deciding or dispatching again does nothing', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    const click = slackRequest('U_ALICE', 'T1', approvalId, 'airlock_approve');
    expect((await slack(click)).body.text).toMatch(/Approved/);
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'ok' });
    // the exact same signed Slack request again, and a web approval
    expect((await slack(click)).body.text).toBe('This approval is no longer open.');
    expect((await webDecide(await signIn(), approvalId, 'approve', { csrf: 'x' })).status).toBe(403);
    expect(await dispatchOne(actionId)).toBeUndefined();
    expect(refundsOn(pid)).toHaveLength(1);
  });

  it('two approvers at the same moment: exactly one decision is recorded', async () => {
    const { approvalId } = await requestApproval();
    const cookie = await signIn();
    const [web, sl] = await Promise.all([webDecide(cookie, approvalId, 'approve'), slack(slackRequest('U_ALICE', 'T1', approvalId, 'airlock_reject'))]);
    const okCount = [web.status === 200, /Approved|Rejected/.test(sl.body.text ?? '')].filter(Boolean).length;
    expect(okCount).toBe(1);
  });

  it('expired before a decision: the decision is refused and the budget released', async () => {
    const ttl = w.deps.config.approvalTtlMs;
    w.deps.config.approvalTtlMs = 800;
    let ids: Awaited<ReturnType<typeof requestApproval>>;
    try {
      ids = await requestApproval();
    } finally {
      w.deps.config.approvalTtlMs = ttl;
    }
    await new Promise((r) => setTimeout(r, 1000));
    expect((await webDecide(await signIn(), ids.approvalId, 'approve')).html).toMatch(/expired|no longer open/);
    await w.dispatcher.runOnce();
    expect(await state(ids.actionId)).toMatchObject({ state: 'expired' });
    expect(await approvalStatus(ids.approvalId)).toBe('expired');
    expect(await reserved(ids.actionId)).toEqual(expect.arrayContaining([{ status: 'released', amount_minor: 3000 }]));
    expect(refundsOn(ids.pid)).toHaveLength(0);
  });

  it('expired after approval but before dispatch: not sent', async () => {
    const ttl = w.deps.config.approvalTtlMs;
    w.deps.config.approvalTtlMs = 1500;
    let ids: Awaited<ReturnType<typeof requestApproval>>;
    try {
      ids = await requestApproval();
    } finally {
      w.deps.config.approvalTtlMs = ttl;
    }
    expect((await webDecide(await signIn(), ids.approvalId, 'approve')).status).toBe(200);
    await new Promise((r) => setTimeout(r, 1700));
    expect(await dispatchOne(ids.actionId)).toBeUndefined();
    expect(await state(ids.actionId)).toMatchObject({ state: 'expired' });
    expect(refundsOn(ids.pid)).toHaveLength(0);
  });

  it('altered arguments: even someone with database and key access cannot reuse the approval for other args', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await webDecide(await signIn(), approvalId, 'approve')).status).toBe(200);
    // A rogue superuser re-encrypts the stored arguments with a bigger amount, using the real subject key.
    const row = (await w.db.owner.query<{ primary_subject: string; args_ciphertext: Buffer }>('SELECT primary_subject, args_ciphertext FROM actions WHERE id = $1', [actionId])).rows[0]!;
    const wrapped = (await w.db.owner.query<{ wrapped_dek: Buffer }>('SELECT wrapped_dek FROM subjects WHERE pseudonym = $1', [row.primary_subject])).rows[0]!.wrapped_dek;
    const dek = await w.deps.keys.unwrap(wrapped);
    const args = JSON.parse(open(dek, row.args_ciphertext, `action:${actionId}`).toString('utf8'));
    expect(args.amount_minor).toBe(3000);
    const forged = seal(dek, Buffer.from(jcs({ ...args, amount_minor: 4999 }), 'utf8'), `action:${actionId}`);
    await w.db.owner.query('ALTER TABLE actions DISABLE TRIGGER actions_guard');
    try {
      await w.db.owner.query('UPDATE actions SET args_ciphertext = $2 WHERE id = $1', [actionId, forged]);
    } finally {
      await w.db.owner.query('ALTER TABLE actions ENABLE TRIGGER actions_guard');
    }
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'denied', code: 'APPROVAL_STALE' });
    expect(refundsOn(pid)).toHaveLength(0);
    expect(await state(actionId)).toMatchObject({ state: 'denied', deny_code: 'APPROVAL_STALE' });
  });

  it('a policy change after approval invalidates it', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await webDecide(await signIn(), approvalId, 'approve')).status).toBe(200);
    await activatePolicy(w.db.owner, 't-a', `${DEFAULT_POLICY}\n// tightened`, 'policy-admin@test');
    try {
      expect(await dispatchOne(actionId)).toMatchObject({ kind: 'denied', code: 'APPROVAL_STALE' });
    } finally {
      await activatePolicy(w.db.owner, 't-a', DEFAULT_POLICY, 'policy-admin@test');
    }
    expect(refundsOn(pid)).toHaveLength(0);
    expect(await approvalStatus(approvalId)).toBe('invalidated');
    expect(await reserved(actionId)).toEqual(expect.arrayContaining([{ status: 'released', amount_minor: 3000 }]));
  });

  it('a new tool version after approval invalidates it', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await webDecide(await signIn(), approvalId, 'approve')).status).toBe(200);
    // the upstream changes and a human accepts the new version
    const cur = (await w.db.owner.query<{ id: number }>(`SELECT id FROM tool_definitions WHERE gateway_name='refund_create' AND status='active'`)).rows[0]!.id;
    await w.db.owner.query(
      `INSERT INTO tool_definitions(server_id, name, gateway_name, version, input_schema, description, description_hash, contract_id, risk, category,
                                    identity_fields, dedupe_mode, reconciliation_spec, approval_role, status)
       SELECT server_id, name, gateway_name, version + 1, input_schema, description, description_hash, contract_id, risk, category,
              identity_fields, dedupe_mode, reconciliation_spec, approval_role, 'quarantined' FROM tool_definitions WHERE id = $1`, [cur]);
    const next = (await w.db.owner.query<{ id: number }>(`SELECT id FROM tool_definitions WHERE gateway_name='refund_create' AND status='quarantined' ORDER BY version DESC LIMIT 1`)).rows[0]!.id;
    await acceptVersion(w.db.owner, next, 'reviewer@test');
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'denied', code: 'APPROVAL_STALE' });
    expect(refundsOn(pid)).toHaveLength(0);
  });
});

// ------------------------------------------------------------------ re-checks and the kill switch

describe('re-checks before dispatching an approved action', () => {
  it('denies when the resource changed after approval (someone else refunded it)', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await webDecide(await signIn(), approvalId, 'approve')).status).toBe(200);
    w.billing.payments.get(pid)!.refunded_minor = 4000; // only 1,000 left
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'denied', code: 'RESOURCE_CONFLICT' });
    expect(refundsOn(pid)).toHaveLength(0);
    expect(await reserved(actionId)).toEqual(expect.arrayContaining([{ status: 'released', amount_minor: 3000 }]));
  });

  it('A10: the kill switch stops pending and approved-but-undispatched actions', async () => {
    await w.db.owner.query(`INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by) VALUES ('t-a','agent-k3','o','active','{}','{}','seed')`);
    const actor = await w.addTask({ ...w.a, agent: 'agent-k3' }, 'task-k3');
    await w.db.owner.query(`INSERT INTO budget_accounts(tenant_id, id, scope_type, scope_id, currency, period_start, period_end, limit_minor)
                            VALUES ('t-a','k3-usd','agent','agent-k3','USD', now() - interval '1 minute', now() + interval '1 day', 20000)`);
    const approved = await requestApproval(actor);
    const pending = await requestApproval(actor);
    expect((await webDecide(await signIn(), approved.approvalId, 'approve')).status).toBe(200);
    expect(await setAgentStatus(w.db.owner, 't-a', 'agent-k3', 'killed', 'oncall@test')).toBe(2);
    for (const x of [approved, pending]) {
      expect(await state(x.actionId)).toEqual({ state: 'denied', deny_code: 'AGENT_DISABLED' });
      expect(await approvalStatus(x.approvalId)).toBe('invalidated');
    }
    expect(await dispatchOne(approved.actionId)).toBeUndefined();
    expect(refundsOn(approved.pid)).toHaveLength(0);
    expect((await slack(slackRequest('U_ALICE', 'T1', pending.approvalId, 'airlock_approve'))).body.text).toBe('This approval is no longer open.');
  });
});

// ------------------------------------------------------------------ Slack

describe('Slack approvals', () => {
  it('approves from a signed request by a registered approver, then dispatches', async () => {
    const { pid, actionId, approvalId } = await requestApproval();
    expect((await slack(slackRequest('U_ALICE', 'T1', approvalId, 'airlock_approve'))).body.text).toMatch(/Approved by <@U_ALICE>/);
    expect(await dispatchOne(actionId)).toMatchObject({ kind: 'ok' });
    expect(refundsOn(pid)).toHaveLength(1);
    const g = (await events(w, 't-a')).find((e) => e.action_id === actionId && e.event_type === 'approval.granted')!;
    expect(g.payload).toMatchObject({ approver: 'alice', via: 'slack' });
  });

  it('refuses bad signatures, stale timestamps, unknown users and users without the role', async () => {
    const { actionId, approvalId } = await requestApproval();
    expect((await slack(slackRequest('U_ALICE', 'T1', approvalId, 'airlock_approve', { secret: 'wrong' }))).status).toBe(401);
    expect((await slack(slackRequest('U_ALICE', 'T1', approvalId, 'airlock_approve', { ts: Math.floor(Date.now() / 1000) - 600 }))).status).toBe(401);
    const tampered = slackRequest('U_NORA', 'T1', approvalId, 'airlock_approve');
    expect((await slack({ ...tampered, body: tampered.body.replace('U_NORA', 'U_ALICE') })).status).toBe(401);
    expect((await slack(slackRequest('U_STRANGER', 'T1', approvalId, 'airlock_approve'))).body.text).toBe('You are not an active approver.');
    expect((await slack(slackRequest('U_NORA', 'T1', approvalId, 'airlock_approve'))).body.text).toBe('You do not hold the role this approval needs.');
    expect((await slack(slackRequest('U_SELF', 'T1', approvalId, 'airlock_approve'))).body.text).toBe('You started this task, so you cannot approve it.');
    expect((await slack(slackRequest('U_BEA', 'T2', approvalId, 'airlock_approve'))).body.text).toBe('No such approval.');
    expect(await state(actionId)).toMatchObject({ state: 'pending_approval' });
  });
});

// ------------------------------------------------------------------ gateway tools for the agent

describe('airlock_action_status and airlock_request_repeat', () => {
  it('status is limited to the caller tenant, agent and task; others look like a missing id', async () => {
    const mine = await requestApproval();
    const other = await freshTask();
    const token = await w.tokenFor(other);
    const theirs = await w.call(token, 'airlock_action_status', { action_id: mine.actionId });
    const missing = await w.call(token, 'airlock_action_status', { action_id: randomUUID() });
    expect(denial(theirs)).toMatchObject({ decision: 'deny', code: 'ACTION_NOT_FOUND' });
    expect({ ...denial(theirs) }).toEqual({ ...denial(missing) });
    expect(denial(await w.call(await w.tokenFor(w.b), 'airlock_action_status', { action_id: mine.actionId })).code).toBe('ACTION_NOT_FOUND');
    expect(denial(await w.call(token, 'airlock_action_status', { action_id: mine.actionId, extra: 1 })).code).toBe('ARGS_INVALID');
  });

  it('status is rate limited per agent', async () => {
    const t = await freshTask(w.b);
    const token = await w.tokenFor(t);
    const results = await Promise.all(Array.from({ length: 30 }, () => w.call(token, 'airlock_action_status', { action_id: randomUUID() })));
    expect(results.some((r) => denial(r).code === 'RATE_LIMITED')).toBe(true);
  });

  it('repeat copies the original arguments, needs approval, and dispatches as a new action', async () => {
    const t = await freshTask();
    const pid = freshPayment();
    const first = await handleToolCall(w.deps, await w.principal(t), 'refund_create', refund(pid, 500));
    expect(first.kind).toBe('ok');
    const firstId = (first as { actionId: string }).actionId;
    await new Promise((r) => setTimeout(r, 1100)); // let the status rate limit refill
    const rep = await w.call(await w.tokenFor(t), 'airlock_request_repeat', { action_id: firstId });
    expect(denial(rep)).toMatchObject({ decision: 'approval_required' });
    const repeatId = denial(rep).action_id!;
    const row = (await w.db.owner.query('SELECT repeat_of, generation, force_reason FROM actions WHERE id = $1', [repeatId])).rows[0];
    expect(row).toEqual({ repeat_of: firstId, generation: 1, force_reason: 'repeat' });
    const approvalId = (await w.db.owner.query<{ id: string }>('SELECT id FROM approvals WHERE action_id = $1', [repeatId])).rows[0]!.id;
    const page = await getPage(await signIn(), `/approvals/${approvalId}`);
    expect(page.html).toContain('Earlier action (succeeded');
    expect((await webDecide(await signIn(), approvalId, 'approve')).status).toBe(200);
    expect(await dispatchOne(repeatId)).toMatchObject({ kind: 'ok' });
    expect(refundsOn(pid).map((r) => r.amount_minor)).toEqual([500, 500]);
    expect(refundsOn(pid).map((r) => r.idempotency_key)).toEqual([firstId, repeatId]);
  });

  it('repeat refuses an action from another task, a read, and an action that has not succeeded', async () => {
    const pending = await requestApproval();
    const other = await freshTask();
    await new Promise((r) => setTimeout(r, 1100));
    expect(denial(await w.call(await w.tokenFor(other), 'airlock_request_repeat', { action_id: pending.actionId })).code).toBe('ACTION_NOT_FOUND');
    expect(denial(await w.call(await w.tokenFor(pending.t), 'airlock_request_repeat', { action_id: pending.actionId })).code).toBe('ACTION_UNRESOLVED');
    const read = await handleToolCall(w.deps, await w.principal(other), 'ticket_get', { ticket_id: '1' });
    expect(denial(await w.call(await w.tokenFor(other), 'airlock_request_repeat', { action_id: (read as { actionId: string }).actionId })).code).toBe('ACTION_NOT_FOUND');
  });
});

// Runs last: every event written above, including those written inside SQL (approval granted, rejected
// and expired, kill-switch sweeps, a tenant halt), must be canonical and chain-verify.
describe('ledger after approvals, expiry, kill switch and halt', () => {
  it('verifies every tenant chain end to end', async () => {
    await w.db.owner.query(`SELECT set_tenant_status('t-b', 'halted', 'oncall@test')`);
    const types = (await w.db.owner.query<{ event_type: string }>('SELECT DISTINCT event_type FROM ledger_events')).rows.map((r) => r.event_type);
    expect(types).toEqual(expect.arrayContaining(['approval.granted', 'approval.rejected', 'approval.expired', 'agent.status_changed', 'tenant.status_changed']));
    for (const t of ['t-a', 't-b', '_system']) expect(await verifyChain(w.db.verifier, t)).toMatchObject({ ok: true });
  });
});