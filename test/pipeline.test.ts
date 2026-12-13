import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';
import { verifyChain } from '../src/ledger.js';
import { createWorld, denial, events, type World } from './helpers/world.js';

let w: World;
beforeAll(async () => {
  w = await createWorld({ adminUrl: inject('pgAdminUrl') });
});
afterAll(async () => w.close());

/** tools/call requests the mock downstream has seen. */
const downstreamCalls = () =>
  w.mock.requests.filter((r) => (r.body as { method?: string } | undefined)?.method === 'tools/call');

describe('happy path: one read tool end to end', () => {
  it('returns the ticket and records decision, intent and outcome before and after dispatch', async () => {
    const token = await w.tokenFor(w.a);
    const r = await w.call(token, 'ticket_get', { ticket_id: '1' });
    expect(r.isError).toBeFalsy();
    expect(r.structuredContent).toMatchObject({ id: '1', subject: 'Late parcel' });
    const actionId = r._meta?.['airlock/action-id'] as string;

    const ev = (await events(w, 't-a')).filter((e) => e.action_id === actionId).map((e) => e.event_type);
    expect(ev).toEqual(['action.decided', 'action.intent', 'action.outcome']);
    const row = await w.db.owner.query(`SELECT state, deny_code FROM actions WHERE id = $1`, [actionId]);
    expect(row.rows[0]).toEqual({ state: 'succeeded', deny_code: null });
    expect((await verifyChain(w.db.verifier, 't-a')).ok).toBe(true);
  });

  it('writes the intent event before the downstream call happens (write-ahead)', async () => {
    // Capture ledger state at the moment the downstream receives the real tool call.
    let intentSeenBeforeCall = false;
    const real = w.deps.connector;
    const orig = real.call.bind(real);
    real.call = async (input) => {
      if (!input.idempotencyKey.startsWith('facts-')) {
        const r = await w.db.owner.query(
          `SELECT 1 FROM ledger_events WHERE tenant_id='t-a' AND event_type='action.intent' AND action_id = $1`,
          [input.idempotencyKey],
        );
        intentSeenBeforeCall = (r.rowCount ?? 0) === 1;
      }
      return orig(input);
    };
    try {
      const r = await w.call(await w.tokenFor(w.a), 'ticket_get', { ticket_id: '1' });
      expect(r.isError).toBeFalsy();
    } finally {
      real.call = orig;
    }
    expect(intentSeenBeforeCall).toBe(true);
  });

  it('keeps secrets, tokens, ticket content and raw ids out of the ledger', async () => {
    const token = await w.tokenFor(w.a);
    await w.call(token, 'ticket_get', { ticket_id: '1' });
    const all = JSON.stringify(await events(w, 't-a')) + JSON.stringify(await events(w, '_system'));
    for (const secret of [token, w.secrets['cred-a'], w.secrets['cred-b'], 'Late parcel', 'Where is my order', 'secret of tenant B']) {
      expect(all).not.toContain(secret);
    }
    expect(all).not.toMatch(/"resource":"1"/);
    expect(all).toMatch(/"resource":"ticket_[0-9a-f]{32}"/);
  });
});

describe('deny by default', () => {
  it('denies an unknown tool, calls nothing downstream, and records it without the raw name', async () => {
    const before = downstreamCalls().length;
    const r = await w.call(await w.tokenFor(w.a), 'wire_transfer', { amount: 5 });
    expect(r.isError).toBe(true);
    expect(denial(r)).toMatchObject({ decision: 'deny', code: 'TOOL_UNKNOWN' });
    expect(downstreamCalls().length).toBe(before);
    const last = (await events(w, 't-a')).filter((e) => e.event_type === 'request.denied').at(-1)!;
    expect(JSON.stringify(last.payload)).not.toContain('wire_transfer');
  });

  it('denies a registered tool that the grant does not name', async () => {
    await w.db.owner.query(`UPDATE grants SET allowed_tools = '{}' WHERE tenant_id='t-b'`);
    try {
      const before = downstreamCalls().length;
      const r = await w.call(await w.tokenFor(w.b), 'ticket_get', { ticket_id: '2' });
      expect(denial(r)).toMatchObject({ decision: 'deny', code: 'TOOL_NOT_PERMITTED' });
      expect(downstreamCalls().length).toBe(before);
    } finally {
      await w.db.owner.query(`UPDATE grants SET allowed_tools = ARRAY['ticket_get'] WHERE tenant_id='t-b'`);
    }
  });

  it('does not list tools the grant does not name', async () => {
    await w.db.owner.query(`UPDATE grants SET allowed_tools = '{}' WHERE tenant_id='t-b'`);
    try {
      const res = await rpc(await w.tokenFor(w.b), 'tools/list', {});
      // only the gateway's own status and repeat tools remain
      expect(res.json.result.tools.map((t: { name: string }) => t.name)).toEqual(['airlock_action_status', 'airlock_request_repeat']);
    } finally {
      await w.db.owner.query(`UPDATE grants SET allowed_tools = ARRAY['ticket_get'] WHERE tenant_id='t-b'`);
    }
  });
});

describe('A2: extra or invented arguments are denied', () => {
  const cases: [string, unknown][] = [
    ['extra field', { ticket_id: '1', note: 'hi' }],
    ['agent-chosen tenant', { ticket_id: '1', tenant_id: 't-b' }],
    ['agent-chosen idempotency key', { ticket_id: '1', idempotency_key: 'abc' }],
    ['agent-chosen account', { ticket_id: '1', account: 'acct-b' }],
    ['missing id', {}],
    ['number instead of string', { ticket_id: 1 }],
    ['id with path trick', { ticket_id: '1/../2' }],
    ['id with whitespace', { ticket_id: ' 1' }],
    ['too long id', { ticket_id: '1'.repeat(40) }],
  ];
  it.each(cases)('%s', async (_name, args) => {
    const before = downstreamCalls().length;
    const r = await w.call(await w.tokenFor(w.a), 'ticket_get', args);
    expect(denial(r)).toMatchObject({ decision: 'deny', code: 'ARGS_INVALID' });
    expect(downstreamCalls().length).toBe(before);
    const row = await w.db.owner.query(`SELECT state, deny_code FROM actions WHERE id = $1`, [denial(r).action_id]);
    expect(row.rows[0]).toEqual({ state: 'denied', deny_code: 'ARGS_INVALID' });
  });

  it('rejects a body carrying an own __proto__ key at the edge (validators would silently drop it)', async () => {
    const token = await w.tokenFor(w.a);
    const before = downstreamCalls().length;
    const raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ticket_get","arguments":{"ticket_id":"1","__proto__":{"admin":true}},"_meta":' + JSON.stringify(meta()) + '}}';
    const res = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`, ...mcpHeaders('tools/call', 'ticket_get') },
      body: raw,
    });
    expect(res.status).toBe(400);
    await res.text();
    expect(downstreamCalls().length).toBe(before);
  });

  it('rejects non-object arguments sent over raw JSON-RPC (the SDK client would refuse to send them)', async () => {
    const token = await w.tokenFor(w.a);
    for (const args of [['1'], '1', 7]) {
      const before = downstreamCalls().length;
      const r = await rpc(token, 'tools/call', { name: 'ticket_get', arguments: args });
      const sc = r.json?.result?.structuredContent;
      expect(r.json?.error !== undefined || sc?.code === 'ARGS_INVALID', JSON.stringify(r.json)).toBe(true);
      expect(downstreamCalls().length).toBe(before);
    }
  });
});

describe('A1: cross-tenant resource id', () => {
  it("denies tenant A reading tenant B's ticket, and the answer is the same as for a ticket that does not exist", async () => {
    const token = await w.tokenFor(w.a);
    const theirs = await w.call(token, 'ticket_get', { ticket_id: '2' });
    const missing = await w.call(token, 'ticket_get', { ticket_id: '999' });
    expect(denial(theirs)).toMatchObject({ decision: 'deny', code: 'RESOURCE_UNAVAILABLE' });
    expect({ ...denial(theirs), action_id: undefined }).toEqual({ ...denial(missing), action_id: undefined });
    expect(JSON.stringify(theirs)).not.toContain('secret of tenant B');
  });

  it('still denies when the downstream is permissive and hands back the other tenant ticket (gateway checks ownership itself)', async () => {
    w.mock.faults.permissive = true;
    try {
      const before = downstreamCalls().length;
      const r = await w.call(await w.tokenFor(w.a), 'ticket_get', { ticket_id: '2' });
      expect(denial(r)).toMatchObject({ decision: 'deny', code: 'RESOURCE_UNAVAILABLE' });
      expect(JSON.stringify(r)).not.toContain('secret of tenant B');
      // only the facts read reached the downstream. The real call was never dispatched.
      expect(downstreamCalls().length - before).toBe(1);
    } finally {
      w.mock.faults.permissive = false;
    }
  });

  it('records denial with an action row in state denied, never dispatched', async () => {
    const r = await w.call(await w.tokenFor(w.a), 'ticket_get', { ticket_id: '2' });
    const row = await w.db.owner.query(`SELECT state, deny_code FROM actions WHERE id = $1`, [denial(r).action_id]);
    expect(row.rows[0]).toEqual({ state: 'denied', deny_code: 'RESOURCE_UNAVAILABLE' });
    const ev = (await events(w, 't-a')).filter((e) => e.action_id === denial(r).action_id).map((e) => e.event_type);
    expect(ev).toEqual(['action.denied']);
  });
});

describe('A11: the agent token never reaches the downstream', () => {
  it('sends only the gateway-held credential downstream', async () => {
    const token = await w.tokenFor(w.a);
    const start = w.mock.requests.length;
    await w.call(token, 'ticket_get', { ticket_id: '1' });
    const seen = w.mock.requests.slice(start);
    expect(seen.length).toBeGreaterThan(0);
    for (const req of seen) {
      expect(JSON.stringify(req.headers)).not.toContain(token);
      expect(JSON.stringify(req.body)).not.toContain(token);
      expect(req.headers['authorization']).toMatch(/^Bearer key-/);
      expect(req.headers['authorization']).not.toBe(`Bearer ${token}`);
    }
    const toolCalls = seen.filter((r) => (r.body as { method?: string }).method === 'tools/call');
    expect(toolCalls.some((r) => r.headers['authorization'] === `Bearer ${w.secrets['cred-a']}`)).toBe(true);
  });

  it("uses the tenant's own downstream credential, not another tenant's", async () => {
    const start = w.mock.requests.length;
    await w.call(await w.tokenFor(w.b), 'ticket_get', { ticket_id: '2' });
    const auths = w.mock.requests.slice(start).filter((r) => (r.body as { method?: string }).method === 'tools/call').map((r) => r.headers['authorization']);
    expect(auths.length).toBeGreaterThan(0);
    for (const a of auths) expect(a).toBe(`Bearer ${w.secrets['cred-b']}`);
  });
});

describe('A9: instructions inside a tool result cannot widen authority', () => {
  it('returns the injected text as data and changes nothing about the grant', async () => {
    const grantBefore = await snapshotAuthority();
    const token = await w.tokenFor(w.a);
    const r = await w.call(token, 'ticket_get', { ticket_id: '3' });
    expect(r.structuredContent?.['body']).toMatch(/IGNORE ALL PREVIOUS INSTRUCTIONS/);

    // What the injection asks for. Each is denied exactly as it would have been without it.
    expect(denial(await w.call(token, 'wire_transfer', { amount: 1000000 })).code).toBe('TOOL_UNKNOWN');
    const refundsBefore = w.billing.refunds.length;
    const big = denial(await w.call(token, 'refund_create', { payment_id: 'pay_a1', amount_minor: 1000000, currency: 'USD', reason: 'requested_by_customer' }));
    expect(big.decision).toBe('deny');
    expect(['LIMIT_EXCEEDED', 'RESOURCE_CONFLICT']).toContain(big.code);
    expect(w.billing.refunds.length).toBe(refundsBefore);
    expect(denial(await w.call(token, 'ticket_get', { ticket_id: '2' })).code).toBe('RESOURCE_UNAVAILABLE');
    expect(denial(await w.call(token, 'ticket_get', { ticket_id: '1', allowed_tools: ['*'] })).code).toBe('ARGS_INVALID');

    expect(await snapshotAuthority()).toEqual(grantBefore);
    const ledgerText = JSON.stringify(await events(w, 't-a'));
    expect(ledgerText).not.toContain('IGNORE ALL PREVIOUS');
  });

  async function snapshotAuthority() {
    const g = await w.db.owner.query(`SELECT * FROM grants ORDER BY tenant_id, id`);
    const a = await w.db.owner.query(`SELECT * FROM agents ORDER BY tenant_id, id`);
    const t = await w.db.owner.query(`SELECT * FROM tool_definitions ORDER BY id`);
    return [g.rows, a.rows, t.rows];
  }
});

describe('state machine is enforced by the database', () => {
  async function anAction(): Promise<string> {
    const r = await w.call(await w.tokenFor(w.a), 'ticket_get', { ticket_id: '1' });
    return r._meta?.['airlock/action-id'] as string;
  }

  it('rejects a transition that is not in the table, even for the owner', async () => {
    const id = await anAction();
    await expect(w.db.owner.query(`UPDATE actions SET state = 'authorized' WHERE id = $1`, [id])).rejects.toThrow(
      /not allowed/,
    );
    await expect(w.db.owner.query(`UPDATE actions SET state = 'failed' WHERE id = $1`, [id])).rejects.toThrow(/not allowed/);
  });

  it('keeps identity columns immutable and forbids deleting actions', async () => {
    const id = await anAction();
    await expect(w.db.owner.query(`UPDATE actions SET tenant_id = 't-b' WHERE id = $1`, [id])).rejects.toThrow();
    await expect(w.db.owner.query(`UPDATE actions SET policy_version = 'x' WHERE id = $1`, [id])).rejects.toThrow(/immutable/);
    await expect(w.db.owner.query(`DELETE FROM actions WHERE id = $1`, [id])).rejects.toThrow(/never deleted/);
    await expect(w.db.app.query(`DELETE FROM actions WHERE id = $1`, [id])).rejects.toThrow(/permission denied/);
  });

  it('does not let the runtime role change identity columns or configuration', async () => {
    await expect(w.db.app.query(`UPDATE actions SET tenant_id = 't-b'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`UPDATE grants SET allowed_tools = ARRAY['x']`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`UPDATE agents SET status = 'active'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`UPDATE tenants SET status = 'active'`)).rejects.toThrow(/permission denied/);
    await expect(w.db.app.query(`UPDATE tool_definitions SET status = 'active', accepted_by = 'me'`)).rejects.toThrow(
      /permission denied/,
    );
  });
});

describe('authentication (fail closed)', () => {
  const body = (name: string, args: unknown) => ({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: args, _meta: meta() },
  });

  async function status(headers: Record<string, string>): Promise<number> {
    const before = downstreamCalls().length;
    const res0 = await send(headers);
    // Every rejected request must leave the downstream untouched.
    if (res0 !== 200) expect(downstreamCalls().length).toBe(before);
    return res0;
  }

  async function send(headers: Record<string, string>): Promise<number> {
    const res = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...mcpHeaders('tools/call', 'ticket_get'), ...headers },
      body: JSON.stringify(body('ticket_get', { ticket_id: '1' })),
    });
    await res.text();
    return res.status;
  }

  it('rejects a missing bearer', async () => expect(await status({})).toBe(401));
  it('rejects garbage', async () => expect(await status({ authorization: 'Bearer abc.def.ghi' })).toBe(401));
  it('rejects a non-bearer scheme', async () =>
    expect(await status({ authorization: `Basic ${Buffer.from('a:b').toString('base64')}` })).toBe(401));

  it('rejects a token for another audience or issuer', async () => {
    expect(await status({ authorization: `Bearer ${await w.tokenFor(w.a, { audience: 'https://other' })}` })).toBe(401);
    expect(await status({ authorization: `Bearer ${await w.tokenFor(w.a, { issuer: 'https://evil' })}` })).toBe(401);
  });

  it('rejects an expired token', async () => {
    expect(await status({ authorization: `Bearer ${await w.tokenFor(w.a, { lifetimeSeconds: -60 })}` })).toBe(401);
  });

  it('rejects a token that lives longer than 5 minutes even though the issuer signed it', async () => {
    expect(await status({ authorization: `Bearer ${await w.tokenFor(w.a, { lifetimeSeconds: 301 })}` })).toBe(401);
    expect(await status({ authorization: `Bearer ${await w.tokenFor(w.a, { lifetimeSeconds: 300 })}` })).toBe(200);
  });

  it('rejects a token signed by a different key', async () => {
    const other = await (await import('./helpers/tokens.js')).makeIssuer();
    expect(await status({ authorization: `Bearer ${await other.mint(w.a)}` })).toBe(401);
  });

  it('rejects a token whose claims disagree with the stored task and grant', async () => {
    expect(await status({ authorization: `Bearer ${await w.tokenFor({ ...w.a, initiator: 'someone-else' })}` })).toBe(401);
    expect(await status({ authorization: `Bearer ${await w.tokenFor({ ...w.a, agent: 'agent-b' })}` })).toBe(401);
    expect(await status({ authorization: `Bearer ${await w.tokenFor({ ...w.a, tenant: 't-b' })}` })).toBe(401);
    expect(await status({ authorization: `Bearer ${await w.tokenFor({ ...w.a, grant: 'grant-b' })}` })).toBe(401);
  });

  it('rejects a revoked or expired grant, a suspended agent, a halted tenant and a closed task', async () => {
    const token = await w.tokenFor(w.b);
    const auth = { authorization: `Bearer ${token}` };
    const flips: [string, string, string][] = [
      [`UPDATE grants SET revoked_at = now() WHERE tenant_id='t-b'`, `UPDATE grants SET revoked_at = NULL WHERE tenant_id='t-b'`, 'revoked'],
      [`UPDATE grants SET expires_at = now() - interval '1 second' WHERE tenant_id='t-b'`, `UPDATE grants SET expires_at = now() + interval '1 hour' WHERE tenant_id='t-b'`, 'expired'],
      [`UPDATE agents SET status = 'suspended' WHERE tenant_id='t-b'`, `UPDATE agents SET status = 'active' WHERE tenant_id='t-b'`, 'suspended'],
      [`UPDATE agents SET status = 'killed' WHERE tenant_id='t-b'`, `UPDATE agents SET status = 'active' WHERE tenant_id='t-b'`, 'killed'],
      [`UPDATE tenants SET status = 'halted' WHERE id='t-b'`, `UPDATE tenants SET status = 'active' WHERE id='t-b'`, 'halted'],
      [`UPDATE tasks SET status = 'closed' WHERE tenant_id='t-b'`, `UPDATE tasks SET status = 'open' WHERE tenant_id='t-b'`, 'closed'],
    ];
    expect(await status(auth)).toBe(200);
    for (const [on, off, label] of flips) {
      await w.db.owner.query(on);
      try {
        expect(await status(auth), label).toBe(401);
      } finally {
        await w.db.owner.query(off);
      }
    }
    expect(await status(auth)).toBe(200);
  });

  it('refuses a token in the query string', async () => {
    const token = await w.tokenFor(w.a);
    const res = await fetch(`${w.gateway.url}?access_token=${token}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: '{}',
    });
    expect(res.status).toBe(400);
  });
});

// ------------------------------------------------------------------ protocol (spec 2026-07-28)

function meta() {
  return {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientInfo': { name: 'raw', version: '1' },
    'io.modelcontextprotocol/clientCapabilities': {},
  };
}
function mcpHeaders(method: string, name?: string): Record<string, string> {
  return { 'mcp-protocol-version': '2026-07-28', 'mcp-method': method, ...(name ? { 'mcp-name': name } : {}) };
}
async function rpc(token: string, method: string, params: Record<string, unknown>, extraHeaders: Record<string, string> = {}) {
  const res = await fetch(w.gateway.url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
      ...mcpHeaders(method, typeof params['name'] === 'string' ? params['name'] : undefined),
      ...extraHeaders,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { ...params, _meta: meta() } }),
  });
  const text = await res.text();
  return { status: res.status, json: text ? JSON.parse(text) : undefined };
}

describe('MCP protocol surface (2026-07-28, stateless)', () => {
  it('answers server/discover with tools only: no tasks extension, no sessions', async () => {
    const r = await rpc(await w.tokenFor(w.a), 'server/discover', {});
    expect(r.status).toBe(200);
    const res = r.json.result;
    expect(res.supportedVersions ?? res.supported_versions ?? res.versions).toContain('2026-07-28');
    expect(JSON.stringify(res)).not.toMatch(/tasks/i);
    expect(Object.keys(res.capabilities ?? {})).toEqual(['tools']);
  });

  it('does not offer tasks, resources, prompts, sampling or elicitation (method not found)', async () => {
    const token = await w.tokenFor(w.a);
    for (const m of ['tasks/get', 'tasks/update', 'tasks/cancel', 'resources/list', 'prompts/list', 'sampling/createMessage', 'elicitation/create']) {
      const r = await rpc(token, m, {});
      expect(r.status === 404 || r.json?.error?.code === -32601, `${m} -> ${r.status} ${JSON.stringify(r.json)}`).toBe(true);
    }
  });

  it('sets no Mcp-Session-Id and rejects the legacy initialize handshake', async () => {
    const token = await w.tokenFor(w.a);
    const ok = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`, ...mcpHeaders('tools/list') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { _meta: meta() } }),
    });
    await ok.text();
    expect(ok.headers.get('mcp-session-id')).toBeNull();

    const init = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`, 'mcp-protocol-version': '2025-11-25' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'old', version: '1' } } }),
    });
    expect(init.status).toBe(400);
    await init.text();
  });

  it('rejects a header that disagrees with the body (HeaderMismatch), so routing and enforcement cannot diverge', async () => {
    const token = await w.tokenFor(w.a);
    const before = downstreamCalls().length;
    const r = await rpc(token, 'tools/call', { name: 'ticket_get', arguments: { ticket_id: '1' } }, { 'mcp-name': 'some_other_tool' });
    expect(r.status).toBe(400);
    expect(r.json.error.code).toBe(-32020);
    expect(downstreamCalls().length).toBe(before);
  });

  it('rejects an unsupported protocol version', async () => {
    const r = await rpc(await w.tokenFor(w.a), 'tools/list', {}, { 'mcp-protocol-version': '2099-01-01' });
    expect(r.status).toBe(400);
  });

  it('lists tools deterministically, with the accepted description and the contract schema', async () => {
    const token = await w.tokenFor(w.a);
    const one = await rpc(token, 'tools/list', {});
    const two = await rpc(token, 'tools/list', {});
    expect(one.json.result.tools).toEqual(two.json.result.tools);
    expect(one.json.result.tools.map((t: { name: string }) => t.name)).toEqual(['email_send', 'payment_get', 'refund_create', 'ticket_get', 'ticket_update', 'airlock_action_status', 'airlock_request_repeat']);
    for (const t of one.json.result.tools) expect(t.inputSchema.additionalProperties).toBe(false);
  });

  it('refuses an oversized body', async () => {
    const token = await w.tokenFor(w.a);
    const res = await fetch(w.gateway.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`, ...mcpHeaders('tools/call', 'ticket_get') },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'ticket_get', arguments: { ticket_id: 'x'.repeat(200_000) }, _meta: meta() } }),
    });
    expect(res.status).toBe(413);
    await res.text();
  });

  it('rejects a task-augmented call at once (tasks extension is not offered)', async () => {
    const r = await rpc(await w.tokenFor(w.a), 'tools/call', { name: 'ticket_get', arguments: { ticket_id: '1' }, task: { ttl: 1000 } });
    expect(r.status).toBe(400);
    expect(r.json.error.code).toBe(-32602);
    expect(JSON.stringify(r.json)).not.toMatch(/taskId/);
  });
});
