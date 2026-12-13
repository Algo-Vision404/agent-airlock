/**
 * Approver surface (invariant 6): a separate listener, database role and login from the agent path.
 *   - Web: an approver logs in with an ID token from a registered approver IdP, gets a short session cookie,
 *     sees the exact normalized arguments, and approves or rejects with a CSRF-protected form.
 *   - Slack: signed interaction requests from the configured Slack app; the clicking Slack user must be a
 *     registered approver.
 * Agent tokens are not accepted anywhere here: the only credentials are approver IdP tokens, sessions
 * created from them, and Slack's request signature.
 *
 * Every decision goes through decide_approval() in the database, which checks role, separation of duties,
 * expiry and state under row locks.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createLocalJWKSet, decodeJwt, jwtVerify, type JWK } from 'jose';
import { openDisplay, type ApprovalDisplay } from './approvals.js';
import type { KeyService } from './crypto.js';
import type { Pool } from './db.js';
import { APPROVE_ACTION, REJECT_ACTION, verifySlackSignature } from './slack.js';

export interface ApproverOptions {
  pool: Pool;
  keys: KeyService;
  /** Public origin of this service, e.g. https://approvals.example.com. Used for Origin checks and links. */
  publicOrigin: string;
  sessionTtlSeconds?: number;
  /** Max age of an ID token presented at login. */
  loginTokenMaxAgeSeconds?: number;
  /** Set false only for plain-http tests: drops `Secure` and the `__Host-` prefix. */
  secureCookies?: boolean;
  slack?: {
    signingSecret: string;
    /** Only response_url values with this origin are called back (prevents using us to make requests elsewhere). */
    responseUrlOrigin?: string;
    fetchImpl?: typeof fetch;
  };
  log?: (event: string, fields: Record<string, string>) => void;
}

const DECISION_TEXT: Record<string, string> = {
  ok: 'Recorded.',
  NOT_FOUND: 'No such approval.',
  NOT_PENDING: 'This approval is no longer open.',
  APPROVER_INACTIVE: 'You are not an active approver.',
  ROLE_MISSING: 'You do not hold the role this approval needs.',
  INITIATOR_UNKNOWN: 'The requester could not be verified, so no one can approve this.',
  SELF_APPROVAL: 'You started this task, so you cannot approve it.',
  EXPIRED: 'This approval has expired.',
  BAD_REQUEST: 'Bad request.',
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function esc(s: unknown): string {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

interface Session {
  tenant: string;
  approver: string;
  csrf: string;
}

export function createApproverServer(o: ApproverOptions): Server {
  const ttl = o.sessionTtlSeconds ?? 15 * 60;
  const secure = o.secureCookies ?? true;
  const cookieName = secure ? '__Host-airlock-approver' : 'airlock-approver';
  const origin = new URL(o.publicOrigin).origin;
  const log = o.log ?? (() => {});

  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'x-content-type-options': 'nosniff',
    // Not 'no-referrer': with it, browsers send `Origin: null` on same-site form posts, which the origin
    // check must refuse. 'same-origin' still keeps approval URLs from leaking to other sites.
    'referrer-policy': 'same-origin',
    'x-frame-options': 'DENY',
  };
  const page = (res: ServerResponse, status: number, title: string, body: string, extra: Record<string, string> = {}) =>
    void res.writeHead(status, { ...headers, ...extra }).end(`<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title></head><body><h1>${esc(title)}</h1>${body}</body></html>`);

  async function readBody(req: IncomingMessage, max = 64 * 1024): Promise<string | undefined> {
    const chunks: Buffer[] = [];
    let n = 0;
    for await (const c of req) {
      n += (c as Buffer).length;
      if (n > max) return undefined;
      chunks.push(c as Buffer);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async function session(req: IncomingMessage): Promise<Session | undefined> {
    const raw = (req.headers['cookie'] ?? '').split(';').map((s) => s.trim()).find((s) => s.startsWith(`${cookieName}=`))?.slice(cookieName.length + 1);
    if (!raw || !/^[A-Za-z0-9_-]{43}$/.test(raw)) return undefined;
    const r = await o.pool.query<{ tenant_id: string; approver_id: string; csrf_token: string }>(
      `SELECT s.tenant_id, s.approver_id, s.csrf_token FROM approver_sessions s
         JOIN approvers a ON a.tenant_id = s.tenant_id AND a.id = s.approver_id AND a.status = 'active'
        WHERE s.token_hash = $1 AND s.expires_at > now()`,
      [createHash('sha256').update(raw).digest()],
    );
    const row = r.rows[0];
    return row ? { tenant: row.tenant_id, approver: row.approver_id, csrf: row.csrf_token } : undefined;
  }

  /** Cross-site requests cannot carry our SameSite=Strict cookie; these checks make that explicit. */
  function sameOrigin(req: IncomingMessage): boolean {
    const o2 = req.headers['origin'];
    const site = req.headers['sec-fetch-site'];
    let why: string | undefined;
    if (typeof o2 === 'string' && o2 !== origin) why = o2 === 'null' ? 'origin_null' : 'origin_mismatch';
    else if (typeof site === 'string' && site !== 'same-origin' && site !== 'none') why = 'cross_site';
    if (why) log('approver_request_refused', { reason: why, path: (req.url ?? '').split('?')[0] ?? '' });
    return !why;
  }

  async function login(req: IncomingMessage, res: ServerResponse) {
    if (!sameOrigin(req)) return page(res, 403, 'Forbidden', '');
    const form = new URLSearchParams((await readBody(req)) ?? '');
    const tenant = form.get('tenant') ?? '';
    const token = form.get('id_token') ?? '';
    let iss = '';
    try {
      iss = String(decodeJwt(token).iss ?? '');
    } catch {
      /* fall through */
    }
    const idp = (
      await o.pool.query<{ issuer: string; audience: string; jwks: { keys: JWK[] } }>(
        'SELECT issuer, audience, jwks FROM approver_idps WHERE tenant_id = $1 AND issuer = $2',
        [tenant, iss],
      )
    ).rows[0];
    const refuse = (why: string) => {
      log('approver_login_refused', { reason: why });
      return page(res, 401, 'Not signed in', '<p>Sign-in failed.</p>');
    };
    if (!idp) return refuse('unknown_issuer'); // an Airlock agent token lands here: its issuer is not an approver IdP
    let sub: string;
    try {
      const { payload } = await jwtVerify(token, createLocalJWKSet(idp.jwks), {
        issuer: idp.issuer,
        audience: idp.audience,
        algorithms: ['EdDSA', 'ES256', 'RS256'],
        requiredClaims: ['exp', 'iat', 'sub'],
        maxTokenAge: o.loginTokenMaxAgeSeconds ?? 600,
        clockTolerance: 5,
      });
      sub = String(payload.sub);
    } catch (e) {
      return refuse((e as { code?: string }).code ?? 'invalid_token');
    }
    const who = (
      await o.pool.query<{ id: string }>(
        `SELECT id FROM approvers WHERE tenant_id = $1 AND idp_issuer = $2 AND idp_subject = $3 AND status = 'active'`,
        [tenant, idp.issuer, sub],
      )
    ).rows[0];
    if (!who) return refuse('not_an_approver');
    const value = randomBytes(32).toString('base64url');
    const csrf = randomBytes(24).toString('base64url');
    await o.pool.query(
      `INSERT INTO approver_sessions(token_hash, tenant_id, approver_id, csrf_token, expires_at) VALUES ($1,$2,$3,$4, now() + make_interval(secs => $5))`,
      [createHash('sha256').update(value).digest(), tenant, who.id, csrf, ttl],
    );
    const cookie = `${cookieName}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${ttl}${secure ? '; Secure' : ''}`;
    res.writeHead(303, { location: '/approvals', 'set-cookie': cookie, 'cache-control': 'no-store' }).end();
  }

  function renderDisplay(d: ApprovalDisplay): string {
    const row = (k: string, v: unknown) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`;
    return `
<table>
${row('Tool', `${d.tool} (version ${d.tool_version}, ${d.risk})`)}
${row('Tool description (as accepted)', d.tool_description)}
${row(d.resource.kind, d.resource.id)}
${row('Customer', d.customer ?? 'unknown')}
${d.amount ? row('Amount', `${(d.amount.minor / 100).toFixed(2)} ${d.amount.currency} (${d.amount.minor} minor units)`) : ''}
${row('Why a human is needed', d.reason)}
${row('Requested by', `agent ${d.requested_by.agent}, task ${d.requested_by.task}, for ${d.requested_by.initiator_login ?? d.requested_by.initiator}`)}
${row('Expires', d.expires_at)}
${row('Policy version', d.policy_version.slice(0, 16))}
</table>
<h2>Exact arguments that will be sent</h2>
<pre>${esc(d.args_canonical)}</pre>
<h2>Resource as read just now</h2>
<pre>${esc(JSON.stringify(d.resource.facts, null, 2))}</pre>
${d.earlier ? `<h2>Earlier action (${esc(d.earlier.state)}, ${esc(d.earlier.at)})</h2><pre>${esc(d.earlier.args_canonical ?? '(arguments not available)')}</pre>` : ''}
<p>Nothing above was written by the agent in free text. The agent cannot see or answer this page.</p>`;
  }

  async function view(s: Session, id: string): Promise<{ display: ApprovalDisplay; status: string; actionState: string } | undefined> {
    const r = (
      await o.pool.query<{ status: string; display_ciphertext: Buffer; wrapped_dek: Buffer | null; action_state: string }>(
        'SELECT status, display_ciphertext, wrapped_dek, action_state FROM approval_view($1, $2)',
        [s.tenant, id],
      )
    ).rows[0];
    if (!r?.wrapped_dek) return undefined;
    return { display: openDisplay(await o.keys.unwrap(r.wrapped_dek), id, r.display_ciphertext), status: r.status, actionState: r.action_state };
  }

  async function slack(req: IncomingMessage, res: ServerResponse) {
    const json = (status: number, body: unknown) => void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (!o.slack) return json(404, {});
    const raw = await readBody(req, 128 * 1024);
    const ts = req.headers['x-slack-request-timestamp'];
    const sig = req.headers['x-slack-signature'];
    if (raw === undefined || !verifySlackSignature(o.slack.signingSecret, raw, typeof ts === 'string' ? ts : undefined, typeof sig === 'string' ? sig : undefined)) {
      log('slack_refused', { reason: 'signature' });
      return json(401, {});
    }
    let payload: { type?: string; team?: { id?: string }; user?: { id?: string; team_id?: string }; actions?: { action_id?: string; value?: string }[]; response_url?: string };
    try {
      payload = JSON.parse(new URLSearchParams(raw).get('payload') ?? '');
    } catch {
      return json(400, {});
    }
    const act = payload.actions?.[0];
    if (payload.type !== 'block_actions' || !act || (act.action_id !== APPROVE_ACTION && act.action_id !== REJECT_ACTION)) return json(200, {});
    const team = payload.team?.id ?? payload.user?.team_id;
    const user = payload.user?.id;
    const approval = act.value ?? '';
    if (!team || !user || !UUID.test(approval)) return json(200, { text: DECISION_TEXT['BAD_REQUEST'] });
    const who = (
      await o.pool.query<{ tenant_id: string; id: string }>(
        `SELECT tenant_id, id FROM approvers WHERE slack_team_id = $1 AND slack_user_id = $2 AND status = 'active'`,
        [team, user],
      )
    ).rows[0];
    let outcome = 'APPROVER_INACTIVE';
    if (who) {
      outcome = (
        await o.pool.query<{ r: string }>('SELECT decide_approval($1,$2,$3,$4,$5) AS r', [
          who.tenant_id, approval, who.id, act.action_id === APPROVE_ACTION ? 'approve' : 'reject', 'slack',
        ])
      ).rows[0]!.r;
    }
    log('slack_decision', { outcome });
    const text = outcome === 'ok' ? `${act.action_id === APPROVE_ACTION ? 'Approved' : 'Rejected'} by <@${user}>.` : DECISION_TEXT[outcome] ?? 'Not recorded.';
    // Update the original message through response_url, but only if it points at Slack.
    const ru = payload.response_url;
    const allowed = o.slack.responseUrlOrigin ?? 'https://hooks.slack.com';
    if (ru && (() => { try { return new URL(ru).origin === allowed; } catch { return false; } })()) {
      void (o.slack.fetchImpl ?? fetch)(ru, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ replace_original: outcome === 'ok', text }),
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }
    return json(200, { text });
  }

  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', origin);
      const path = url.pathname;
      if (req.method === 'GET' && path === '/healthz') return void res.writeHead(200).end('ok');
      if (req.method === 'POST' && path === '/slack/interactions') return slack(req, res);
      if (req.method === 'GET' && path === '/login')
        return page(res, 200, 'Approver sign-in', `<form method="post" action="/login"><p><label>Tenant <input name="tenant"></label></p><p><label>ID token <input name="id_token"></label></p><button>Sign in</button></form><p>Production: your identity provider posts the ID token here (response_mode=form_post).</p>`);
      if (req.method === 'POST' && path === '/login') return login(req, res);

      const s = await session(req);
      if (!s) return page(res, 401, 'Not signed in', '<p><a href="/login">Sign in</a></p>');

      if (req.method === 'POST' && path === '/logout') {
        if (!sameOrigin(req)) return page(res, 403, 'Forbidden', '');
        const raw = (req.headers['cookie'] ?? '').split(';').map((x) => x.trim()).find((x) => x.startsWith(`${cookieName}=`))?.slice(cookieName.length + 1) ?? '';
        await o.pool.query('DELETE FROM approver_sessions WHERE token_hash = $1', [createHash('sha256').update(raw).digest()]);
        return page(res, 200, 'Signed out', '', { 'set-cookie': `${cookieName}=; Path=/; Max-Age=0${secure ? '; Secure' : ''}` });
      }
      if (req.method === 'GET' && path === '/approvals') {
        const rows = (await o.pool.query<{ id: string; requested_at: Date; expires_at: Date; required_role: string; force_reason: string | null }>(
          'SELECT id, requested_at, expires_at, required_role, force_reason FROM pending_approvals($1)', [s.tenant])).rows;
        const list = rows.map((r) => `<li><a href="/approvals/${esc(r.id)}">${esc(r.id)}</a> needs ${esc(r.required_role)}, ${esc(r.force_reason ?? 'policy')}, expires ${esc(r.expires_at.toISOString())}</li>`).join('');
        return page(res, 200, 'Pending approvals', rows.length ? `<ul>${list}</ul>` : '<p>Nothing waiting.</p>');
      }
      // ---- action timeline (read-only views for tenant staff; ADR-0019)
      if (req.method === 'GET' && path === '/actions') {
        const rows = (await o.pool.query<{ id: string; state: string; tool: string; agent_id: string; task_id: string; deny_code: string | null; needs_human: boolean; created_at: Date }>(
          'SELECT * FROM recent_actions($1, 100)', [s.tenant])).rows;
        const tr = rows.map((r) => `<tr><td><a href="/actions/${esc(r.id)}">${esc(r.id.slice(0, 8))}</a></td><td>${esc(r.created_at.toISOString())}</td><td>${esc(r.tool)}</td><td>${esc(r.state)}${r.deny_code ? ` (${esc(r.deny_code)})` : ''}</td><td>${esc(r.agent_id)}</td><td>${esc(r.task_id)}</td><td>${r.needs_human ? 'needs a human' : ''}</td></tr>`).join('');
        return page(res, 200, 'Recent actions', `<p><a href="/attention">Needs attention</a> | <a href="/approvals">Pending approvals</a></p><table><tr><th>Action</th><th>Created</th><th>Tool</th><th>State</th><th>Agent</th><th>Task</th><th></th></tr>${tr}</table>`);
      }
      if (req.method === 'GET' && path === '/attention') {
        const rows = (await o.pool.query<{ id: string; state: string; tool: string; agent_id: string; task_id: string; outcome_proof: string | null; updated_at: Date; reason: string }>(
          'SELECT * FROM attention_queue($1)', [s.tenant])).rows;
        const li = rows.map((r) => `<li><a href="/actions/${esc(r.id)}">${esc(r.id)}</a> ${esc(r.tool)}: ${esc(r.reason)} (state ${esc(r.state)}, since ${esc(r.updated_at.toISOString())})</li>`).join('');
        return page(res, 200, 'Needs attention', rows.length ? `<ul>${li}</ul><p>See the runbook for what to do with each kind.</p>` : '<p>Nothing needs a human.</p>');
      }
      const ma = /^\/actions\/([0-9a-f-]{36})$/.exec(path);
      if (req.method === 'GET' && ma && UUID.test(ma[1]!)) {
        const sum = (await o.pool.query<{ id: string; state: string; tool: string; risk: string; agent_id: string; task_id: string; deny_code: string | null; outcome_proof: string | null; needs_human: boolean; created_at: Date; updated_at: Date; parent_action_id: string | null }>(
          'SELECT * FROM action_summary($1, $2)', [s.tenant, ma[1]])).rows[0];
        if (!sum) return page(res, 404, 'Not found', '');
        const ev = (await o.pool.query<{ seq: number; recorded_at: Date; event_type: string; payload: string; action_id: string }>(
          'SELECT * FROM action_timeline($1, $2)', [s.tenant, ma[1]])).rows;
        const rows = ev.map((e) => `<tr><td>${e.seq}</td><td>${esc(e.recorded_at.toISOString())}</td><td>${esc(e.event_type)}${e.action_id !== sum.id ? ` (compensation <a href="/actions/${esc(e.action_id)}">${esc(e.action_id.slice(0, 8))}</a>)` : ''}</td><td><pre>${esc(JSON.stringify(JSON.parse(e.payload), null, 1))}</pre></td></tr>`).join('');
        const head = `<table>
<tr><th>Tool</th><td>${esc(sum.tool)} (${esc(sum.risk)})</td></tr>
<tr><th>State</th><td>${esc(sum.state)}${sum.deny_code ? ` (${esc(sum.deny_code)})` : ''}${sum.needs_human ? ', needs a human' : ''}</td></tr>
<tr><th>Outcome proof</th><td>${esc(sum.outcome_proof ?? '')}</td></tr>
<tr><th>Agent / task</th><td>${esc(sum.agent_id)} / ${esc(sum.task_id)}</td></tr>
<tr><th>Created / updated</th><td>${esc(sum.created_at.toISOString())} / ${esc(sum.updated_at.toISOString())}</td></tr>
${sum.parent_action_id ? `<tr><th>Compensates</th><td><a href="/actions/${esc(sum.parent_action_id)}">${esc(sum.parent_action_id)}</a></td></tr>` : ''}
</table>`;
        return page(res, 200, `Action ${sum.id.slice(0, 8)}`, `${head}<h2>Ledger events</h2><table><tr><th>Seq</th><th>At</th><th>Event</th><th>Payload (pseudonymized)</th></tr>${rows}</table>`);
      }

      const m = /^\/approvals\/([0-9a-f-]{36})(\/decision)?$/.exec(path);
      if (m && UUID.test(m[1]!)) {
        const id = m[1]!;
        if (req.method === 'GET' && !m[2]) {
          const v = await view(s, id);
          if (!v) return page(res, 404, 'Not found', '');
          const open = v.status === 'pending' && v.actionState === 'pending_approval';
          const form = open
            ? `<form method="post" action="/approvals/${esc(id)}/decision"><input type="hidden" name="csrf" value="${esc(s.csrf)}"><button name="decision" value="approve">Approve</button> <button name="decision" value="reject">Reject</button></form>`
            : `<p>Status: ${esc(v.status)} (action ${esc(v.actionState)})</p>`;
          return page(res, 200, `Approval needed: ${v.display.tool}`, renderDisplay(v.display) + form);
        }
        if (req.method === 'POST' && m[2]) {
          if (!sameOrigin(req)) return page(res, 403, 'Forbidden', '');
          const form = new URLSearchParams((await readBody(req)) ?? '');
          const csrf = form.get('csrf') ?? '';
          if (csrf.length !== s.csrf.length || !timingSafeEqual(Buffer.from(csrf), Buffer.from(s.csrf))) return page(res, 403, 'Forbidden', '');
          const decision = form.get('decision');
          const r = (await o.pool.query<{ r: string }>('SELECT decide_approval($1,$2,$3,$4,$5) AS r', [s.tenant, id, s.approver, decision, 'web'])).rows[0]!.r;
          log('web_decision', { outcome: r });
          return page(res, r === 'ok' ? 200 : 409, r === 'ok' ? (decision === 'approve' ? 'Approved' : 'Rejected') : 'Not recorded', `<p>${esc(DECISION_TEXT[r] ?? 'Not recorded.')}</p><p><a href="/approvals">Back</a></p>`);
        }
      }
      return page(res, 404, 'Not found', '');
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end();
    });
  });
  server.requestTimeout = 15_000;
  return server;
}
