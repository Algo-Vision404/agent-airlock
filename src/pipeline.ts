import { randomUUID } from 'node:crypto';
import type { Principal } from './authn.js';
import { hmacSha256, pseudonym } from './canonical.js';
import { ConnectorError, type Connector } from './connector.js';
import { getContract, parseArgs } from './contracts.js';
import { tx, type Client, type Pool } from './db.js';
import { loadTicketFacts } from './facts.js';
import { appendEvent } from './ledger.js';
import type { PolicyEngine } from './policy.js';
import type { Registry, ToolRow } from './registry.js';
import type { SecretProvider } from './secrets.js';

export interface PipelineConfig {
  /** Ceiling for everything before the intent commit. Exceeding it denies. */
  decisionDeadlineMs: number;
  /** Ceiling for the downstream call. Exceeding it after send is `unknown` for writes. */
  dispatchTimeoutMs: number;
  /** How old a registry check may be before the upstream definition is re-read. 0 checks every call. */
  driftCheckMaxAgeMs: number;
  maxResultBytes: number;
}

export const DEFAULT_CONFIG: PipelineConfig = {
  decisionDeadlineMs: 5_000,
  dispatchTimeoutMs: 10_000,
  driftCheckMaxAgeMs: 30_000,
  maxResultBytes: 64 * 1024,
};

export interface PipelineDeps {
  pool: Pool;
  registry: Registry;
  policy: PolicyEngine;
  connector: Connector;
  secrets: SecretProvider;
  /** Master key for ledger pseudonyms. Per-tenant keys are derived from it. */
  pseudonymMaster: Buffer;
  config: PipelineConfig;
  /**
   * Internal failure sink. Receives the step and a class name. The message is included only when
   * includeErrorMessages is set (tests): database messages can quote row values, so production
   * logging must not carry them.
   */
  log?: (step: string, info: { name: string; code?: string; message?: string }) => void;
  includeErrorMessages?: boolean;
}

/** Stable, machine-readable. The hint is fixed per code and never contains policy or resource detail. */
export const DENY_HINTS = {
  TOOL_UNKNOWN: 'No such tool is available to this agent.',
  TOOL_QUARANTINED: 'This tool is unavailable pending review.',
  TOOL_UNVERIFIED: 'This tool could not be verified right now. Try again later.',
  TOOL_NOT_PERMITTED: 'This agent is not permitted to use this tool for this task.',
  ARGS_INVALID: 'The arguments do not match the tool contract.',
  RESOURCE_UNAVAILABLE: 'The requested resource is not available to this agent.',
  WRITE_NOT_ENABLED: 'Write actions are not enabled.',
  POLICY_DENIED: 'Policy does not permit this action.',
  APPROVAL_UNSUPPORTED: 'This action needs approval, which is not available yet.',
  AGENT_DISABLED: 'This agent or task is not active.',
  GRANT_INVALID: 'The grant for this task is no longer valid.',
  DECISION_TIMEOUT: 'The decision could not be made in time. Nothing was executed.',
  DECISION_ERROR: 'The decision could not be made. Nothing was executed.',
  LEDGER_UNAVAILABLE: 'Evidence could not be recorded. Nothing was executed.',
  UPSTREAM_ERROR: 'The downstream system reported an error.',
  UPSTREAM_UNREACHABLE: 'The downstream system could not be reached. Nothing was executed.',
  UPSTREAM_TIMEOUT: 'The downstream system did not answer in time.',
  OUTCOME_NOT_RECORDED: 'The result could not be recorded, so it was not returned.',
  RESULT_TOO_LARGE: 'The result is larger than this gateway returns.',
} as const;
export type Code = keyof typeof DENY_HINTS;

export type CallOutcome =
  | { kind: 'ok'; actionId: string; content: unknown[]; structured: unknown }
  | { kind: 'denied'; code: Code; actionId?: string }
  | { kind: 'failed'; code: Code; actionId: string };

class DeadlineError extends Error {}
class StepDenied extends Error {
  actionId?: string;
  constructor(readonly code: Code, readonly tool?: ToolRow) {
    super(code);
  }
  withAction(id: string): this {
    this.actionId = id;
    return this;
  }
}

/**
 * The decision deadline is checked by the decision code itself, not raced from outside. A race would
 * return a denial while the decision kept running and could still commit an intent for a call that
 * never happens. Here the last check is inside the intent transaction, before COMMIT.
 */
class Deadline {
  private readonly at: number;
  constructor(ms: number) {
    this.at = Date.now() + ms;
  }
  remaining(): number {
    return Math.max(1, this.at - Date.now());
  }
  check(): void {
    if (Date.now() >= this.at) throw new DeadlineError();
  }
}

interface Authorized {
  actionId: string;
  tool: ToolRow;
  args: Record<string, unknown>;
  endpoint: string;
  credential: string;
  upstreamName: string;
  resourcePseudonym: string;
}

export async function handleToolCall(
  deps: PipelineDeps,
  principal: Principal,
  rawName: unknown,
  rawArgs: unknown,
): Promise<CallOutcome> {
  let auth: Authorized;
  try {
    auth = await decide(deps, principal, rawName, rawArgs, new Deadline(deps.config.decisionDeadlineMs));
  } catch (e) {
    if (!(e instanceof StepDenied) && !(e instanceof DeadlineError)) report(deps, 'decide', e);
    const out = mapDecisionFailure(e);
    if (e instanceof DeadlineError) {
      // Best effort: record that a request timed out. If the ledger is the slow part this fails too.
      await recordRequestDenied(deps.pool, principal, 'DECISION_TIMEOUT', 'n/a').catch(() => {});
    }
    return out;
  }
  return dispatch(deps, principal, auth);
}

function report(deps: PipelineDeps, step: string, e: unknown): void {
  const err = e as { name?: string; code?: string; message?: string };
  deps.log?.(step, {
    name: err?.name ?? 'Error',
    ...(err?.code ? { code: err.code } : {}),
    ...(deps.includeErrorMessages && err?.message ? { message: err.message } : {}),
  });
}

function mapDecisionFailure(e: unknown): CallOutcome {
  if (e instanceof StepDenied) return { kind: 'denied', code: e.code, ...(e.actionId ? { actionId: e.actionId } : {}) };
  if (e instanceof DeadlineError) return { kind: 'denied', code: 'DECISION_TIMEOUT' };
  // Any other error anywhere before the intent commit is a denial. Never an implicit permit.
  return { kind: 'denied', code: isDbFailure(e) ? 'LEDGER_UNAVAILABLE' : 'DECISION_ERROR' };
}

function isDbFailure(e: unknown): boolean {
  const err = e as { code?: string; message?: string; severity?: string };
  return (
    typeof err?.severity === 'string' ||
    (typeof err?.code === 'string' && /^(08|53|57|58|25|40|XX|ECONN|ETIMEDOUT|EPIPE)/.test(err.code)) ||
    /connect|timeout|terminated|ECONN|Connection/i.test(err?.message ?? '')
  );
}

function pseudoKey(deps: PipelineDeps, tenantId: string): Buffer {
  return hmacSha256(deps.pseudonymMaster, `ledger-pseudonym:${tenantId}`);
}

// ------------------------------------------------------------------------------ decision path

async function decide(
  deps: PipelineDeps,
  p: Principal,
  rawName: unknown,
  rawArgs: unknown,
  deadline: Deadline,
): Promise<Authorized> {
  const key = pseudoKey(deps, p.tenantId);
  const name = typeof rawName === 'string' && rawName.length <= 128 ? rawName : '';

  // 2. resolve (pinned definition). Unknown tools are denied and recorded without storing the raw name.
  let res = name ? await deps.registry.resolve(name) : ({ kind: 'unknown' } as const);
  if (res.kind === 'unknown') {
    await recordRequestDenied(deps.pool, p, 'TOOL_UNKNOWN', pseudonym(key, 'toolname', String(rawName).slice(0, 256)));
    throw new StepDenied('TOOL_UNKNOWN');
  }
  // Drift check: an upstream whose definition changed must be quarantined before this call is allowed.
  try {
    await deps.registry.ensureFresh(res.tool.serverId, deps.config.driftCheckMaxAgeMs, deadline.remaining());
  } catch (e) {
    if (isDbFailure(e)) throw e;
    await recordDenied(deps, p, res.tool, 'TOOL_UNVERIFIED', 'n/a');
    throw new StepDenied('TOOL_UNVERIFIED', res.tool);
  }
  deadline.check();
  res = await deps.registry.resolve(name);
  if (res.kind === 'unknown') throw new StepDenied('TOOL_UNKNOWN');
  const tool = res.tool;
  if (res.kind === 'quarantined') {
    const id = await recordDenied(deps, p, tool, 'TOOL_QUARANTINED', 'n/a');
    throw new StepDenied('TOOL_QUARANTINED', tool).withAction(id);
  }
  if (!p.allowedTools.includes(tool.gatewayName)) {
    const id = await recordDenied(deps, p, tool, 'TOOL_NOT_PERMITTED', 'n/a');
    throw new StepDenied('TOOL_NOT_PERMITTED', tool).withAction(id);
  }

  // 3. validate args against the pinned contract (strict: unknown fields rejected)
  const contract = getContract(tool.contractId);
  if (!contract) {
    const id = await recordDenied(deps, p, tool, 'DECISION_ERROR', 'n/a');
    throw new StepDenied('DECISION_ERROR', tool).withAction(id);
  }
  const parsed = parseArgs(contract, rawArgs);
  if (!parsed.ok) {
    const id = await recordDenied(deps, p, tool, 'ARGS_INVALID', 'n/a');
    throw new StepDenied('ARGS_INVALID', tool).withAction(id);
  }
  const args = parsed.args;

  // 4. load resource facts, server-side, under this tenant's downstream credential
  const acct = await deps.pool.query<{ account_ref: string; credential_ref: string; endpoint: string }>(
    `SELECT da.account_ref, da.credential_ref, s.endpoint
       FROM downstream_accounts da JOIN tool_servers s ON s.id = da.server_id
      WHERE da.tenant_id = $1 AND da.server_id = $2`,
    [p.tenantId, tool.serverId],
  );
  const a = acct.rows[0];
  if (!a?.endpoint) {
    const id = await recordDenied(deps, p, tool, 'RESOURCE_UNAVAILABLE', 'n/a');
    throw new StepDenied('RESOURCE_UNAVAILABLE', tool).withAction(id);
  }
  const resourceId = contract.resourceArg ? String(args[contract.resourceArg]) : '';
  let facts;
  let credential: string;
  try {
    credential = await deps.secrets.get(a.credential_ref);
    facts = await loadTicketFacts(
      deps.connector,
      { endpoint: a.endpoint, credential, accountRef: a.account_ref, timeoutMs: deadline.remaining() },
      contract.upstreamName,
      resourceId,
      key,
      `facts-${randomUUID()}`,
    );
  } catch {
    const id = await recordDenied(deps, p, tool, 'RESOURCE_UNAVAILABLE', 'n/a');
    throw new StepDenied('RESOURCE_UNAVAILABLE', tool).withAction(id);
  }

  deadline.check();

  // 5. policy
  let decision;
  try {
    decision = await deps.policy.evaluate({ principal: p, tool, facts });
  } catch {
    const id = await recordDenied(deps, p, tool, 'POLICY_DENIED', 'n/a'); // evaluation error means deny
    throw new StepDenied('POLICY_DENIED', tool).withAction(id);
  }
  deadline.check();
  if (decision.effect === 'deny') {
    const id = await recordDenied(deps, p, tool, decision.code, decision.policyVersion, facts.resourcePseudonym);
    throw new StepDenied(decision.code, tool).withAction(id);
  }
  if (decision.effect === 'approval_required') {
    // Phase 3 builds approvals. Until then this fails closed.
    const id = await recordDenied(deps, p, tool, 'APPROVAL_UNSUPPORTED', decision.policyVersion, facts.resourcePseudonym);
    throw new StepDenied('APPROVAL_UNSUPPORTED', tool).withAction(id);
  }

  // 6-8. reserve budget (none for reads), then write intent. One transaction: decide, authorize, claim.
  const actionId = randomUUID();
  const outcome = await tx(deps.pool, async (c) => {
    await c.query(`SET LOCAL statement_timeout = ${Math.max(50, Math.floor(deadline.remaining()))}`);
    const live = await lockAndCheckAuthority(c, p);
    if (live !== 'ok') {
      await insertActionRow(c, p, tool, actionId, 'denied', live, decision.policyVersion);
      await appendEvent(c, p.tenantId, actionId, 'action.denied', deniedPayload(p, tool, live, facts.resourcePseudonym));
      return live;
    }
    await insertActionRow(c, p, tool, actionId, 'authorized', null, decision.policyVersion);
    await appendEvent(c, p.tenantId, actionId, 'action.decided', {
      decision: 'permit',
      tool: tool.gatewayName,
      tool_version: tool.version,
      risk: tool.risk,
      policy_version: decision.policyVersion,
      agent: p.agentId,
      initiator: p.initiatorId,
      task: p.taskId,
      grant: p.grantId,
      resource: facts.resourcePseudonym,
    });
    await c.query(`UPDATE actions SET state = 'dispatched' WHERE id = $1 AND state = 'authorized'`, [actionId]);
    await appendEvent(c, p.tenantId, actionId, 'action.intent', {
      idempotency_key: actionId,
      tool: tool.gatewayName,
      tool_version: tool.version,
      server: tool.serverId,
    });
    deadline.check(); // past the deadline: roll back the intent, the caller gets DECISION_TIMEOUT
    return 'ok' as const;
  });
  if (outcome !== 'ok') throw new StepDenied(outcome, tool).withAction(actionId);

  return {
    actionId,
    tool,
    args,
    endpoint: a.endpoint,
    credential,
    upstreamName: contract.upstreamName,
    resourcePseudonym: facts.resourcePseudonym,
  };
}

/**
 * Take share locks on every row that can revoke authority, so a kill switch update and this claim
 * cannot interleave: either the kill commits first and we see it, or we commit first and the kill
 * applies after (the documented in-flight case).
 */
async function lockAndCheckAuthority(c: Client, p: Principal): Promise<'ok' | 'AGENT_DISABLED' | 'GRANT_INVALID'> {
  const r = await c.query<{ s: string }>('SELECT authority_lock($1, $2, $3, $4) AS s', [
    p.tenantId,
    p.agentId,
    p.taskId,
    p.grantId,
  ]);
  const s = r.rows[0]?.s;
  if (s === 'ok' || s === 'AGENT_DISABLED' || s === 'GRANT_INVALID') return s;
  return 'GRANT_INVALID';
}
async function insertActionRow(
  c: Client,
  p: Principal,
  tool: ToolRow,
  id: string,
  state: 'authorized' | 'denied',
  denyCode: string | null,
  policyVersion: string,
): Promise<void> {
  await c.query(
    `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key,
                         risk, policy_version, state, deny_code)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
    [id, p.tenantId, p.agentId, p.grantId, p.initiatorId, p.taskId, tool.id, `${tool.serverId}:${tool.name}`,
     tool.risk, policyVersion, state, denyCode],
  );
}

function deniedPayload(p: Principal, tool: ToolRow, code: string, resource?: string): Record<string, string | number> {
  return {
    code,
    tool: tool.gatewayName,
    tool_version: tool.version,
    agent: p.agentId,
    initiator: p.initiatorId,
    task: p.taskId,
    ...(resource ? { resource } : {}),
  };
}

/** Record a denial for a resolved tool. Returns the action id. Throws if the ledger cannot be written. */
async function recordDenied(
  deps: PipelineDeps,
  p: Principal,
  tool: ToolRow,
  code: string,
  policyVersion: string,
  resource?: string,
): Promise<string> {
  const id = randomUUID();
  await tx(deps.pool, async (c) => {
    await insertActionRow(c, p, tool, id, 'denied', code, policyVersion);
    await appendEvent(c, p.tenantId, id, 'action.denied', deniedPayload(p, tool, code, resource));
  });
  return id;
}

async function recordRequestDenied(pool: Pool, p: Principal, code: string, toolRef: string): Promise<void> {
  await tx(pool, (c) =>
    appendEvent(c, p.tenantId, null, 'request.denied', {
      code,
      tool_ref: toolRef,
      agent: p.agentId,
      initiator: p.initiatorId,
      task: p.taskId,
    }),
  );
}

// ------------------------------------------------------------------------------ dispatch path

/**
 * Failure classification. A read has no effect, so any failure is `failed` (nothing happened).
 * For writes (Phase 2+): before_send is proof of non-execution (`failed`), anything after send is
 * ambiguous and must be `unknown`. Never `failed`.
 */
export function classifyFailure(risk: ToolRow['risk'], e: unknown): { state: 'failed' | 'unknown'; code: Code } {
  const timedOut = e instanceof ConnectorError && e.timedOut;
  if (risk === 'read') {
    if (e instanceof ConnectorError && e.phase === 'before_send') return { state: 'failed', code: 'UPSTREAM_UNREACHABLE' };
    return { state: 'failed', code: timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR' };
  }
  if (e instanceof ConnectorError && e.phase === 'before_send') return { state: 'failed', code: 'UPSTREAM_UNREACHABLE' };
  return { state: 'unknown', code: timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR' };
}

async function dispatch(deps: PipelineDeps, p: Principal, a: Authorized): Promise<CallOutcome> {
  let result;
  let failure: ReturnType<typeof classifyFailure> | undefined;
  try {
    result = await deps.connector.call({
      endpoint: a.endpoint,
      credential: a.credential,
      toolName: a.upstreamName,
      args: a.args,
      idempotencyKey: a.actionId,
      timeoutMs: deps.config.dispatchTimeoutMs,
    });
  } catch (e) {
    failure = classifyFailure(a.tool.risk, e);
  }

  let state: 'succeeded' | 'failed' | 'unknown';
  let code: Code | undefined;
  let bytes = 0;
  let tooLarge = false;
  if (result?.kind === 'ok') {
    state = 'succeeded';
    bytes = Buffer.byteLength(JSON.stringify([result.content, result.structured ?? null]));
    tooLarge = bytes > deps.config.maxResultBytes;
  } else if (result?.kind === 'tool_error') {
    state = 'failed'; // a read that errored changed nothing
    code = 'UPSTREAM_ERROR';
  } else {
    state = failure!.state;
    code = failure!.code;
  }

  try {
    await tx(deps.pool, async (c) => {
      await c.query(`UPDATE actions SET state = $2 WHERE id = $1 AND state = 'dispatched'`, [a.actionId, state]);
      await appendEvent(c, p.tenantId, a.actionId, state === 'unknown' ? 'action.unknown' : 'action.outcome', {
        outcome: state,
        ...(code ? { code } : {}),
        result_bytes: bytes,
        delivered: state === 'succeeded' && !tooLarge,
      });
    });
  } catch (e) {
    report(deps, 'record_outcome', e);
    // The call may have succeeded but there is no evidence. Withhold the result. The action stays
    // `dispatched` and the recovery worker (Phase 4) moves it to `unknown` and reconciles it.
    return { kind: 'failed', code: 'OUTCOME_NOT_RECORDED', actionId: a.actionId };
  }

  if (state === 'succeeded') {
    if (tooLarge) return { kind: 'failed', code: 'RESULT_TOO_LARGE', actionId: a.actionId };
    return { kind: 'ok', actionId: a.actionId, content: result!.kind === 'ok' ? result!.content : [], structured: result!.kind === 'ok' ? result!.structured : undefined };
  }
  return { kind: 'failed', code: code ?? 'UPSTREAM_ERROR', actionId: a.actionId };
}
