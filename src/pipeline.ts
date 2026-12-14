import { randomUUID } from 'node:crypto';
import type { Principal } from './authn.js';
import { hmacSha256, jcs, pseudonym } from './canonical.js';
import { ConnectorError, type Connector, type ConnectorResult } from './connector.js';
import { getContract, identityValues, parseArgs, type FactValue, type Facts, type ToolContract } from './contracts.js';
import { seal, type KeyService } from './crypto.js';
import { tx, type Client, type Pool } from './db.js';
import { appendEvent, type JsonValue } from './ledger.js';
import type { Decision, PolicyEngine } from './policy.js';
import type { Registry, ToolRow } from './registry.js';
import type { SecretProvider } from './secrets.js';
import { lockSubjectKey, resolveSubject } from './subjects.js';
import { createApproval, type ApprovalNotice, type ApprovalNotifier } from './approvals.js';
import type { Metrics } from './metrics.js';
import { callTiming, newCallTiming, timedBudget } from './timing.js';

export interface PipelineConfig {
  /** Ceiling for everything before the intent commit. Exceeding it denies. */
  decisionDeadlineMs: number;
  /** Ceiling for the downstream call. Exceeding it after send is `unknown` for writes. */
  dispatchTimeoutMs: number;
  /** How old a registry check may be before the upstream definition is re-read. 0 checks every call. */
  driftCheckMaxAgeMs: number;
  maxResultBytes: number;
  /** How long an approval request stays open. */
  approvalTtlMs: number;
  /**
   * Whether a mail relay actually sends queued email. Off, email tools are not listed and are denied
   * (TOOL_UNAVAILABLE): telling an agent "queued" for a message that will never leave misleads it and
   * the customer. Default off; on only where a relay runs.
   */
  emailEnabled: boolean;
}

export const DEFAULT_CONFIG: PipelineConfig = {
  decisionDeadlineMs: 5_000,
  dispatchTimeoutMs: 10_000,
  driftCheckMaxAgeMs: 30_000,
  maxResultBytes: 64 * 1024,
  approvalTtlMs: 15 * 60_000,
  emailEnabled: false,
};

/** Tools that send email to a person (through the gateway's outbox). */
export function isEmailTool(tool: { contractId?: string | null }): boolean {
  return typeof tool.contractId === 'string' && tool.contractId.startsWith('email_send.');
}

export interface PipelineDeps {
  pool: Pool;
  registry: Registry;
  policy: PolicyEngine;
  connector: Connector;
  secrets: SecretProvider;
  keys: KeyService;
  /** Master secret for keyed hashes (pseudonyms, identity keys, fingerprints). Per-tenant keys are derived. */
  pseudonymMaster: Buffer;
  config: PipelineConfig;
  /** Announces approval requests (Slack). Optional: approvers can always use the web page. */
  notifier?: ApprovalNotifier;
  /** Counters and latency histograms. Downstream time is attributed per call by MeteredConnector. */
  metrics?: Metrics;
  /**
   * Internal failure sink. Receives the step and a class name. The message is included only when
   * `includeErrorMessages` is set (tests): database messages can quote row values.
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
  RESOURCE_CONFLICT: 'The request does not fit the current state of the resource.',
  SUBJECT_UNRESOLVED: 'The person this action concerns could not be determined.',
  LIMIT_EXCEEDED: 'This exceeds the per-call limit for this task.',
  BUDGET_EXCEEDED: 'This exceeds the remaining budget.',
  BUDGET_UNCONFIGURED: 'No budget covers this action.',
  ACTION_UNRESOLVED: 'An earlier action on the same target in this task is not resolved yet.',
  POLICY_DENIED: 'Policy does not permit this action.',
  POLICY_ERROR: 'Policy could not be evaluated. Nothing was executed.',
  POLICY_UNAVAILABLE: 'No policy is active for this tenant.',
  APPROVAL_UNSUPPORTED: 'This action needs human approval, which is not configured for this tool.',
  APPROVAL_STALE: 'The approval no longer matches the action, the tool or the policy. Nothing was executed.',
  ACTION_NOT_FOUND: 'No such action for this agent and task.',
  RATE_LIMITED: 'Too many requests. Slow down.',
  AGENT_DISABLED: 'This agent or task is not active.',
  GRANT_INVALID: 'The grant for this task is no longer valid.',
  DECISION_TIMEOUT: 'The decision could not be made in time. Nothing was executed.',
  DECISION_ERROR: 'The decision could not be made. Nothing was executed.',
  LEDGER_UNAVAILABLE: 'Evidence could not be recorded. Nothing was executed.',
  UPSTREAM_ERROR: 'The downstream system reported an error.',
  UPSTREAM_REJECTED: 'The downstream system rejected the request. Nothing was changed.',
  UPSTREAM_UNREACHABLE: 'The downstream system could not be reached. Nothing was executed.',
  UPSTREAM_TIMEOUT: 'The downstream system did not answer in time.',
  OUTCOME_UNKNOWN: 'The outcome is not known yet. Do not retry; check the action status.',
  OUTCOME_PARTIAL: 'Part of the change was applied. A human has been asked to review it.',
  OUTCOME_NOT_RECORDED: 'The request was sent, but its result could not be recorded. Do not retry; check the action status.',
  RESULT_TOO_LARGE: 'The result is larger than this gateway returns.',
  TOOL_UNAVAILABLE: 'This tool is not available in this deployment. Nothing was executed.',
  WRITES_FENCED: 'Changes are paused after a database restore until an operator has reconciled it. Nothing was executed.',
  RESTORED: 'This request was open when the database was restored, and was closed by restore reconciliation. Nothing was executed; request it again if it is still needed.',
  BUSY: 'The gateway is busy. Nothing was executed and nothing was recorded against this request. Retry after a short wait.',
} as const;
export type Code = keyof typeof DENY_HINTS;

/** Suggested wait before retrying a `busy` outcome. */
export const BUSY_RETRY_AFTER_MS = 250;

export type CallOutcome =
  | { kind: 'ok'; actionId: string; content: unknown[]; structured: unknown }
  | { kind: 'denied'; code: Code; actionId?: string }
  /** Overload, not a decision: the transaction was rolled back (nothing dispatched, reserved or deduped). */
  | { kind: 'busy'; code: 'BUSY'; retryAfterMs: number }
  | { kind: 'failed'; code: Code; actionId: string }
  | { kind: 'unknown'; actionId: string }
  | { kind: 'duplicate'; actionId: string; state: string }
  | { kind: 'pending'; actionId: string; expiresAt: string }
  | { kind: 'shadow'; actionId: string; wouldBe: 'permit' | 'deny' | 'approval_required'; code?: Code };

class DeadlineError extends Error {}
class StepDenied extends Error {
  actionId?: string;
  constructor(readonly code: Code) {
    super(code);
  }
  withAction(id: string): this {
    this.actionId = id;
    return this;
  }
}
/** Thrown inside the decision transaction to roll it back, then recorded as a denial in a fresh one. */
class RollbackDenied extends Error {
  constructor(readonly code: Code, readonly forceReason?: string) {
    super(code);
  }
}

/**
 * The decision deadline is checked by the decision code itself (ADR-0010). The last check is inside the
 * intent transaction, before COMMIT, so a timed-out decision never leaves an intent behind.
 */
export class Deadline {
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

export interface Authorized {
  kind: 'authorized';
  actionId: string;
  tool: ToolRow;
  args: Record<string, unknown>;
  endpoint: string;
  credential: string;
  upstreamName: string;
  /** Subject key: a write's result is stored encrypted under it, for the status tool. */
  resultKey?: Buffer;
}
type Early = { kind: 'early'; outcome: CallOutcome; notice?: ApprovalNotice };

export interface CallOptions {
  /** Set by airlock_request_repeat only: the succeeded action this repeats. */
  repeatOf?: string;
}

export async function handleToolCall(
  deps: PipelineDeps,
  principal: Principal,
  rawName: unknown,
  rawArgs: unknown,
  opts: CallOptions = {},
): Promise<CallOutcome> {
  if (!deps.metrics) return handleToolCallInner(deps, principal, rawName, rawArgs, opts);
  const timing = newCallTiming();
  const t0 = performance.now();
  const out = await callTiming.run(timing, () => handleToolCallInner(deps, principal, rawName, rawArgs, opts));
  const tool = typeof rawName === 'string' && /^[a-z_]{1,64}$/.test(rawName) ? rawName : 'other';
  deps.metrics.added.observe(Math.max(0, performance.now() - t0 - timing.downstreamMs) / 1000, { tool });
  deps.metrics.ledgerLock.observe(timing.ledgerLockMs / 1000, { tool });
  if (timing.budgetMs > 0) deps.metrics.budget.observe(timing.budgetMs / 1000, { tool });
  deps.metrics.decisions.inc({ tool, outcome: out.kind, code: 'code' in out ? out.code ?? '' : '' });
  return out;
}

async function handleToolCallInner(
  deps: PipelineDeps,
  principal: Principal,
  rawName: unknown,
  rawArgs: unknown,
  opts: CallOptions,
): Promise<CallOutcome> {
  let d: Authorized | Early;
  try {
    d = await decide(deps, principal, rawName, rawArgs, new Deadline(deps.config.decisionDeadlineMs), opts);
  } catch (e) {
    if (!(e instanceof StepDenied) && !(e instanceof DeadlineError)) report(deps, 'decide', e);
    if (e instanceof DeadlineError) {
      await recordRequestDenied(deps.pool, principal, 'DECISION_TIMEOUT', 'n/a').catch(() => {});
    }
    return mapDecisionFailure(e);
  }
  if (d.kind === 'early') {
    if (d.notice && deps.notifier) {
      const n = d.notice;
      // After commit, best effort. A failed announcement never changes the decision.
      void deps.notifier.approvalRequested(n).catch((e) => report(deps, 'notify', e));
    }
    return d.outcome;
  }
  return dispatch(deps, principal, d);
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
  // Contention (a statement or lock timeout, a deadlock or serialization failure) rolled the whole
  // transaction back: nothing was dispatched, reserved or recorded, so a retry is safe and not deduped.
  if (e instanceof ContentionError || isContention(e)) return { kind: 'busy', code: 'BUSY', retryAfterMs: BUSY_RETRY_AFTER_MS };
  // Any other error anywhere before the intent commit is a denial. Never an implicit permit.
  return { kind: 'denied', code: isDbFailure(e) ? 'LEDGER_UNAVAILABLE' : 'DECISION_ERROR' };
}

/** Postgres errors that mean "try again", not "the database is down": 57014 query canceled (statement
 *  timeout), 55P03 lock not available, 40001 serialization failure, 40P01 deadlock. */
export function isContention(e: unknown): boolean {
  const code = (e as { code?: unknown })?.code;
  return code === '57014' || code === '55P03' || code === '40001' || code === '40P01';
}

function isDbFailure(e: unknown): boolean {
  const err = e as { code?: string; message?: string; severity?: string };
  return (
    typeof err?.severity === 'string' ||
    (typeof err?.code === 'string' && /^(08|53|57|58|25|40|XX|ECONN|ETIMEDOUT|EPIPE)/.test(err.code)) ||
    /connect|timeout|terminated|ECONN|Connection/i.test(err?.message ?? '')
  );
}

/** Per-tenant derived keys. Each purpose gets its own key so one value cannot be confirmed via another. */
export function tenantKey(deps: PipelineDeps, tenantId: string, purpose: 'pseudonym' | 'identity' | 'args' | 'subject-id' | 'binding'): Buffer {
  return hmacSha256(deps.pseudonymMaster, `${purpose}:${tenantId}`);
}

// ------------------------------------------------------------------------------ decision path

async function decide(
  deps: PipelineDeps,
  p: Principal,
  rawName: unknown,
  rawArgs: unknown,
  deadline: Deadline,
  opts: CallOptions = {},
): Promise<Authorized | Early> {
  const pkey = tenantKey(deps, p.tenantId, 'pseudonym');
  const name = typeof rawName === 'string' && rawName.length <= 128 ? rawName : '';

  // resolve (pinned definition). Unknown tools are denied and recorded without storing the raw name.
  let res = name ? await deps.registry.resolve(name) : ({ kind: 'unknown' } as const);
  if (res.kind === 'unknown') {
    await recordRequestDenied(deps.pool, p, 'TOOL_UNKNOWN', pseudonym(pkey, 'toolname', String(rawName).slice(0, 256)));
    throw new StepDenied('TOOL_UNKNOWN');
  }
  // Drift check: an upstream whose definition changed must be quarantined before this call is allowed.
  let synced: boolean;
  try {
    synced = await deps.registry.ensureFresh(res.tool.serverId, deps.config.driftCheckMaxAgeMs, deadline.remaining());
  } catch (e) {
    if (isDbFailure(e)) throw e;
    throw new StepDenied('TOOL_UNVERIFIED').withAction(await recordDenied(deps, p, res.tool, 'TOOL_UNVERIFIED'));
  }
  deadline.check();
  // Only a sync that just ran can have changed the definition since the lookup above.
  if (synced) res = await deps.registry.resolve(name);
  if (res.kind === 'unknown') throw new StepDenied('TOOL_UNKNOWN');
  const tool = res.tool;
  if (res.kind === 'quarantined') throw new StepDenied('TOOL_QUARANTINED').withAction(await recordDenied(deps, p, tool, 'TOOL_QUARANTINED'));
  if (!p.allowedTools.includes(tool.gatewayName))
    throw new StepDenied('TOOL_NOT_PERMITTED').withAction(await recordDenied(deps, p, tool, 'TOOL_NOT_PERMITTED'));
  // No relay sends email here: refuse before anything is queued.
  if (isEmailTool(tool) && !deps.config.emailEnabled)
    throw new StepDenied('TOOL_UNAVAILABLE').withAction(await recordDenied(deps, p, tool, 'TOOL_UNAVAILABLE'));

  const write = tool.risk !== 'read';
  const contract = getContract(tool.contractId);
  // A write tool without its dedupe and reconciliation declarations is never dispatched (ADR-0005 gate).
  if (!contract || (write && (!tool.identityFields?.length || !tool.dedupeMode || !tool.reconciliationSpec)))
    throw new StepDenied('DECISION_ERROR').withAction(await recordDenied(deps, p, tool, 'DECISION_ERROR'));

  // validate args against the pinned contract (strict: unknown fields rejected)
  const parsed = parseArgs(contract, rawArgs);
  if (!parsed.ok) throw new StepDenied('ARGS_INVALID').withAction(await recordDenied(deps, p, tool, 'ARGS_INVALID'));
  const args = parsed.args;

  // load resource facts, server-side, under this tenant's own downstream credential
  const target = await loadTarget(deps, p, tool);
  if (!target) throw new StepDenied('RESOURCE_UNAVAILABLE').withAction(await recordDenied(deps, p, tool, 'RESOURCE_UNAVAILABLE'));
  // Fenced after a restore: say so before reading facts the lost window may have changed. Read in the
  // same query as the target (no extra round trip); the check in the intent transaction is authoritative.
  if (write && target.fenced)
    throw new StepDenied('WRITES_FENCED').withAction(await recordDenied(deps, p, tool, 'WRITES_FENCED'));
  // The active policy is read in parallel with the facts (it is still read fresh for this call).
  const policyRow = deps.policy.preload?.(p.tenantId);
  policyRow?.catch(() => {}); // a failure surfaces when it is awaited in evaluate
  const facts = await loadFacts(deps, contract, target, args, deadline, p).catch(() => undefined);
  if (!facts || !facts.owned)
    throw new StepDenied('RESOURCE_UNAVAILABLE').withAction(await recordDenied(deps, p, tool, 'RESOURCE_UNAVAILABLE'));
  const resourceRef = pseudonym(pkey, facts.kind, facts.resourceId);
  deadline.check();

  // code floors that no policy can relax
  if (write) {
    if (!facts.subject) throw new StepDenied('SUBJECT_UNRESOLVED').withAction(await recordDenied(deps, p, tool, 'SUBJECT_UNRESOLVED', resourceRef));
    if (contract.preconditions && !contract.preconditions(args, facts))
      throw new StepDenied('RESOURCE_CONFLICT').withAction(await recordDenied(deps, p, tool, 'RESOURCE_CONFLICT', resourceRef));
  }
  const cost = contract.cost?.(args);
  if (cost && cost.amountMinor > (p.limits['money_per_call_minor'] ?? 0))
    throw new StepDenied('LIMIT_EXCEEDED').withAction(await recordDenied(deps, p, tool, 'LIMIT_EXCEEDED', resourceRef));

  // policy (Cedar). Evaluation error means deny.
  const cedarArgs: Record<string, FactValue> = {};
  for (const k of Object.keys(contract.cedarArgs)) {
    const v = args[k];
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') cedarArgs[k] = v;
  }
  let decision: Decision;
  try {
    decision = await deps.policy.evaluate({ principal: p, tool, args: cedarArgs, facts, eventInitiated: false }, undefined, policyRow);
  } catch (e) {
    if (isDbFailure(e)) throw e;
    decision = { effect: 'deny', code: 'POLICY_ERROR', policyVersion: 'error' };
  }
  deadline.check();

  const actionId = randomUUID();
  try {
    return await tx(deps.pool, (c) =>
      write
        ? decideWrite(c, deps, p, tool, contract, args, facts, resourceRef, decision, cost, target, actionId, deadline, opts)
        : decideRead(c, p, tool, contract, args, resourceRef, decision, target, actionId, deadline),
      { statementTimeoutMs: deadline.remaining() },
    );
  } catch (e) {
    if (e instanceof RollbackDenied) {
      const id = await recordDenied(deps, p, tool, e.code, resourceRef, decision.policyVersion);
      throw new StepDenied(e.code).withAction(id);
    }
    // The deadline passed while the intent transaction waited on locks. It rolled back, so this is
    // overload, not a decision: nothing was dispatched, reserved or recorded, and a retry is safe.
    if (e instanceof DeadlineError) throw new ContentionError();
    throw e;
  }
}

/** The intent transaction rolled back because of lock contention or queueing. Mapped to `busy`. */
class ContentionError extends Error {}

export interface Target {
  endpoint: string;
  credential: string;
  accountRef: string;
  /** Writes are fenced after a restore (read with the target, for an early answer). */
  fenced?: boolean;
}

export async function loadTarget(deps: PipelineDeps, p: Principal, tool: Pick<ToolRow, 'serverId'>): Promise<Target | undefined> {
  const acct = await deps.pool.query<{ account_ref: string; credential_ref: string; endpoint: string; fence: string }>(
    `SELECT da.account_ref, da.credential_ref, s.endpoint, write_fence_check() AS fence
       FROM downstream_accounts da JOIN tool_servers s ON s.id = da.server_id
      WHERE da.tenant_id = $1 AND da.server_id = $2`,
    [p.tenantId, tool.serverId],
  );
  const a = acct.rows[0];
  if (!a?.endpoint) return undefined;
  try {
    return { endpoint: a.endpoint, credential: await deps.secrets.get(a.credential_ref), accountRef: a.account_ref, fenced: a.fence !== 'ok' };
  } catch {
    return undefined;
  }
}

export async function loadFacts(
  deps: PipelineDeps,
  contract: ToolContract,
  toolTarget: Target,
  args: Record<string, unknown>,
  deadline: Deadline,
  p?: Principal,
): Promise<Facts | undefined> {
  // Facts come from the contract's facts server when it names one (with this tenant's credential there).
  const t = contract.facts.server && p ? await loadTarget(deps, p, { serverId: contract.facts.server }) : toolTarget;
  if (!t) return undefined;
  const r = await deps.connector.call({
    endpoint: t.endpoint,
    credential: t.credential,
    toolName: contract.facts.readTool,
    args: contract.facts.readArgs(args),
    idempotencyKey: `facts-${randomUUID()}`,
    timeoutMs: deadline.remaining(),
  });
  if (r.kind !== 'ok') return undefined;
  return contract.facts.parse(r.structured, t.accountRef, args);
}

async function decideRead(
  c: Client,
  p: Principal,
  tool: ToolRow,
  contract: ToolContract,
  args: Record<string, unknown>,
  resourceRef: string,
  decision: Decision,
  target: Target,
  actionId: string,
  deadline: Deadline,
): Promise<Authorized> {
  if (decision.effect === 'deny') throw new RollbackDenied(decision.code);
  // A read that policy wants a human for is not supported (approvals are for writes).
  if (decision.effect === 'approval_required') throw new RollbackDenied('APPROVAL_UNSUPPORTED');
  const live = await lockAuthority(c, p);
  if (live !== 'ok' && live !== 'shadow') throw new RollbackDenied(live); // shadow affects writes only
  await insertAction(c, p, tool, actionId, 'authorized', null, decision.policyVersion, { resourceRef });
  await appendEvent(c, p.tenantId, actionId, 'action.decided', decidedPayload(p, tool, decision.policyVersion, resourceRef, null));
  await markDispatched(c, p, tool, actionId);
  deadline.check(); // past the deadline: roll back the intent, the caller gets DECISION_TIMEOUT
  return { kind: 'authorized', actionId, tool, args, endpoint: target.endpoint, credential: target.credential, upstreamName: contract.upstreamName };
}

async function decideWrite(
  c: Client,
  deps: PipelineDeps,
  p: Principal,
  tool: ToolRow,
  contract: ToolContract,
  args: Record<string, unknown>,
  facts: Facts,
  resourceRef: string,
  decision: Decision,
  cost: { amountMinor: number; currency: string } | undefined,
  target: Target,
  actionId: string,
  deadline: Deadline,
  opts: CallOptions,
): Promise<Authorized | Early> {
  const toolKey = `${tool.serverId}:${tool.name}`;

  // 1. authority: tenant, agent, task, grant share-locked against the kill switch; the restore fence
  const live = await lockAuthority(c, p, { write: true });
  if (live !== 'ok' && live !== 'shadow') throw new RollbackDenied(live);

  // 2. subject: server-resolved, one pseudonym per person, share-locked against erasure
  const subject = await resolveSubject(c, p.tenantId, facts.subject!.kind, facts.subject!.identifier, tenantKey(deps, p.tenantId, 'subject-id'), deps.keys);

  // 3. identity: serialize all calls on the same (task, tool, identity); the unique index is the backstop
  const identityKey = hmacSha256(tenantKey(deps, p.tenantId, 'identity'), jcs({ tool: toolKey, id: identityValues(tool.identityFields!, args, subject) }));
  const fingerprint = hmacSha256(tenantKey(deps, p.tenantId, 'args'), jcs({ tool: toolKey, args: args as JsonValue }));
  await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 1))', [`${p.tenantId}|${p.taskId}|${toolKey}|${identityKey.toString('hex')}`]);
  // and all writes on the same resource (cross-task rule, per-resource budget creation)
  await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 2))', [`${p.tenantId}|${resourceRef}`]);

  const dek = await lockSubjectKey(c, p.tenantId, subject, deps.keys);
  if (!dek) throw new RollbackDenied('SUBJECT_UNRESOLVED'); // erasure pending or done

  const holder = (
    await c.query<{ id: string; state: string; args_fingerprint: Buffer; generation: number; created_at: Date; args_ciphertext: Buffer | null; primary_subject: string | null }>(
      `SELECT id, state, args_fingerprint, generation, created_at, args_ciphertext, primary_subject FROM actions
        WHERE tenant_id = $1 AND task_id = $2 AND tool_key = $3 AND identity_key = $4 AND slot_held
        ORDER BY generation DESC LIMIT 1`,
      [p.tenantId, p.taskId, toolKey, identityKey],
    )
  ).rows[0];

  let generation = 0;
  let forceReason: string | null = null;
  if (opts.repeatOf) {
    // A deliberate repeat: only of the action that currently holds this identity, and only once it succeeded.
    if (!holder || holder.id !== opts.repeatOf || holder.state !== 'succeeded') throw new RollbackDenied('ACTION_UNRESOLVED');
    generation = holder.generation + 1;
    forceReason = 'repeat';
  } else if (holder) {
    if (Buffer.from(holder.args_fingerprint).equals(fingerprint)) {
      // Same identity, same arguments: the original action stands. Nothing is dispatched.
      await appendEvent(c, p.tenantId, holder.id, 'action.duplicate', { agent: p.agentId, task: p.taskId, state: holder.state });
      return { kind: 'early', outcome: { kind: 'duplicate', actionId: holder.id, state: holder.state } };
    }
    if (holder.state !== 'succeeded' || tool.dedupeMode !== 'effect') throw new RollbackDenied('ACTION_UNRESOLVED');
    generation = holder.generation + 1;
    forceReason = 'differs_from_earlier';
  }
  if (!forceReason) {
    const other = await c.query(
      `SELECT 1 FROM actions WHERE tenant_id = $1 AND resource_ref = $2 AND risk <> 'read' AND task_id <> $3
          AND state IN ('pending_approval','authorized','dispatched','succeeded','unknown','partial','compensating') LIMIT 1`,
      [p.tenantId, resourceRef, p.taskId],
    );
    if (other.rowCount) forceReason = 'cross_task_resource';
  }

  // 4. effective decision: code floors can raise a permit to approval_required, never lower a deny
  let effect = decision.effect;
  if (effect === 'permit' && forceReason) effect = 'approval_required';

  const ident: ActionIdentity = {
    resourceRef,
    identityKey,
    fingerprint,
    generation,
    dedupeMode: tool.dedupeMode!,
    subject,
    forceReason,
    argsCiphertext: seal(dek, Buffer.from(jcs(args as JsonValue), 'utf8'), `action:${actionId}`),
  };

  // 5. shadow mode (non-production only): record what would happen, dispatch nothing
  if (live === 'shadow') {
    const wouldBe = effect;
    const code = decision.effect === 'deny' ? decision.code : undefined;
    await insertAction(c, p, tool, actionId, 'denied', 'SHADOW', decision.policyVersion, ident);
    await appendEvent(c, p.tenantId, actionId, 'action.shadow', {
      would_be: wouldBe,
      ...(code ? { code } : {}),
      ...(forceReason ? { force_reason: forceReason } : {}),
      tool: tool.gatewayName,
      policy_version: decision.policyVersion,
      agent: p.agentId,
      task: p.taskId,
      resource: resourceRef,
      ...(cost ? { amount_minor: cost.amountMinor, currency: cost.currency } : {}),
    });
    return { kind: 'early', outcome: { kind: 'shadow', actionId, wouldBe, ...(code ? { code } : {}) } };
  }

  if (decision.effect === 'deny') throw new RollbackDenied(decision.code);
  if (effect === 'approval_required' && !tool.approvalRole) {
    // No approver role is configured for this tool: nobody can approve it, so it fails closed.
    await insertAction(c, p, tool, actionId, 'denied', 'APPROVAL_UNSUPPORTED', decision.policyVersion, ident);
    await appendEvent(c, p.tenantId, actionId, 'action.denied', {
      ...deniedPayload(p, tool, 'APPROVAL_UNSUPPORTED', resourceRef),
      ...(forceReason ? { force_reason: forceReason } : {}),
    });
    return { kind: 'early', outcome: { kind: 'denied', code: 'APPROVAL_UNSUPPORTED', actionId } };
  }

  // 6. record the action, claim it for dispatch, then reserve budget against it last: the shared budget
  // rows stay locked only for the reserve, the ledger flush and the commit. All of it commits together
  // before anything is sent, or none of it does. For approvals the money is held while a human decides.
  const pendingApproval = effect === 'approval_required';
  if (!pendingApproval) {
    // the resource as it was before this write, kept for reconciliation and compensation
    ident.factsCiphertext = seal(dek, Buffer.from(jcs(facts.attrs as JsonValue), 'utf8'), `facts:${actionId}`);
  }
  await insertAction(c, p, tool, actionId, pendingApproval ? 'pending_approval' : 'authorized', null, decision.policyVersion, ident, opts.repeatOf);
  if (!pendingApproval) {
    await appendEvent(c, p.tenantId, actionId, 'action.decided', {
      ...decidedPayload(p, tool, decision.policyVersion, resourceRef, subject),
      ...(cost ? { amount_minor: cost.amountMinor, currency: cost.currency } : {}),
    });
    await markDispatched(c, p, tool, actionId);
  }
  if (cost) {
    const accounts = await c.query<{ id: string }>(
      `SELECT id FROM budget_accounts
        WHERE tenant_id = $1 AND currency = $2 AND period_start <= now() AND period_end > now()
          AND ((scope_type = 'tenant' AND scope_id = $1) OR (scope_type = 'agent' AND scope_id = $3)
               OR (scope_type = 'grant' AND scope_id = $4))`,
      [p.tenantId, cost.currency, p.agentId, p.grantId],
    );
    if (!accounts.rowCount) throw new RollbackDenied('BUDGET_UNCONFIGURED');
    const ids = accounts.rows.map((r) => r.id);
    if (facts.resourceLimit && facts.resourceLimit.currency === cost.currency) {
      // One account per payment, across tasks. Created on first use under the resource lock.
      const rid = `res:${resourceRef}:${cost.currency}`;
      await c.query(
        `INSERT INTO budget_accounts(tenant_id, id, scope_type, scope_id, currency, period_start, period_end, limit_minor)
         VALUES ($1,$2,'resource',$3,$4,'2000-01-01','9999-01-01',$5) ON CONFLICT DO NOTHING`,
        [p.tenantId, rid, resourceRef, cost.currency, facts.resourceLimit.amountMinor],
      );
      ids.push(rid);
    }
    const r = await timedBudget(() =>
      c.query<{ short: string | null }>('SELECT reserve_budget($1,$2,$3,$4) AS short', [p.tenantId, actionId, ids, cost.amountMinor]),
    );
    if (r.rows[0]?.short) throw new RollbackDenied('BUDGET_EXCEEDED');
  }
  if (pendingApproval) {
    await appendEvent(c, p.tenantId, actionId, 'action.decided', {
      ...decidedPayload(p, tool, decision.policyVersion, resourceRef, subject),
      decision: 'approval_required',
      ...(forceReason ? { force_reason: forceReason } : {}),
      ...(cost ? { amount_minor: cost.amountMinor, currency: cost.currency } : {}),
    });
    const notice = await createApproval(c, deps, {
      p, tool, actionId, args, facts, subjectKey: dek, policyVersion: decision.policyVersion, forceReason,
      earlier: holder ?? null, subject, cost,
    });
    deadline.check();
    return { kind: 'early', outcome: { kind: 'pending', actionId, expiresAt: notice.display.expires_at }, notice };
  }
  deadline.check();
  return {
    kind: 'authorized', actionId, tool, args: contract.toUpstream ? contract.toUpstream(args, facts) : args,
    endpoint: target.endpoint, credential: target.credential, upstreamName: contract.upstreamName, resultKey: dek,
  };
}

/**
 * Share-lock tenant, agent, task and grant against the kill switch. For anything that can write
 * downstream (`write`), also check the restore fence in the same statement (ADR-0022): after a restore
 * the database may not know about effects that happened, so writes wait for restore reconciliation.
 */
export async function lockAuthority(c: Client, p: Principal, opts: { write?: boolean } = {}): Promise<'ok' | 'shadow' | 'AGENT_DISABLED' | 'GRANT_INVALID' | 'WRITES_FENCED'> {
  const r = await c.query<{ s: string; f: string }>(
    opts.write ? 'SELECT authority_lock($1, $2, $3, $4) AS s, write_fence_check() AS f' : `SELECT authority_lock($1, $2, $3, $4) AS s, 'ok' AS f`,
    [p.tenantId, p.agentId, p.taskId, p.grantId],
  );
  const s = r.rows[0]?.s;
  if (r.rows[0]?.f !== 'ok') return 'WRITES_FENCED';
  if (s === 'ok' || s === 'shadow' || s === 'AGENT_DISABLED' || s === 'GRANT_INVALID') return s;
  return 'GRANT_INVALID';
}

/** The restore fence alone, for downstream-writing paths that do not run lockAuthority. */
export async function writesFenced(c: Client | Pool): Promise<boolean> {
  return (await c.query<{ f: string }>('SELECT write_fence_check() AS f')).rows[0]?.f !== 'ok';
}

export async function markDispatched(c: Client, p: Principal, tool: ToolRow, actionId: string): Promise<void> {
  const u = await c.query(`UPDATE actions SET state = 'dispatched', dispatched_at = now() WHERE id = $1 AND state = 'authorized'`, [actionId]);
  if (u.rowCount !== 1) throw new Error('claim failed');
  await appendEvent(c, p.tenantId, actionId, 'action.intent', {
    idempotency_key: actionId,
    tool: tool.gatewayName,
    tool_version: tool.version,
    server: tool.serverId,
  });
}

interface ActionIdentity {
  resourceRef?: string;
  identityKey?: Buffer;
  fingerprint?: Buffer;
  generation?: number;
  dedupeMode?: string;
  subject?: string;
  forceReason?: string | null;
  argsCiphertext?: Buffer;
  factsCiphertext?: Buffer;
}

async function insertAction(
  c: Client,
  p: Principal,
  tool: ToolRow,
  id: string,
  state: 'authorized' | 'denied' | 'pending_approval',
  denyCode: string | null,
  policyVersion: string,
  x: ActionIdentity = {},
  repeatOf?: string,
): Promise<void> {
  await c.query(
    `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key,
                         risk, policy_version, state, deny_code, resource_ref, identity_key, args_fingerprint,
                         generation, dedupe_mode, primary_subject, force_reason, args_ciphertext, repeat_of, facts_ciphertext)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
    [id, p.tenantId, p.agentId, p.grantId, p.initiatorId, p.taskId, tool.id, `${tool.serverId}:${tool.name}`,
     tool.risk, policyVersion, state, denyCode, x.resourceRef ?? null, x.identityKey ?? null, x.fingerprint ?? null,
     x.generation ?? 0, x.dedupeMode ?? null, x.subject ?? null, x.forceReason ?? null, x.argsCiphertext ?? null, repeatOf ?? null,
     x.factsCiphertext ?? null],
  );
}

function decidedPayload(p: Principal, tool: ToolRow, policyVersion: string, resource: string, subject: string | null): Record<string, JsonValue> {
  return {
    decision: 'permit',
    tool: tool.gatewayName,
    tool_version: tool.version,
    risk: tool.risk,
    policy_version: policyVersion,
    agent: p.agentId,
    initiator: p.initiatorId,
    task: p.taskId,
    grant: p.grantId,
    resource,
    ...(subject ? { subject } : {}),
  };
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

/**
 * Record a denial for a resolved tool as its own action row. Write denials carry no identity columns,
 * so they never hold a dedupe slot. Returns the action id. Throws if the ledger cannot be written.
 */
async function recordDenied(deps: PipelineDeps, p: Principal, tool: ToolRow, code: string, resource?: string, policyVersion = 'n/a'): Promise<string> {
  const id = randomUUID();
  await tx(deps.pool, async (c) => {
    await c.query(
      `INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key,
                           risk, policy_version, state, deny_code, resource_ref)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'denied',$11,$12)`,
      [id, p.tenantId, p.agentId, p.grantId, p.initiatorId, p.taskId, tool.id, `${tool.serverId}:${tool.name}`, tool.risk, policyVersion, code, resource ?? null],
    );
    await appendEvent(c, p.tenantId, id, 'action.denied', { ...deniedPayload(p, tool, code, resource), risk: tool.risk });
  });
  return id;
}

async function recordRequestDenied(pool: Pool, p: Principal, code: string, toolRef: string): Promise<void> {
  await tx(pool, (c) =>
    appendEvent(c, p.tenantId, null, 'request.denied', { code, tool_ref: toolRef, agent: p.agentId, initiator: p.initiatorId, task: p.taskId }),
  );
}

// ------------------------------------------------------------------------------ dispatch path

/**
 * Failure classification. `failed` must mean proven non-execution (state-machine.md).
 * - Nothing was sent (before_send): failed.
 * - Read tools have no effect: any failure is failed.
 * - A write's tool error is failed only if the connector declares `explicit_rejection`; otherwise unknown.
 * - Any timeout or transport error after send on a write: unknown. Never failed.
 */
export function classify(tool: ToolRow, r: ConnectorResult | undefined, e: unknown): { state: 'succeeded' | 'failed' | 'unknown' | 'partial'; code?: Code } {
  if (r?.kind === 'ok') return { state: 'succeeded' };
  if (r?.kind === 'tool_error') {
    if (tool.risk === 'read') return { state: 'failed', code: 'UPSTREAM_ERROR' };
    // A proven partial effect, reported in a structured way by a connector that declares it can.
    const s = r.structured as { partial?: unknown; applied?: unknown } | undefined;
    if (tool.reconciliationSpec?.reports_partial && s?.partial === true && s.applied && typeof s.applied === 'object')
      return { state: 'partial', code: 'OUTCOME_PARTIAL' };
    return tool.reconciliationSpec?.non_execution_proof.includes('explicit_rejection')
      ? { state: 'failed', code: 'UPSTREAM_REJECTED' }
      : { state: 'unknown', code: 'OUTCOME_UNKNOWN' };
  }
  if (e instanceof ConnectorError && e.phase === 'before_send') return { state: 'failed', code: 'UPSTREAM_UNREACHABLE' };
  const timedOut = e instanceof ConnectorError && e.timedOut;
  if (tool.risk === 'read') return { state: 'failed', code: timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_ERROR' };
  return { state: 'unknown', code: 'OUTCOME_UNKNOWN' };
}

export async function dispatch(deps: PipelineDeps, p: Principal, a: Authorized): Promise<CallOutcome> {
  let result: ConnectorResult | undefined;
  let error: unknown;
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
    error = e;
  }
  const { state, code } = classify(a.tool, result, error);
  const keep = (state === 'succeeded' && result?.kind === 'ok') || state === 'partial';
  let bytes = 0;
  let tooLarge = false;
  if (result?.kind === 'ok') {
    bytes = Buffer.byteLength(JSON.stringify([result.content, result.structured ?? null]));
    tooLarge = bytes > deps.config.maxResultBytes;
  }

  try {
    await tx(deps.pool, async (c) => {
      // The recovery worker may have moved a slow call to `unknown` meanwhile. A late answer is then evidence
      // for reconciliation; anything already resolved is left alone.
      const cur = (await c.query<{ state: string }>('SELECT state FROM actions WHERE id = $1 FOR UPDATE', [a.actionId])).rows[0]?.state;
      if (cur !== 'dispatched' && cur !== 'unknown') return;
      if (cur === 'unknown' && state === 'unknown') return;
      // One statement: new state, a late-response proof, the kept result (a write's result or proven partial
      // effect, encrypted under the subject key), the human flag for partials, and the reconcile schedule.
      const resultCt = keep && result && a.resultKey && !tooLarge
        ? seal(a.resultKey, Buffer.from(JSON.stringify(result.structured ?? null), 'utf8'), `result:${a.actionId}`)
        : null;
      await c.query(
        `UPDATE actions SET state = $2::action_state,
                outcome_proof = CASE WHEN $3::boolean THEN 'late_response' ELSE outcome_proof END,
                result_ciphertext = COALESCE(result_ciphertext, $4::bytea),
                needs_human = needs_human OR $2::text = 'partial',
                next_reconcile_at = CASE WHEN $2::text = 'unknown' THEN now() + interval '5 seconds' ELSE next_reconcile_at END
          WHERE id = $1`,
        [a.actionId, state, cur === 'unknown', resultCt],
      );
      // Budget follows the outcome: committed on success, released on proven non-execution, held while unknown.
      if (state === 'succeeded' || state === 'partial') await timedBudget(() => c.query('SELECT commit_reservations($1)', [a.actionId]));
      if (state === 'failed') await timedBudget(() => c.query('SELECT release_reservations($1)', [a.actionId]));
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
    // `dispatched`; the recovery worker (Phase 4) moves it to `unknown` and reconciles it.
    return { kind: 'failed', code: 'OUTCOME_NOT_RECORDED', actionId: a.actionId };
  }

  if (state === 'succeeded' && result?.kind === 'ok') {
    if (tooLarge) return { kind: 'failed', code: 'RESULT_TOO_LARGE', actionId: a.actionId };
    return { kind: 'ok', actionId: a.actionId, content: result.content, structured: result.structured };
  }
  if (state === 'unknown') return { kind: 'unknown', actionId: a.actionId };
  if (state === 'partial') return { kind: 'failed', code: 'OUTCOME_PARTIAL', actionId: a.actionId };
  return { kind: 'failed', code: code ?? 'UPSTREAM_ERROR', actionId: a.actionId };
}
