# Agent Airlock: Threat Model (Phase 0)

Status: draft for review. No code exists yet. Every row marked **Test** names a test that must fail before the feature exists and pass after.

## 1. Scope

Airlock sits between an AI agent (MCP client) and downstream tools. v1 wedge: customer support agents doing refunds (billing), ticket changes (ticketing) and customer email.

In scope: the gateway, its Postgres, the approver surface, the checkpoint signer, connectors to downstream systems.
Out of scope for v1: A2A, multi-hop delegation, shadow-agent discovery, ML risk scoring, stdio interception, compliance packs.

## 2. Assets (what an attacker wants)

| Asset | Why it matters |
|---|---|
| Downstream credentials (Stripe keys, Zendesk tokens, mail relay) | Holding them is full authority over the tenant's systems. |
| Money (refund budget) | Direct financial loss. |
| Customer data and customer-facing messages | Privacy breach, brand harm, irreversible once sent. |
| Ledger integrity | The evidence that the other controls worked. |
| Policy and tool-definition integrity | Controls what is permitted. |
| Approver authority | Lets a human say yes to a risky action. |
| Availability of the decision path | Fail closed means an outage stops agents, not that it opens the gate. |

## 3. Actors and trust

| Actor | Trust | Notes |
|---|---|---|
| Agent (LLM plus its client) | **Untrusted.** Assume it is adversarial or manipulated. | Holds only an Airlock token. Everything it sends is hostile input. |
| End customer / ticket author | Untrusted | Their text reaches the agent, so it is a prompt-injection source. |
| Downstream tool server (3rd-party MCP server) | Untrusted for content, trusted for the action it was configured to perform | Descriptions and results are data. |
| Downstream first-party APIs (Stripe, Zendesk) | Trusted to enforce their own auth and idempotency | Responses are still validated. |
| Approver (human) | Trusted within their tenant role | Authenticates separately. Can be tricked by what they are shown. |
| Tenant admin / policy author | Trusted for their tenant, audited | Can widen authority, so policy changes are ledger events. |
| Airlock operator / DBA | **Partially trusted.** Must not be able to silently rewrite history. | Mitigated by external signed checkpoints. Not eliminated. |
| Gateway process | Trusted. Compromise equals downstream authority. | Least-privilege credentials, no secrets in DB. |

## 4. Trust boundaries

```
 Agent client ──(Airlock bearer token, MCP 2026-07-28 over HTTPS)──▶ [B1] MCP front door
                                                                       │ authenticate, resolve, validate, facts, policy,
                                                                       │ reserve, approval gate, intent, dispatch, outcome
                                         Postgres (ledger, actions, budgets, approvals, jobs) ◀─[B2]
                                                                       │
 Approver browser / Slack ──(separate IdP, separate listener)──▶ [B3] Approver surface ──▶ same Postgres
                                                                       │
                                 per-tenant downstream credentials ──▶ [B4] Connectors ──▶ Stripe / Zendesk / Mail / mock MCP servers
 Checkpoint signer (own key, own role) ──reads head──▶ Postgres;  writes signed head ──▶ [B5] external append-only store
```

- **B1**: everything inbound is hostile until authenticated and validated.
- **B3**: a different process, port, token audience and identity provider from B1. The agent's token must be useless there.
- **B4**: the agent's token never crosses this boundary. Credentials are resolved by reference at call time.
- **B5**: the only control that holds against someone with database superuser.

## 5. Threats and controls

Status: **Full** means the control closes the threat as stated. **Partial** means a residual risk remains, described in section 6.

| ID | Threat | Control | Inv. | Test | Status |
|---|---|---|---|---|---|
| T1 | Cross-tenant resource id in arguments (confused deputy) | Tenant comes from the verified token. Ownership is resolved by a server-side lookup using per-tenant downstream credentials. Cedar requires `resource.tenant == principal.tenant`. Not-found and not-yours return the same code. | 5 | A1 | Full |
| T2 | Extra, invented or smuggled arguments (`tenant_id`, `dry_run`, `idempotency_key`, `account`) | Zod `.strict()` schemas pinned to the accepted tool version. Gateway-owned fields cannot be expressed in the agent-facing schema. | 5 | A2 | Full |
| T3 | Stolen or replayed agent token | Token exchange (RFC 8693) issues tokens with `aud` = gateway and a lifetime of at most 5 minutes, enforced by the verifier. Tokens are kept out of logs, results and errors (canary test). Agent, task and grant status are read from the database on every call. Kill switch and grant revocation take effect before expiry. **No sender constraint in v1 (accepted risk):** a stolen token works from anywhere until expiry, bounded by its grant and budgets. | 2, 5 | token tests | Partial |
| T4 | Token passthrough: agent token forwarded downstream | Connectors build requests only from gateway-held credentials. The mock downstream records headers, and a test fails if the agent token appears. | 2 | A11 | Full |
| T5 | Prompt injection in a tool result widens authority | No code path reads tool results into grant, policy, approval or budget decisions. Results are returned to the agent as data only. Compensation arguments are typed fields from the recorded result, validated by Zod, never free text. | 3, 5 | A9 | Full for gateway authority. Partial for agent behaviour (section 6). |
| T6 | Tool poisoning or rug pull (changed description or schema) | Definitions are pinned by hash over `{name, description, inputSchema, outputSchema, annotations}`. A changed hash creates a `quarantined` version and calls are denied until a human accepts. The agent sees the accepted description, never the live one. | 5 | A8 | Partial (detection lag) |
| T7 | Agent approves its own action | Separate listener, token audience and IdP. Approvers are rows in `approvers`, never agents, must hold the required role, and must differ from the task initiator (checked in SQL). The approver endpoint rejects any Airlock agent token. No MCP elicitation or `input_required` result is ever produced for approval. | 6 | A12 | Full |
| T8 | Approval replay, expiry, or argument swap | Approval is bound to a keyed HMAC over `JCS{tenant, agent, tool, tool_def_version, args, policy_version, initiator_id, task_id}` (ADR-0006). Any policy change invalidates open approvals. Consumption is a compare-and-set in the dispatch transaction. The hash is recomputed at dispatch. Expiry uses database time. | 7 | A3 | Full |
| T9 | Approver deceived by what they see | The approver page renders the server's normalized arguments and resolved resource facts. Agent-supplied justification, if any, is shown in a separate box labelled untrusted. | 6 | render test | Partial (humans) |
| T10 | Budget overspend by concurrency | Reserve, commit and release in one transaction with `SELECT ... FOR UPDATE` on the budget row. Accounts are locked in id order. A `CHECK` constraint backs it up. | 8 | A4 | Full |
| T11 | Budget stuck reserved after `UNKNOWN` | By design, held until reconciled. Alert on age. Human resolution path in the runbook. | 9 | unknown tests | Partial (availability) |
| T12 | Crash between dispatch and outcome causes duplicate side effect | `dispatched` is committed with the idempotency key before any network call. The reconciler moves stuck `dispatched` to `unknown` and resolves only with proof (ADR-0015). Tested with a real SIGKILL, both before and after the downstream acted. | 4, 9 | A5 (crash.test) | Full for tools with key dedupe or readable state. Others go to a human. |
| T13 | Ledger unavailable yet downstream still called | Intent write must commit before dispatch. Any DB error on that path returns deny. | 1, 4 | A6 | Full |
| T14 | Ledger rewritten | App role has INSERT and SELECT only. Triggers reject UPDATE, DELETE and TRUNCATE. A hash chain per tenant detects edits. A separate signer (`airlock_signer`, reads heads only) publishes signed heads every interval; `verify` checks the chain, the canonical form of every payload, and every checkpoint (ADR-0018). In production the key is a non-exportable KMS key and the store is write-once storage in a separate account; here both are local stand-ins. | 4 | A7, operate.test | Partial: detective; unanchored tail; KMS and Object Lock not built. |
| T15 | Secrets or personal data in ledger or logs | Fields are classified in the tool definition (`secret`, `pii`). Secrets are dropped before hashing. PII becomes a per-record random-key HMAC commitment, with plaintext and key in a per-subject encrypted sidecar. The ledger holds pseudonymous ids and no unkeyed hashes of arguments (ADR-0007). Canary-secret test over ledger and log output. | 4 | redaction test | Full for classified fields. Partial for unclassified free text. |
| T16 | Kill switch ineffective or stale | Agent and tenant status are read inside the reserve transaction and again inside the dispatch-claim transaction. No cache is trusted for this check. | 1 | A10 | Partial (in-flight calls cannot be recalled) |
| T17 | Bad or tampered policy | Policies are versioned (hash of schema and text), validated strictly on activation with zero validation errors, linted so every forbid covers both actions, and activation is a ledger event. **Any Cedar evaluation error denies**, because Cedar itself skips an erroring forbid and allows (found in testing, ADR-0011). A row edited in place fails its hash check and denies. | 1 | authority.test | Full |
| T18 | Shadow mode used in production, or used as a bypass | Shadow mode cannot be set when the environment is production. Shadow writes are recorded and **never dispatched** (dry run, not monitor mode, ADR-0012). | 1 | authority.test | Full |
| T19 | Resource exhaustion on the decision path | Body size limit, per-agent rate limit, per-request deadline, bounded DB pool. Any of these tripping means deny. | 1 | limit tests | Partial |
| T20 | TOCTOU between facts and dispatch | Facts, policy and budget are re-checked inside the dispatch-claim step. Connectors also send downstream preconditions where supported (for example expected ticket version). | 1 | recheck test | Partial |
| T21 | Compensation misused or run on changed state | Compensation is its own action through the same pipeline and ledger. Preconditions are read live. On mismatch it stops and escalates. | 10 | Phase 4 | Partial |
| T22 | Email used to exfiltrate or deceive | Recipient is resolved server-side from the ticket requester. Outbox hold with cancel. Body content is free text and is not fully controllable. | 5 | Phase 4 | Partial |
| T23 | Gateway compromise yields downstream authority | Per-tenant, least-privilege credentials by reference to a secret store. No downstream secrets in the database or logs. Network egress limited to connector hosts. | 2 | config review | Partial |
| T24 | MCP header and body disagreement | The 2026-07-28 transport requires `Mcp-Method` and `Mcp-Name` to match the body. We reject on mismatch (`HeaderMismatch`, `-32020`) and make all decisions from the validated body. | 1 | protocol test | Full |
| T25 | Denial responses leak policy internals or resource existence | Stable code plus a fixed hint per code. No rule names, no entity data. Not-found and not-yours are indistinguishable. | 5 | denial-shape test | Full |
| T26 | Mutable projections edited (`actions`, `budget_*`) to disagree with the ledger | `verify` derives each action's state from its events and reports rows that disagree (ADR-0018). | 4 | operate.test | Partial (detective only; budget rows are not yet replayed) |
| T27 | Clock games | Expiry and ordering use database `now()`, not the application clock. | 7 | expiry test | Full |
| T28 | Agent retries or varies a write to duplicate it (refund changed by one cent, email re-sent) | Per-task unique index on declared identity fields (refund: payment id; email: ticket and recipient; field update: ticket and field, while unresolved). Same arguments return the original. Different arguments need approval and show the earlier action. Repeats need approval. Cross-task writes on one resource need approval. Per-payment caps (ADR-0005). | 8 | A13 | Full for declared identity fields. Gap if a tool's identity fields are chosen too narrowly. Each tool gets a vary-every-other-argument test. |
| T30 | Initiator forged or chosen by the agent | Initiator is proven by an IdP token or a signed event from a registered system, checked by the exchange endpoint, which only registered hosts can call. Event requester and assignee are data and grant nothing. | 5 | A14 | Full if host and agent are separate processes. **Partial if they share a process** (section 6). |
| T31 | Exchange endpoint abused (over-broad grant, replayed signed event) | Grant is the intersection of ceiling, initiator rights, template and request, and over-asking is refused. Signed events carry nonces. Hosts are registered and limited to listed agents and templates. | 5 | A14 | Full |
| T32 | Ticket opened by an attacker triggers an event-initiated task | Rights from the template only. Resources limited to gateway-made server-side links. Money and email always need approval. Event ids are single-use (replay cannot create a second task and escape dedupe). Event freshness window. Rate limits per system and requester. Event initiators can never approve. | 5, 6 | A15 | Full for authority. Partial for volume (approval fatigue). |
| T33 | Erasure destroys a key that a live action still needs, or a new action slips in during erasure | Subject row lock. Key not destroyed while the person has `pending_approval`, `authorized`, `dispatched`, `unknown`, `partial` or `compensating` actions, or an open compensation window. `erasure_pending` denies new writes. | 4, 10 | A16 | Full |
| T34 | Late downstream apply after we declared `failed`, causing a duplicate on retry | `failed` requires proof of non-execution (explicit no-effect rejection, key lookup after the in-flight horizon, or a fence). Ambiguity is always `unknown`. | 9 | A17 | Partial (depends on connector proof kind; `none` stays `unknown`) |
| T35 | Cedar policy too broad (tenant writes `permit` for everything) | Code floors no policy can relax: grant tool list, ownership, subject, preconditions, per-call limit, budget, dedupe, approval floors. | 1, 5, 8 | authority.test | Full for the floors. Policy content is the tenant's responsibility. |
| T36 | Exchange abused by a compromised host | The host is limited to its listed agents and templates. It still needs a valid IdP token for a real initiator and a signature from the agent key. Single-use assertions. | 5 | sts.test | Partial: a host holding both an agent key and a stolen IdP token can mint tokens for that user until the IdP token expires. |
| T37 | Compromised gateway approves its own pending action | The runtime role may only consume or void approvals and cannot move an action out of `pending_approval`. Only `decide_approval()` (owner, called by the approver role) can (found in testing, ADR-0014). | 6 | approvals.test | Full at the database. A compromised gateway still holds downstream credentials (T23). |
| T38 | Approver login replay or phishing | ID token must be from a registered approver IdP (not the initiator IdP config, not the token service), have the approver audience, and be at most 10 minutes old. Sessions are 15 minutes, HttpOnly, SameSite=Strict. CSRF token and same-Origin on decisions. | 6 | approvals.test | Partial: no nonce or PKCE yet, so a stolen ID token opens a session until it expires. |
| T39 | Forged or replayed Slack click | Slack signature over the raw body, 5-minute window, constant-time compare. The Slack user must map to an active approver with the role, who is not the initiator. A replayed click finds the approval already decided. | 6, 7 | approvals.test | Full against outsiders. Partial against a compromised Slack workspace. |
| T40 | Personal data sent to Slack | Opt-in per tenant (channel configuration). Messages carry only what the approver needs. | 4 | config | Accepted risk |
| T41 | Same-key retry after the downstream forgot the key creates a second effect (Stripe: at least 24 h) | Same-key retries only within `key_retention_seconds` (refunds: 23 h). After that, only verifying reads. `unknown -> failed` requires a recorded proof (trigger). | 9 | recovery.test, connectors.test | Full for declared windows. Depends on the declared window being shorter than the downstream's. |
| T42 | Compensation misused by whoever runs it | Operator CLI only, no agent tool. Requester recorded in the ledger. Live preconditions are read and the run stops on any change. Child action is ledgered and has its own idempotency key. | 10 | recovery.test | Partial: not policy-evaluated, and operator identity is a name, not an authenticated login (ADR-0016). |
| T43 | Email sent twice after a relay timeout | Timeout means `unknown` and `needs_human`. Resent only if the relay dedupes on Message-ID. | 9 | recovery.test | Full in the gateway. Depends on the provider (none chosen yet). |
| T44 | Email to someone other than the customer, or header injection | No recipient argument: the gateway uses the ticket requester. CR and LF refused in the subject. | 5 | recovery.test | Full. The body is still free text (T22). |
| T45 | Native connector trusts a credential that points at another tenant's account | Connector reports the credential's own account (Stripe `/v1/account`, Zendesk subdomain), checked against `downstream_accounts`. | 1, 5 | connectors.test | Partial: per-object ownership is not visible in these APIs (ADR-0017). |
| T46 | Metrics endpoint leaks tenant data or is used for label injection | Separate port bound to an internal interface; no tenant, agent, task, resource or subject labels; tool names that are not plain identifiers become `other` (ADR-0019). | 5 | operate.test | Partial: reveals per-tool traffic volume to anyone who can reach the port. |
| T29 | Dependency or SDK supply chain | Exact version pins, committed lockfile, `pnpm audit` in CI. The v2 SDK is new, so we wrap it behind our own thin transport interface. | 2 | CI | Partial |

## 6. What is only partially guaranteed

State these plainly to users.

1. **Tamper evidence has a gap.** Signed checkpoints are periodic. Rows appended after the last checkpoint can be rewritten by a database superuser without detection until the next one. The window equals the checkpoint interval. Without an external store that the operator cannot write to, the guarantee reduces to the hash chain alone, which an admin can recompute.
2. **`UNKNOWN` is only recoverable when the downstream helps.** Safe recovery needs a downstream that honours idempotency keys, or whose state can be read to prove whether the effect happened. For a downstream with neither, the action stays `unknown`, the budget stays reserved, and a human decides.
3. **Quarantine detects change after it happens.** For third-party MCP servers the gateway learns of a changed definition by polling `tools/list` (honouring `ttlMs`) and by `subscriptions/listen`. Between change and detection, calls run against the pinned schema but a possibly changed implementation. First-party adapters are versioned in our code and do not have this gap.
4. **The kill switch stops new work, not work in flight.** A request already past the dispatch claim reaches the downstream. Refunds already sent cannot be recalled.
5. **Prompt injection is bounded, not prevented.** The gateway guarantees injected text cannot change a grant, policy, budget or approval. A manipulated agent can still spend its legitimate authority wrongly, up to its limits, and can ask an approver for something bad. Limits and human review are the backstop.
6. **Approvers can be fooled.** We show exact normalized arguments and facts. We cannot prevent a person approving something harmful that is accurately displayed.
7. **Email content is free text.** Recipient and rate are controlled. Body content is not inspected in v1.
8. **Ledger-down means outage.** Failing closed trades availability for safety. Denials during an outage cannot be written to the ledger (it is the thing that is down). They are counted in metrics and logged without payload.
9. **Facts can be stale by dispatch time.** We re-read before dispatch, but a race of milliseconds remains unless the downstream supports conditional writes.
10. **Compensation is not undo.** Every compensable tool declares residual effects. A refund cannot unsend the customer's notification email.
11. **Initiator binding in a shared process is partial.** If host and agent run in one process, agent code can reach the exchange credentials or the initiator proof. Deploy them apart.
12. **Dedupe is only as good as each tool's identity fields.** A badly chosen field set can be varied around. Per-payment caps and cross-task approval are the backstop.
14. **Stolen tokens work until expiry** (5 minutes at most) because tokens are not sender-constrained. Keeping tokens out of the model's context is the host's job, and the gateway cannot verify it.
15. **Event-initiated volume.** Forced approvals stop a ticket spammer from moving money or sending email, but can flood approvers.
13. **Erasure covers our side only.** Downstream systems keep their own copies.
16. **Capacity is limited, and overload is visible to agents.** One gateway process saturated at about 42 calls/s on a laptop; three reached 60–64 (ADR-0020). Each tenant's ledger head and each shared budget row is a serialization point. Past saturation, calls return `busy` before dispatch (nothing recorded, safe to retry). After dispatch, a call whose outcome could not be recorded is left for the reconciler. Both are safe, but agents must handle `busy`, and a caller that never retries loses work.
17. **A restore from backup forgets actions that really happened.** Writes are fenced automatically after a restore or failover, and stay fenced until a platform operator runs restore reconciliation (ADR-0022, runbook section 8). That recovers lost refunds from the downstream, so the same refund again needs approval. Limits:
    - Ticket updates and email cannot be enumerated in v1, so they are reported, not recovered.
    - A logical restore into the same cluster is caught only through checkpoints, so a lost window shorter than the checkpoint interval goes unnoticed.
    - Recovered actions do not count against agent or tenant budgets.

## 7. Mapping to the required adversarial tests

| Id | Required test | Threat |
|---|---|---|
| A1 | Cross-tenant resource id in arguments is denied | T1 |
| A2 | Extra or invented argument is denied | T2 |
| A3 | Replayed, expired or altered-argument approval is rejected | T8 |
| A4 | 100 concurrent refunds cannot exceed the cap | T10 |
| A5 | Process killed between dispatch and outcome recovers without duplicate side effect | T12 |
| A6 | Ledger database down means no downstream call | T13 |
| A7 | Edited or deleted ledger row is detected | T14 |
| A8 | Changed tool description is quarantined | T6 |
| A9 | Prompt-injected instructions in a tool result cannot widen authority | T5 |
| A10 | Kill switch stops pending and approved-but-undispatched actions | T16 |

Added by this design: A11 (agent token never reaches downstream), A12 (agent token rejected by approver surface), A13 (identical write in one task dispatches once, 100 parallel), A14 (grant is the intersection, and over-asking is refused), A15 (event-initiated task limits and replay), A16 (erasure blocked while live actions exist), A17 (no `unknown → failed` without proof, including a late downstream apply), and A18 (the kill switch and the dispatch claim cannot interleave: a killed agent never reaches `dispatched`).

## 8. Assumptions

- TLS terminates in front of both listeners. Network policy keeps Postgres reachable only from Airlock components.
- The IdP that issues agent and approver tokens is not compromised.
- Host clocks are not trusted. Postgres time is the reference.
- Secrets are supplied by environment or secret store. The dev compose file uses throwaway generated values.
