# Data model (Postgres 16+)

Design-level DDL. It will become the first migration in Phase 1, trimmed to what Phase 1 needs. Types and constraints are the contract. Nothing here has been run yet.

## Roles

| Role | Rights | Used by |
|---|---|---|
| `airlock_owner` | Owns objects, runs migrations. Not used at runtime. | migration job |
| `airlock_app` | SELECT/INSERT/UPDATE on projections. **INSERT and SELECT only on `ledger_events`.** UPDATE on `ledger_heads`. | gateway, workers |
| `airlock_approver` | Narrow: read pending approvals, write approval decisions. Cannot touch `actions` directly. Goes through `SECURITY DEFINER` functions. | approver surface |
| `airlock_signer` | SELECT on `ledger_heads` and `ledger_events`. Nothing else. | checkpoint signer |
| `airlock_verifier` | SELECT only. | verification CLI |

## Core tables

```sql
CREATE TYPE risk_class   AS ENUM ('read','reversible','compensable','irreversible');
CREATE TYPE action_state AS ENUM ('proposed','denied','pending_approval','rejected','expired',
  'authorized','dispatched','succeeded','failed','partial','unknown',
  'compensating','compensated','compensation_failed');

CREATE TABLE tenants (
  id text PRIMARY KEY, status text NOT NULL CHECK (status IN ('active','halted')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE agents (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id        text NOT NULL,
  owner     text NOT NULL,                       -- accountable human or team
  status    text NOT NULL CHECK (status IN ('active','suspended','killed')),
  ceiling   jsonb NOT NULL,                      -- maximum tools, resource scope and limits this agent can ever hold
  workload_identity jsonb NOT NULL,              -- how it authenticates: {"kind":"jwk","kid":..} or {"kind":"spiffe","id":..}
  status_changed_at timestamptz NOT NULL DEFAULT now(),
  status_changed_by text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

-- Who may perform token exchange. Hosts and orchestrators, never agents.
CREATE TABLE hosts (
  tenant_id text NOT NULL, id text NOT NULL,
  auth jsonb NOT NULL,                           -- how the host authenticates to the exchange endpoint
  allowed_agents text[] NOT NULL, allowed_templates text[] NOT NULL,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id)
);

-- Systems whose signed events can name an initiator (ticketing webhook).
CREATE TABLE registered_systems (
  tenant_id text NOT NULL, id text NOT NULL,
  verification jsonb NOT NULL,                   -- public key or secret reference. Never the secret.
  allowed_event_types text[] NOT NULL,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE system_event_nonces (               -- replay protection for signed events
  tenant_id text NOT NULL, system_id text NOT NULL, event_id text NOT NULL,
  seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, system_id, event_id)   -- insert in the same transaction as task creation. A duplicate rejects the exchange.
);                                               -- retained at least as long as the freshness window; events older than the window are rejected on timestamp alone

-- Admin-defined. Maps an initiator's IdP roles or an event type to rights.
CREATE TABLE grant_templates (
  tenant_id text NOT NULL, id text NOT NULL, version int NOT NULL,
  allowed_tools text[] NOT NULL, resource_scope jsonb NOT NULL, limits jsonb NOT NULL,
  max_ttl_seconds int NOT NULL,
  initiator_rights jsonb NOT NULL,               -- role or event-type -> {tools, resource_scope, limits}
  PRIMARY KEY (tenant_id, id, version)
);

CREATE TABLE tasks (
  tenant_id text NOT NULL, id text NOT NULL,     -- id minted by the gateway during exchange
  host_id text NOT NULL, external_ref text NOT NULL,   -- the host's own reference, for idempotent task creation
  agent_id text NOT NULL, initiator_id text NOT NULL, initiator_issuer text NOT NULL, initiator_subject text NOT NULL,
  initiator_kind text NOT NULL CHECK (initiator_kind IN ('idp_user','system_event')),
  event_actor_pseudonym text,                    -- requester or assignee named by a system event. DATA ONLY. Grants nothing.
  template_id text NOT NULL, template_version int NOT NULL,
  status text NOT NULL CHECK (status IN ('open','closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id), UNIQUE (tenant_id, host_id, external_ref),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
);

-- What the gateway itself linked to a task, server-side. For system-event tasks the resource scope can only be these.
-- Filled by the gateway reading the ticket system with its own credentials, never from event or agent fields.
CREATE TABLE task_resource_links (
  tenant_id text NOT NULL, task_id text NOT NULL,
  resource_type text NOT NULL, resource_pseudonym text NOT NULL,   -- e.g. ('ticket','res_…'), ('payment','res_…'), ('customer','subj_…')
  linked_via text NOT NULL,                      -- 'ticket_requester' | 'ticket_payment_reference' | ...
  linked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, task_id, resource_type, resource_pseudonym)
);

-- The issued grant is a snapshot of the intersection, computed once at exchange.
CREATE TABLE grants (
  tenant_id text NOT NULL, id text NOT NULL,
  agent_id  text NOT NULL, task_id text NOT NULL, initiator_id text NOT NULL,
  allowed_tools    text[] NOT NULL,
  resource_scope   jsonb  NOT NULL,              -- e.g. {"ticket":{"assignee":"initiator"}}
  limits           jsonb  NOT NULL,              -- e.g. {"refund_minor_per_call":20000,"currency":"USD"}
  inputs           jsonb  NOT NULL,              -- the four operands (ceiling, initiator rights, template, requested scope), for audit
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES tasks(tenant_id, id)
);

CREATE TABLE tool_servers (
  id text PRIMARY KEY, tenant_id text,           -- NULL means shared definition, per-tenant credentials still apply
  kind text NOT NULL CHECK (kind IN ('mcp','native')),
  endpoint text, credential_ref text NOT NULL    -- reference into a secret store. Never the secret.
);

CREATE TABLE tool_definitions (
  id bigserial PRIMARY KEY,
  server_id text NOT NULL REFERENCES tool_servers(id),
  name text NOT NULL, version int NOT NULL,
  input_schema jsonb NOT NULL, output_schema jsonb,
  description text NOT NULL,
  description_hash bytea NOT NULL,               -- sha256 of JCS{name,description,inputSchema,outputSchema,annotations}
  risk risk_class NOT NULL,
  category text NOT NULL CHECK (category IN ('money','email','ticket','other')),   -- 'money' and 'email' force approval for event-initiated tasks
  identity_fields text[],                        -- JSON pointers that identify the target for dedupe. Required for every non-read tool.
  dedupe_mode text CHECK (dedupe_mode IN ('effect','unresolved')),  -- 'effect': slot held while any effect may exist. 'unresolved': only until succeeded. Required for non-read.
  reconciliation_spec jsonb,                     -- idempotency_support, non_execution_proof kind, in-flight horizon. Required for non-read.
  approval_role text,
  recovery_spec jsonb,                           -- required when risk='compensable'. See below.
  field_classes jsonb NOT NULL DEFAULT '{}',     -- JSON pointer -> 'secret' | 'pii'
  resource_bindings jsonb NOT NULL DEFAULT '[]',
  status text NOT NULL CHECK (status IN ('active','quarantined','superseded','rejected')),
  accepted_by text, accepted_at timestamptz,
  UNIQUE (server_id, name, version),
  CHECK (risk <> 'compensable' OR recovery_spec IS NOT NULL),
  -- Hard gate: no write tool can exist without dedupe and reconciliation specs.
  CHECK (risk = 'read' OR (identity_fields IS NOT NULL AND cardinality(identity_fields) > 0 AND dedupe_mode IS NOT NULL AND reconciliation_spec IS NOT NULL)),
  CHECK (status <> 'active' OR accepted_by IS NOT NULL)
);
CREATE UNIQUE INDEX one_active_per_tool ON tool_definitions(server_id, name) WHERE status = 'active';

CREATE TABLE policy_sets (
  tenant_id text NOT NULL, version bytea NOT NULL,   -- sha256(policies || schema)
  cedar_policies text NOT NULL, cedar_schema text NOT NULL,
  created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  active boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, version)
);
CREATE UNIQUE INDEX one_active_policy ON policy_sets(tenant_id) WHERE active;

CREATE TABLE actions (
  id uuid PRIMARY KEY,                           -- UUIDv7. Doubles as the downstream idempotency key.
  tenant_id text NOT NULL, agent_id text NOT NULL, grant_id text NOT NULL,
  initiator_id text NOT NULL, task_id text NOT NULL,
  tool_definition_id bigint NOT NULL REFERENCES tool_definitions(id),
  tool_key text NOT NULL,                        -- 'server:name'
  policy_version bytea NOT NULL,
  parent_action_id uuid REFERENCES actions(id),  -- set for compensations
  repeat_of uuid REFERENCES actions(id),         -- set when created by airlock_request_repeat
  generation int NOT NULL DEFAULT 0,             -- 0 for the original, +1 per approved repeat or differing-args follow-up
  identity_key bytea,                            -- HMAC(tenant identity key, JCS(identity fields)). NULL for reads.
  dedupe_mode text,                              -- copied from the tool definition at creation
  slot_held boolean NOT NULL DEFAULT false,      -- maintained by the transition trigger from (dedupe_mode, state)
  force_reason text,                             -- 'repeat' | 'cross_task_resource' | 'differs_from_earlier' | 'event_initiated' | NULL
  state action_state NOT NULL,
  deny_code text,
  primary_subject text,                          -- pseudonymous subject id whose key encrypts args_ciphertext
  args_ciphertext bytea NOT NULL,                -- normalized args, encrypted under the subject key. Needed to dispatch after approval.
  args_fingerprint bytea NOT NULL,               -- HMAC-SHA256(tenant fingerprint key, JCS(args)). Keyed, so not guessable from a dump.
  binding_hash bytea NOT NULL,                   -- HMAC-SHA256(tenant binding key, JCS{tenant,agent,tool,tool_def_version,args,policy_version,initiator_id,task_id})
  needs_human boolean NOT NULL DEFAULT false,
  lease_owner text, lease_expires_at timestamptz,
  authorized_until timestamptz,
  version int NOT NULL DEFAULT 0,                -- compare-and-set counter
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id)
);
CREATE INDEX actions_recovery ON actions(state, updated_at) WHERE state IN ('dispatched','unknown','compensating');

-- Per-task deduplication of writes, on declared identity fields (ADR-0005), not on all arguments.
-- slot_held is true for: effect-mode tools in every state except denied, rejected, expired, failed;
-- unresolved-mode tools in every state before succeeded (and always while unknown, partial, compensating).
-- 'failed' frees the slot because failed means PROVEN non-execution.
CREATE UNIQUE INDEX one_write_per_identity ON actions(tenant_id, task_id, tool_key, identity_key, generation)
  WHERE slot_held;

-- Serializes the same-args / different-args decision per identity. Locked FOR UPDATE at reserve time.
CREATE TABLE action_identities (
  tenant_id text NOT NULL, task_id text NOT NULL, tool_key text NOT NULL, identity_key bytea NOT NULL,
  current_generation int NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, task_id, tool_key, identity_key)
);
```

The index uses `tool_key` (`server:name`), not the definition id, so accepting a new tool version mid-task does not reopen the slot. Failing toward fewer duplicates is the safe direction. The decision of same-args versus different-args compares `args_fingerprint` of the slot holder under the `action_identities` row lock, so two racing calls cannot both pass.

Registration rule: a tool definition with `risk <> 'read'` and no identity fields, dedupe mode and reconciliation spec cannot be inserted (CHECK above) and cannot be accepted. The connector configuration refuses to load credentials for a write tool whose dedupe test suite is not marked green in CI. No real write tool is enabled before this is in place.

A `BEFORE UPDATE` trigger on `actions` rejects any `state` change not in the transition table in `state-machine.md`, and rejects changes to the identity columns (`tenant_id`, `agent_id`, `tool_definition_id`, `args_fingerprint`, `identity_key`, `binding_hash`, `policy_version`).

## Ledger

```sql
CREATE TABLE ledger_heads (
  tenant_id text PRIMARY KEY, last_seq bigint NOT NULL, last_hash bytea NOT NULL
);

CREATE TABLE ledger_events (
  tenant_id text   NOT NULL,
  seq       bigint NOT NULL,                      -- per-tenant, gapless
  action_id uuid,
  event_type text  NOT NULL,
  payload   text   NOT NULL,                      -- RFC 8785 canonical JSON, after redaction
  prev_hash bytea  NOT NULL,                      -- 32 zero bytes for seq 1
  hash      bytea  NOT NULL,                      -- sha256(prev_hash || lp(tenant_id) || seq(8B BE) || lp(event_type) || lp(recorded_at) || lp(payload)), lp = u32be length prefix
  recorded_at timestamptz NOT NULL,               -- set by the database (clock_timestamp) inside ledger_append, and inside the hash
  PRIMARY KEY (tenant_id, seq)
);

CREATE FUNCTION ledger_immutable() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'ledger_events is append-only'; END $$;
CREATE TRIGGER no_update BEFORE UPDATE OR DELETE ON ledger_events FOR EACH ROW EXECUTE FUNCTION ledger_immutable();
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON ledger_events FOR EACH STATEMENT EXECUTE FUNCTION ledger_immutable();
REVOKE ALL ON ledger_events FROM airlock_app;
GRANT SELECT, INSERT ON ledger_events TO airlock_app;
```

Append procedure (one function, called inside the caller's transaction): `SELECT ... FROM ledger_heads WHERE tenant_id=$1 FOR UPDATE`, compute hash in the application, insert the event, update the head. The per-tenant row lock serializes writers for a tenant. That bounds one tenant to a few thousand events per second, which is far above support-agent volume. A different tenant never waits on it.

Notes:
- `recorded_at` is set by the database inside `ledger_append` and is covered by the hash, so re-timestamping a row is detected. The runtime role writes the ledger only through `ledger_append` (`SECURITY DEFINER`, ADR-0008).
- Redaction runs before canonicalization and hashing. See "Ledger privacy" below and ADR-0007.
- Triggers and revokes stop the app and a careless admin. They do not stop a superuser who disables triggers. Signed external checkpoints cover that case.

### Event types

`action.proposed`, `action.decided`, `action.denied`, `approval.requested`, `approval.granted`, `approval.rejected`, `approval.expired`, `approval.consumed`, `action.authorized`, `action.intent`, `action.outcome`, `action.unknown`, `action.reconciled`, `action.expired`, `compensation.started`, `compensation.completed`, `compensation.failed`, `tool.discovered`, `tool.quarantined`, `tool.accepted`, `policy.activated`, `agent.status_changed`, `grant.issued`, `grant.revoked`, `budget.adjusted`, `checkpoint.published`.

Control-plane changes (tools, policies, grants, kill switch, budget edits) are ledger events too, otherwise an attacker could widen authority off the record.

### Ledger privacy (ADR-0007)

Nothing guessable goes into the ledger. Payloads contain only:
- gateway-minted **pseudonymous ids** for people and resources (`subj_…`, `res_…`), never raw emails, names or provider ids;
- non-personal classified fields in clear (amount, currency, tool, state, codes);
- for each `pii` field, a **commitment**: `HMAC-SHA256(k_record, value)`, where `k_record` is 256 random bits generated per record and per field;
- no unkeyed hash of arguments. `args_fingerprint` and `binding_hash` live in `actions` and `approvals`, are keyed with per-tenant secrets from the KMS, and are never copied into ledger events. Ledger events refer to approvals by `approval_id`.

```sql
CREATE TABLE subjects (                            -- pseudonym registry
  tenant_id text NOT NULL, pseudonym text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','erasure_pending','erased')),  -- erasure_pending denies new writes for the subject
  wrapped_dek bytea,                               -- per-subject data key, wrapped by the KMS. NULL after erasure.
  erased_at timestamptz,
  PRIMARY KEY (tenant_id, pseudonym)
);
CREATE TABLE subject_identifiers (                -- one person, one pseudonym, one key. Email and provider ids resolve to the same row.
  tenant_id text NOT NULL, kind text NOT NULL CHECK (kind IN ('email','ticket_customer_id','billing_customer_id')),
  identifier_hmac bytea NOT NULL,                  -- HMAC under a per-tenant key over the normalized identifier. Raw value lives only in the sidecar.
  pseudonym text NOT NULL,
  PRIMARY KEY (tenant_id, kind, identifier_hmac),
  FOREIGN KEY (tenant_id, pseudonym) REFERENCES subjects(tenant_id, pseudonym)
);
CREATE TABLE ledger_sidecar (                      -- erasable. Not part of the hash chain.
  tenant_id text NOT NULL, seq bigint NOT NULL, field_path text NOT NULL,
  subject text NOT NULL,
  ciphertext bytea NOT NULL,                       -- AEAD under the subject DEK of {plaintext, k_record}
  PRIMARY KEY (tenant_id, seq, field_path),
  FOREIGN KEY (tenant_id, seq) REFERENCES ledger_events(tenant_id, seq),
  FOREIGN KEY (tenant_id, subject) REFERENCES subjects(tenant_id, pseudonym)
);
```

Erasure sets `subjects.wrapped_dek = NULL` and destroys the KMS-held data key. Every sidecar row, `args_ciphertext` and approval snapshot for that subject, including copies in backups, becomes unreadable. Plaintext and `k_record` go together, so the surviving commitments cannot be brute-forced. The chain still verifies because it covers only the commitments. Before erasure, an auditor with sidecar access can recompute each HMAC and prove what was recorded.

Erasure procedure: lock the subjects row FOR UPDATE, set erasure_pending, and refuse to destroy the key while any action with this primary_subject is pending_approval, uthorized, dispatched, unknown, partial or compensating. I add succeeded compensable actions still inside their compensation window, because compensation reads the stored result. Action creation takes the same row FOR SHARE, so no action can slip in between the check and the destruction. The request stays queued until the subject drains, then runs.

Limit: the pseudonym-to-person link lives in the sidecar and in the downstream systems. If a downstream system keeps the data, erasing our side does not erase theirs.

### Checkpoints (external, ADR-0007)

The signer role reads `(tenant_id, last_seq, last_hash)` every N seconds, builds `{tenant, seq, hash, at}`, and signs it with a **non-exportable KMS asymmetric key**. The signer holds only `kms:Sign` on that key. The signed record is written to **write-once storage in a separate account** (S3 Object Lock, compliance mode, with no delete rights for the gateway account or the operator role). The verification CLI needs only the public key and read access to the bucket.

Events after the last checkpoint are less protected. The window equals the checkpoint interval, and it is documented in the runbook and the threat model. The signature algorithm will be whichever asymmetric signing type the chosen KMS supports. I will check that against current KMS docs in Phase 5, not assume it.

Local compose uses a software key and a separate container with its own volume behind the same `CheckpointSigner` and `CheckpointStore` interfaces. That demonstrates the mechanism and is **not** a security boundary against someone who owns the Docker host.

## Approvals and budgets

```sql
CREATE TABLE approvers (
  tenant_id text NOT NULL, id text NOT NULL,
  idp_issuer text NOT NULL, idp_subject text NOT NULL, slack_user_id text,
  roles text[] NOT NULL,                         -- e.g. {'refund_approver'}
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id), UNIQUE (tenant_id, idp_issuer, idp_subject)
);                                             -- agents live in a different table and namespace on purpose

CREATE TABLE approvals (
  id uuid PRIMARY KEY, tenant_id text NOT NULL,
  action_id uuid NOT NULL REFERENCES actions(id),
  binding_hash bytea NOT NULL,                   -- keyed HMAC, copied from actions at request time. Never written to the ledger.
  required_role text NOT NULL,                   -- from the tool definition or the policy decision
  display_snapshot_ciphertext bytea NOT NULL,    -- exactly what the approver saw, encrypted under the subject key
  force_reason text,                             -- 'repeat' | 'cross_task_duplicate' | NULL (gateway-enforced floor, see ADR-0005)
  status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired','consumed')),
  requested_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
  approver_id text, decided_at timestamptz, consumed_at timestamptz,
  FOREIGN KEY (tenant_id, approver_id) REFERENCES approvers(tenant_id, id)
);
CREATE UNIQUE INDEX one_open_approval ON approvals(action_id) WHERE status IN ('pending','approved');
```

Recording a decision (approver surface, `SECURITY DEFINER` function) checks, in SQL, that the approver is `active`, holds `required_role`, and that `(idp_issuer, idp_subject)` differs from the task's `(initiator_issuer, initiator_subject)`. A decision that fails any check is rejected and ledgered.

Consumption, inside the dispatch-claim transaction. The binding hash is recomputed from live values first:

```sql
UPDATE approvals SET status='consumed', consumed_at=now()
 WHERE id=$1 AND status='approved' AND binding_hash=$2 AND expires_at > now()
RETURNING 1;           -- zero rows means reject
```

```sql
CREATE TABLE budget_accounts (
  tenant_id text NOT NULL, id text NOT NULL,
  scope_type text NOT NULL CHECK (scope_type IN ('tenant','agent','grant','resource')), scope_id text NOT NULL,   -- 'resource' = per payment, across tasks
  currency char(3) NOT NULL, period_start timestamptz NOT NULL, period_end timestamptz NOT NULL,
  limit_minor bigint NOT NULL CHECK (limit_minor >= 0),
  committed_minor bigint NOT NULL DEFAULT 0 CHECK (committed_minor >= 0),
  reserved_minor  bigint NOT NULL DEFAULT 0 CHECK (reserved_minor  >= 0),
  PRIMARY KEY (tenant_id, id),
  CHECK (committed_minor + reserved_minor <= limit_minor)
);

CREATE TABLE budget_reservations (
  id uuid PRIMARY KEY, tenant_id text NOT NULL, account_id text NOT NULL,
  action_id uuid NOT NULL REFERENCES actions(id),
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  status text NOT NULL CHECK (status IN ('reserved','committed','released')),
  created_at timestamptz NOT NULL DEFAULT now(), resolved_at timestamptz,
  UNIQUE (action_id, account_id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES budget_accounts(tenant_id, id)
);
```

Per-call limits are policy and grant limits, evaluated in Cedar and in the contract. Cumulative limits are accounts. Reserve locks all applicable accounts `FOR UPDATE` ordered by id, checks headroom, increments `reserved_minor`, inserts reservations. Commit moves the amount from reserved to committed. Release subtracts from reserved. A reservation in `unknown` has no expiry. A `resource` account (one per payment) is created on first use with `INSERT ... ON CONFLICT DO NOTHING` followed by the normal row lock, so two racing first refunds on one payment still serialize.

Compensation does not credit the budget back automatically. A compensated refund is rare and crediting would let a loop of refund and compensate drain real money. Credits are an explicit `budget.adjusted` event by a human.

## Jobs

```sql
CREATE TABLE jobs (
  id bigserial PRIMARY KEY, kind text NOT NULL CHECK (kind IN
    ('dispatch','reconcile','compensate','expire','outbox_send','checkpoint')),
  tenant_id text NOT NULL, action_id uuid,
  run_at timestamptz NOT NULL DEFAULT now(), attempts int NOT NULL DEFAULT 0,
  locked_by text, locked_until timestamptz,
  state text NOT NULL CHECK (state IN ('queued','running','done','dead'))
);
CREATE INDEX jobs_due ON jobs(run_at) WHERE state='queued';
```

Workers claim with `FOR UPDATE SKIP LOCKED`. Jobs are hints. The truth is the `actions` state, so a lost job is rediscovered by the recovery scan.

## Recovery spec (JSON in `tool_definitions.recovery_spec`)

Required for `compensable` tools. Validated by Zod at registration.

```jsonc
{
  "compensating_tool": "ticket_restore",
  "arg_mapping": {                       // typed. Each target arg takes a JSON-pointer into the ORIGINAL RESULT
    "ticket_id":  { "from": "/ticket/id",       "type": "string", "pattern": "^[0-9]{1,12}$" },
    "snapshot":   { "from": "/before",          "type": "object" }
  },
  "preconditions": [                     // read from LIVE downstream state, never from our records
    { "read_tool": "ticket_get", "args": { "ticket_id": "$.ticket_id" },
      "assert": "live.updated_at == original.result.after.updated_at" }
  ],
  "idempotency_key": "action_id",
  "window_seconds": 86400,
  "residual_effects": ["Customer may already have received the status-change notification."],
  "idempotency_support": "by_key"        // 'by_key' | 'read_to_verify' | 'none'
}
```

The assertion is a small declarative comparison language. It is evaluated by our code, not an LLM and not `eval`.

For `irreversible` tools `recovery_spec` is null and the description shown to approvers says so. The word "undo" does not appear in the schema, API or UI. The terms are `compensate` and `residual effects`.
