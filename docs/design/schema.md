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
  'authorized','dispatched','succeeded','failed','unknown',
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
  status_changed_at timestamptz NOT NULL DEFAULT now(),
  status_changed_by text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE grants (
  tenant_id text NOT NULL, id text NOT NULL,
  agent_id  text NOT NULL, initiator_id text NOT NULL,   -- who the agent acts for, from verified credential
  task_id   text NOT NULL,
  allowed_tools    text[] NOT NULL,
  resource_scope   jsonb  NOT NULL,              -- e.g. {"ticket":{"assignee":"initiator"}}
  limits           jsonb  NOT NULL,              -- e.g. {"refund_minor_total":50000,"currency":"USD"}
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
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
  recovery_spec jsonb,                           -- required when risk='compensable'. See below.
  field_classes jsonb NOT NULL DEFAULT '{}',     -- JSON pointer -> 'secret' | 'pii'
  resource_bindings jsonb NOT NULL DEFAULT '[]',
  status text NOT NULL CHECK (status IN ('active','quarantined','superseded','rejected')),
  accepted_by text, accepted_at timestamptz,
  UNIQUE (server_id, name, version),
  CHECK (risk <> 'compensable' OR recovery_spec IS NOT NULL),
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
  policy_version bytea NOT NULL,
  parent_action_id uuid REFERENCES actions(id),  -- set for compensations
  state action_state NOT NULL,
  deny_code text,
  args_ciphertext bytea NOT NULL,                -- normalized args, encrypted. Needed to dispatch after approval.
  args_hash bytea NOT NULL,                      -- sha256 of JCS(normalized args)
  binding_hash bytea NOT NULL,                   -- sha256 of JCS{tenant,agent,tool,tool_def_version,args,policy_version}
  partial_effects boolean NOT NULL DEFAULT false,
  needs_human boolean NOT NULL DEFAULT false,
  lease_owner text, lease_expires_at timestamptz,
  authorized_until timestamptz,
  version int NOT NULL DEFAULT 0,                -- compare-and-set counter
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id)
);
CREATE INDEX actions_recovery ON actions(state, updated_at) WHERE state IN ('dispatched','unknown','compensating');
```

A `BEFORE UPDATE` trigger on `actions` rejects any `state` change not in the transition table in `state-machine.md`, and rejects changes to the identity columns (`tenant_id`, `agent_id`, `tool_definition_id`, `args_hash`, `binding_hash`, `policy_version`).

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
  hash      bytea  NOT NULL,                      -- sha256(prev_hash || len-prefixed tenant_id || seq(8B BE) || len-prefixed event_type || payload). Tenant is inside the hash so rows cannot be moved between tenants.
  recorded_at timestamptz NOT NULL DEFAULT now(), -- informational. Not inside the hash domain, see note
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
- The timestamp `ts` that matters for audit is **inside the payload** as `at`, set from database `now()` in the same statement. `recorded_at` is a convenience column, not trusted.
- Redaction runs before canonicalization and hashing. See Q5 for the erasure approach.
- Triggers and revokes stop the app and a careless admin. They do not stop a superuser who disables triggers. Signed external checkpoints cover that case.

### Event types

`action.proposed`, `action.decided`, `action.denied`, `approval.requested`, `approval.granted`, `approval.rejected`, `approval.expired`, `approval.consumed`, `action.authorized`, `action.intent`, `action.outcome`, `action.unknown`, `action.reconciled`, `action.expired`, `compensation.started`, `compensation.completed`, `compensation.failed`, `tool.discovered`, `tool.quarantined`, `tool.accepted`, `policy.activated`, `agent.status_changed`, `grant.issued`, `grant.revoked`, `budget.adjusted`, `checkpoint.published`.

Control-plane changes (tools, policies, grants, kill switch, budget edits) are ledger events too, otherwise an attacker could widen authority off the record.

### Checkpoints (external)

The signer role reads `(tenant_id, last_seq, last_hash)` every N seconds, builds `{tenant, seq, hash, at}`, signs it with an Ed25519 key it alone holds, and appends it to an external store the database operator cannot write. The verification CLI needs only the public key and the store. Local compose uses a separate container with its own volume. That demonstrates the mechanism and is **not** a security boundary against someone who owns the Docker host.

## Approvals and budgets

```sql
CREATE TABLE approvers (
  tenant_id text NOT NULL, id text NOT NULL, idp_subject text NOT NULL, slack_user_id text,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id), UNIQUE (tenant_id, idp_subject)
);                                             -- agents live in a different table and namespace on purpose

CREATE TABLE approvals (
  id uuid PRIMARY KEY, tenant_id text NOT NULL,
  action_id uuid NOT NULL REFERENCES actions(id),
  binding_hash bytea NOT NULL,
  display_snapshot jsonb NOT NULL,               -- exactly what the approver saw
  status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired','consumed')),
  requested_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
  approver_id text, decided_at timestamptz, consumed_at timestamptz,
  FOREIGN KEY (tenant_id, approver_id) REFERENCES approvers(tenant_id, id)
);
CREATE UNIQUE INDEX one_open_approval ON approvals(action_id) WHERE status IN ('pending','approved');
```

Consumption, inside the dispatch-claim transaction:

```sql
UPDATE approvals SET status='consumed', consumed_at=now()
 WHERE id=$1 AND status='approved' AND binding_hash=$2 AND expires_at > now()
RETURNING 1;           -- zero rows means reject
```

```sql
CREATE TABLE budget_accounts (
  tenant_id text NOT NULL, id text NOT NULL,
  scope_type text NOT NULL CHECK (scope_type IN ('tenant','agent','grant')), scope_id text NOT NULL,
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

Per-call limits are policy and grant limits, evaluated in Cedar and in the contract. Cumulative limits are accounts. Reserve locks all applicable accounts `FOR UPDATE` ordered by id, checks headroom, increments `reserved_minor`, inserts reservations. Commit moves the amount from reserved to committed. Release subtracts from reserved. A reservation in `unknown` has no expiry.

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
