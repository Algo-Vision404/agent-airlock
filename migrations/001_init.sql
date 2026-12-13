-- Phase 1 schema. Subset of docs/design/schema.md. Later phases add tables by new migrations.
-- Run as the owner role. The runtime role (airlock_app) is created here with no password;
-- the migration runner sets the password from the environment so no secret lives in this file.

CREATE EXTENSION IF NOT EXISTS pgcrypto;  -- not used for hashing (built-in sha256 is), kept for gen_random_uuid on old builds

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'airlock_app') THEN
    CREATE ROLE airlock_app LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'airlock_verifier') THEN
    CREATE ROLE airlock_verifier LOGIN;
  END IF;
END $$;

CREATE TYPE risk_class   AS ENUM ('read','reversible','compensable','irreversible');
CREATE TYPE action_state AS ENUM ('proposed','denied','pending_approval','rejected','expired',
  'authorized','dispatched','succeeded','failed','partial','unknown',
  'compensating','compensated','compensation_failed');

-- ---------------------------------------------------------------- identity and authority
CREATE TABLE tenants (
  id text PRIMARY KEY,
  status text NOT NULL CHECK (status IN ('active','halted')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE agents (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id        text NOT NULL,
  owner     text NOT NULL,
  status    text NOT NULL CHECK (status IN ('active','suspended','killed')),
  ceiling   jsonb NOT NULL,
  workload_identity jsonb NOT NULL,
  status_changed_at timestamptz NOT NULL DEFAULT now(),
  status_changed_by text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE tasks (
  tenant_id text NOT NULL, id text NOT NULL,
  agent_id text NOT NULL, initiator_id text NOT NULL,
  initiator_kind text NOT NULL CHECK (initiator_kind IN ('idp_user','system_event')),
  status text NOT NULL CHECK (status IN ('open','closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
);

CREATE TABLE grants (
  tenant_id text NOT NULL, id text NOT NULL,
  agent_id  text NOT NULL, task_id text NOT NULL, initiator_id text NOT NULL,
  allowed_tools  text[] NOT NULL,
  resource_scope jsonb  NOT NULL,
  limits         jsonb  NOT NULL,
  inputs         jsonb  NOT NULL,
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES tasks(tenant_id, id)
);

-- ---------------------------------------------------------------- tool registry
CREATE TABLE tool_servers (
  id text PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('mcp','native')),
  endpoint text,
  credential_ref text NOT NULL            -- reference to a secret, never the secret
);

-- Which downstream account each tenant uses on each server. Per-tenant credentials are the
-- structural defence against cross-tenant access; the gateway also checks ownership itself.
CREATE TABLE downstream_accounts (
  tenant_id text NOT NULL REFERENCES tenants(id),
  server_id text NOT NULL REFERENCES tool_servers(id),
  account_ref text NOT NULL,              -- the downstream's own id for this tenant's account
  credential_ref text NOT NULL,           -- reference to a secret, never the secret
  PRIMARY KEY (tenant_id, server_id)
);

CREATE TABLE tool_definitions (
  id bigserial PRIMARY KEY,
  server_id text NOT NULL REFERENCES tool_servers(id),
  name text NOT NULL,                      -- upstream tool name
  gateway_name text NOT NULL,              -- name shown to agents
  version int NOT NULL,
  input_schema jsonb NOT NULL,             -- agent-facing contract (JSON Schema generated from the Zod contract)
  description text NOT NULL,
  description_hash bytea NOT NULL,         -- sha256 of JCS{name,description,inputSchema,outputSchema,annotations} of the UPSTREAM definition
  contract_id text NOT NULL,               -- key into the in-code Zod contract registry
  risk risk_class NOT NULL,
  category text NOT NULL CHECK (category IN ('money','email','ticket','other')),
  identity_fields text[],
  dedupe_mode text CHECK (dedupe_mode IN ('effect','unresolved')),
  reconciliation_spec jsonb,
  recovery_spec jsonb,
  field_classes jsonb NOT NULL DEFAULT '{}',
  resource_bindings jsonb NOT NULL DEFAULT '[]',
  approval_role text,
  status text NOT NULL CHECK (status IN ('active','quarantined','superseded','rejected')),
  accepted_by text, accepted_at timestamptz,
  UNIQUE (server_id, name, version),
  CHECK (risk <> 'compensable' OR recovery_spec IS NOT NULL),
  -- Hard gate (ADR-0005): no write tool without dedupe and reconciliation specs.
  CHECK (risk = 'read' OR (identity_fields IS NOT NULL AND cardinality(identity_fields) > 0
                           AND dedupe_mode IS NOT NULL AND reconciliation_spec IS NOT NULL)),
  CHECK (status <> 'active' OR accepted_by IS NOT NULL)
);
CREATE UNIQUE INDEX one_active_per_tool ON tool_definitions(server_id, name) WHERE status = 'active';
CREATE UNIQUE INDEX gateway_name_active ON tool_definitions(gateway_name) WHERE status = 'active';

-- The runtime role may record drift (insert a quarantined version, quarantine the active one).
-- Only the owner role, acting for a human, may make a version active.
CREATE FUNCTION tool_definitions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user = 'airlock_app' AND NEW.status = 'active' AND (TG_OP = 'INSERT' OR OLD.status <> 'active') THEN
    RAISE EXCEPTION 'tool_definitions: only a human acceptance (owner role) can activate a version';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER tool_definitions_guard BEFORE INSERT OR UPDATE ON tool_definitions FOR EACH ROW EXECUTE FUNCTION tool_definitions_guard();

-- ---------------------------------------------------------------- actions
CREATE TABLE actions (
  id uuid PRIMARY KEY,
  tenant_id text NOT NULL, agent_id text NOT NULL, grant_id text NOT NULL,
  initiator_id text NOT NULL, task_id text NOT NULL,
  tool_definition_id bigint NOT NULL REFERENCES tool_definitions(id),
  tool_key text NOT NULL,
  risk risk_class NOT NULL,
  policy_version text NOT NULL,
  state action_state NOT NULL,
  deny_code text,
  args_ciphertext bytea,                   -- Phase 2 adds encryption. Reads do not store args.
  binding_hash bytea,                      -- Phase 3. Keyed HMAC, never copied into the ledger.
  needs_human boolean NOT NULL DEFAULT false,
  version int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id),
  CHECK (risk = 'read' OR args_ciphertext IS NOT NULL)
);
CREATE INDEX actions_recovery ON actions(state, updated_at)
  WHERE state IN ('dispatched','unknown','compensating');

-- Transition table (docs/design/state-machine.md). The trigger below rejects anything not listed.
CREATE TABLE action_transitions (from_state action_state, to_state action_state, PRIMARY KEY (from_state, to_state));
INSERT INTO action_transitions VALUES
  ('proposed','denied'),('proposed','pending_approval'),('proposed','authorized'),
  ('pending_approval','authorized'),('pending_approval','rejected'),('pending_approval','expired'),('pending_approval','denied'),
  ('authorized','dispatched'),('authorized','expired'),('authorized','denied'),
  ('dispatched','succeeded'),('dispatched','failed'),('dispatched','partial'),('dispatched','unknown'),
  ('unknown','succeeded'),('unknown','failed'),('unknown','partial'),
  ('succeeded','compensating'),('partial','compensating'),
  ('compensating','compensated'),('compensating','compensation_failed');

CREATE FUNCTION actions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
     OR NEW.tool_definition_id IS DISTINCT FROM OLD.tool_definition_id OR NEW.tool_key IS DISTINCT FROM OLD.tool_key
     OR NEW.task_id IS DISTINCT FROM OLD.task_id OR NEW.initiator_id IS DISTINCT FROM OLD.initiator_id
     OR NEW.grant_id IS DISTINCT FROM OLD.grant_id OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
     OR NEW.risk IS DISTINCT FROM OLD.risk OR NEW.id IS DISTINCT FROM OLD.id THEN
    RAISE EXCEPTION 'actions: identity columns are immutable';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state THEN
    IF NOT EXISTS (SELECT 1 FROM action_transitions WHERE from_state = OLD.state AND to_state = NEW.state) THEN
      RAISE EXCEPTION 'actions: transition % -> % not allowed', OLD.state, NEW.state;
    END IF;
  END IF;
  NEW.updated_at := now();
  NEW.version := OLD.version + 1;
  RETURN NEW;
END $$;
CREATE TRIGGER actions_guard BEFORE UPDATE ON actions FOR EACH ROW EXECUTE FUNCTION actions_guard();

CREATE FUNCTION actions_no_delete() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'actions rows are never deleted'; END $$;
CREATE TRIGGER actions_no_delete BEFORE DELETE OR TRUNCATE ON actions FOR EACH STATEMENT EXECUTE FUNCTION actions_no_delete();

-- ---------------------------------------------------------------- ledger
CREATE TABLE ledger_heads (
  tenant_id text PRIMARY KEY REFERENCES tenants(id),
  last_seq bigint NOT NULL,
  last_hash bytea NOT NULL
);

CREATE TABLE ledger_events (
  tenant_id text   NOT NULL REFERENCES tenants(id),
  seq       bigint NOT NULL,
  action_id uuid,
  event_type text  NOT NULL,
  payload   text   NOT NULL,              -- RFC 8785 canonical JSON, after redaction
  recorded_at timestamptz NOT NULL,       -- assigned by the database, inside the hash domain
  prev_hash bytea  NOT NULL,
  hash      bytea  NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX ledger_events_action ON ledger_events(tenant_id, action_id, seq);

CREATE FUNCTION ledger_immutable() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'ledger_events is append-only'; END $$;
CREATE TRIGGER ledger_no_row_change BEFORE UPDATE OR DELETE ON ledger_events
  FOR EACH ROW EXECUTE FUNCTION ledger_immutable();
CREATE TRIGGER ledger_no_truncate BEFORE TRUNCATE ON ledger_events
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_immutable();
CREATE TRIGGER ledger_heads_no_delete BEFORE DELETE OR TRUNCATE ON ledger_heads
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_immutable();

-- Hash preimage (also implemented in src/ledger.ts, and tests assert they agree):
--   prev_hash || u32be(len(tenant)) || tenant || u64be(seq) || u32be(len(event_type)) || event_type
--             || u32be(len(recorded_at_text)) || recorded_at_text || u32be(len(payload)) || payload
-- Strings are UTF-8. recorded_at_text is 'YYYY-MM-DDTHH24:MI:SS.USZ' in UTC.
CREATE FUNCTION ledger_ts(t timestamptz) RETURNS text LANGUAGE sql IMMUTABLE AS
  $$ SELECT to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') $$;

CREATE FUNCTION ledger_lp(s text) RETURNS bytea LANGUAGE sql IMMUTABLE AS
  $$ SELECT int4send(octet_length(convert_to(s, 'UTF8'))) || convert_to(s, 'UTF8') $$;

-- The only way to write the ledger. SECURITY DEFINER so the runtime role needs no INSERT or UPDATE
-- privilege on ledger tables. It takes the per-tenant head lock, so appends for one tenant serialize.
CREATE FUNCTION ledger_append(p_tenant text, p_action uuid, p_type text, p_payload text)
RETURNS TABLE (seq bigint, hash bytea, recorded_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  h ledger_heads%ROWTYPE;
  ts timestamptz := clock_timestamp();
  new_seq bigint;
  new_hash bytea;
BEGIN
  PERFORM p_payload::jsonb;  -- must be valid JSON
  SELECT * INTO h FROM ledger_heads WHERE tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'ledger_append: unknown tenant'; END IF;
  new_seq := h.last_seq + 1;
  new_hash := sha256(h.last_hash || ledger_lp(p_tenant) || int8send(new_seq) || ledger_lp(p_type)
                     || ledger_lp(ledger_ts(ts)) || ledger_lp(p_payload));
  INSERT INTO ledger_events(tenant_id, seq, action_id, event_type, payload, recorded_at, prev_hash, hash)
    VALUES (p_tenant, new_seq, p_action, p_type, p_payload, ts, h.last_hash, new_hash);
  UPDATE ledger_heads SET last_seq = new_seq, last_hash = new_hash WHERE tenant_id = p_tenant;
  RETURN QUERY SELECT new_seq, new_hash, ts;
END $$;
REVOKE ALL ON FUNCTION ledger_append(text, uuid, text, text) FROM PUBLIC;

-- Every tenant starts with a genesis head (32 zero bytes).
CREATE FUNCTION tenants_genesis() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  INSERT INTO ledger_heads(tenant_id, last_seq, last_hash) VALUES (NEW.id, 0, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
  RETURN NEW;
END $$;
CREATE TRIGGER tenants_genesis AFTER INSERT ON tenants FOR EACH ROW EXECUTE FUNCTION tenants_genesis();

-- Control-plane events (tool drift, acceptance) with no tenant go to this reserved ledger.
INSERT INTO tenants(id, status) VALUES ('_system', 'active');

-- ---------------------------------------------------------------- authority lock
-- Row locks need UPDATE privilege, which the runtime role must not have on these tables. This function
-- takes FOR SHARE locks on tenant, agent, task and grant inside the CALLER's transaction and reports
-- their state. A concurrent kill switch (UPDATE) blocks until the caller commits, or the caller sees it.
CREATE FUNCTION authority_lock(p_tenant text, p_agent text, p_task text, p_grant text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  SELECT te.status AS te, a.status AS a, t.status AS t, (g.expires_at > now()) AS live,
         (g.revoked_at IS NOT NULL) AS revoked, g.agent_id AS g_agent, g.task_id AS g_task
    INTO r
    FROM tenants te
    JOIN agents a ON a.tenant_id = te.id AND a.id = p_agent
    JOIN tasks t  ON t.tenant_id = te.id AND t.id = p_task
    JOIN grants g ON g.tenant_id = te.id AND g.id = p_grant
   WHERE te.id = p_tenant
     FOR SHARE OF te, a, t, g;
  IF NOT FOUND OR r.g_agent <> p_agent OR r.g_task <> p_task THEN RETURN 'GRANT_INVALID'; END IF;
  IF r.te <> 'active' OR r.a <> 'active' OR r.t <> 'open' THEN RETURN 'AGENT_DISABLED'; END IF;
  IF NOT r.live OR r.revoked THEN RETURN 'GRANT_INVALID'; END IF;
  RETURN 'ok';
END $$;

-- ---------------------------------------------------------------- privileges
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON tenants, agents, tasks, grants, tool_servers, downstream_accounts, tool_definitions,
                action_transitions, ledger_heads, ledger_events TO airlock_app;
GRANT SELECT, INSERT ON actions TO airlock_app;                       -- no DELETE
GRANT UPDATE (state, deny_code, needs_human) ON actions TO airlock_app;  -- column-level, belt and braces with the guard trigger
GRANT INSERT ON tool_definitions TO airlock_app;
GRANT UPDATE (status) ON tool_definitions TO airlock_app;
GRANT EXECUTE ON FUNCTION ledger_append(text, uuid, text, text) TO airlock_app;
GRANT EXECUTE ON FUNCTION authority_lock(text, text, text, text) TO airlock_app;
GRANT EXECUTE ON FUNCTION ledger_ts(timestamptz), ledger_lp(text) TO airlock_app, airlock_verifier;
GRANT USAGE ON SEQUENCE tool_definitions_id_seq TO airlock_app;

GRANT SELECT ON ledger_events, ledger_heads, actions TO airlock_verifier;
GRANT EXECUTE ON FUNCTION ledger_ts(timestamptz), ledger_lp(text) TO airlock_verifier;
