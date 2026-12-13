-- Phase 2: policy sets, dedupe on identity fields, budgets, subjects, token exchange, shadow mode,
-- control-plane functions. See docs/decisions 0004, 0005, 0007, 0011, 0012.

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'airlock_sts') THEN CREATE ROLE airlock_sts LOGIN; END IF;
END $$;

-- ---------------------------------------------------------------- tenants: shadow mode
ALTER TABLE tenants ADD COLUMN mode text NOT NULL DEFAULT 'enforce' CHECK (mode IN ('enforce','shadow'));

-- ---------------------------------------------------------------- policy sets
CREATE TABLE policy_sets (
  tenant_id text NOT NULL REFERENCES tenants(id),
  version text NOT NULL,                     -- hex sha256 over (gateway schema, policy text)
  cedar_policies text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  active boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, version)
);
CREATE UNIQUE INDEX one_active_policy ON policy_sets(tenant_id) WHERE active;

-- ---------------------------------------------------------------- subjects (ADR-0007)
CREATE TABLE subjects (
  tenant_id text NOT NULL REFERENCES tenants(id),
  pseudonym text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','erasure_pending','erased')),
  wrapped_dek bytea,                         -- data key wrapped by the key service. NULL after erasure.
  erased_at timestamptz,
  PRIMARY KEY (tenant_id, pseudonym),
  CHECK ((status = 'erased') = (wrapped_dek IS NULL))
);
CREATE TABLE subject_identifiers (           -- one person, one pseudonym, one key
  tenant_id text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('email','ticket_customer_id','billing_customer_id')),
  identifier_hmac bytea NOT NULL,
  pseudonym text NOT NULL,
  PRIMARY KEY (tenant_id, kind, identifier_hmac),
  FOREIGN KEY (tenant_id, pseudonym) REFERENCES subjects(tenant_id, pseudonym)
);

-- Share-lock a subject for the caller's transaction so erasure cannot interleave with action creation.
-- Returns the wrapped key, or NULL when the subject is not active (erasure pending or done).
CREATE FUNCTION subject_lock(p_tenant text, p_pseudonym text) RETURNS bytea LANGUAGE plpgsql
SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  SELECT status, wrapped_dek INTO r FROM subjects WHERE tenant_id = p_tenant AND pseudonym = p_pseudonym FOR SHARE;
  IF NOT FOUND OR r.status <> 'active' THEN RETURN NULL; END IF;
  RETURN r.wrapped_dek;
END $$;
REVOKE ALL ON FUNCTION subject_lock(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION subject_lock(text, text) TO airlock_app;

-- ---------------------------------------------------------------- actions: dedupe and money
ALTER TABLE actions
  ADD COLUMN identity_key bytea,
  ADD COLUMN args_fingerprint bytea,
  ADD COLUMN generation int NOT NULL DEFAULT 0,
  ADD COLUMN dedupe_mode text CHECK (dedupe_mode IN ('effect','unresolved')),
  ADD COLUMN slot_held boolean NOT NULL DEFAULT false,
  ADD COLUMN force_reason text,
  ADD COLUMN primary_subject text,
  ADD COLUMN resource_ref text,
  DROP CONSTRAINT actions_check,
  -- A write that got past validation carries its identity, subject and encrypted args. A write denied
  -- before that point (bad args, unknown resource) has none of them, and its row says so honestly.
  ADD CONSTRAINT writes_have_identity CHECK (risk = 'read' OR state = 'denied'
    OR (identity_key IS NOT NULL AND args_fingerprint IS NOT NULL AND dedupe_mode IS NOT NULL
        AND primary_subject IS NOT NULL AND args_ciphertext IS NOT NULL));

-- slot_held is derived from (dedupe_mode, state), never set by the application.
CREATE FUNCTION actions_slot() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.slot_held := CASE
    WHEN NEW.dedupe_mode IS NULL THEN false
    WHEN NEW.state IN ('denied','rejected','expired','failed') THEN false
    WHEN NEW.dedupe_mode = 'unresolved' AND NEW.state IN ('succeeded','compensated','compensation_failed') THEN false
    ELSE true
  END;
  RETURN NEW;
END $$;
CREATE TRIGGER actions_slot BEFORE INSERT OR UPDATE ON actions FOR EACH ROW EXECUTE FUNCTION actions_slot();

-- extend the immutability guard to the new identity columns
CREATE OR REPLACE FUNCTION actions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
     OR NEW.tool_definition_id IS DISTINCT FROM OLD.tool_definition_id OR NEW.tool_key IS DISTINCT FROM OLD.tool_key
     OR NEW.task_id IS DISTINCT FROM OLD.task_id OR NEW.initiator_id IS DISTINCT FROM OLD.initiator_id
     OR NEW.grant_id IS DISTINCT FROM OLD.grant_id OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
     OR NEW.risk IS DISTINCT FROM OLD.risk OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.identity_key IS DISTINCT FROM OLD.identity_key OR NEW.args_fingerprint IS DISTINCT FROM OLD.args_fingerprint
     OR NEW.generation IS DISTINCT FROM OLD.generation OR NEW.dedupe_mode IS DISTINCT FROM OLD.dedupe_mode
     OR NEW.primary_subject IS DISTINCT FROM OLD.primary_subject OR NEW.resource_ref IS DISTINCT FROM OLD.resource_ref
     OR NEW.args_ciphertext IS DISTINCT FROM OLD.args_ciphertext OR NEW.force_reason IS DISTINCT FROM OLD.force_reason THEN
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

-- The authoritative per-task dedupe (ADR-0005).
CREATE UNIQUE INDEX one_write_per_identity ON actions(tenant_id, task_id, tool_key, identity_key, generation) WHERE slot_held;
CREATE INDEX actions_resource ON actions(tenant_id, resource_ref) WHERE risk <> 'read';

-- The same-args / different-args decision per identity is serialized with a transaction-scoped advisory
-- lock (pg_advisory_xact_lock) taken by the gateway; the unique index above is the backstop.

-- ---------------------------------------------------------------- budgets
CREATE TABLE budget_accounts (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id text NOT NULL,
  scope_type text NOT NULL CHECK (scope_type IN ('tenant','agent','grant','resource')),
  scope_id text NOT NULL,
  currency char(3) NOT NULL,
  period_start timestamptz NOT NULL,
  period_end timestamptz NOT NULL,
  limit_minor bigint NOT NULL CHECK (limit_minor >= 0),
  committed_minor bigint NOT NULL DEFAULT 0 CHECK (committed_minor >= 0),
  reserved_minor bigint NOT NULL DEFAULT 0 CHECK (reserved_minor >= 0),
  PRIMARY KEY (tenant_id, id),
  CHECK (period_end > period_start),
  CHECK (committed_minor + reserved_minor <= limit_minor)       -- the backstop: overspend cannot commit
);
CREATE UNIQUE INDEX budget_scope ON budget_accounts(tenant_id, scope_type, scope_id, currency, period_start);

CREATE TABLE budget_reservations (
  id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  account_id text NOT NULL,
  action_id uuid NOT NULL REFERENCES actions(id),
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  status text NOT NULL CHECK (status IN ('reserved','committed','released')),
  created_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  UNIQUE (action_id, account_id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES budget_accounts(tenant_id, id)
);

-- Only these transitions; amounts never change after insert.
CREATE FUNCTION reservations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.amount_minor <> OLD.amount_minor OR NEW.account_id <> OLD.account_id OR NEW.action_id <> OLD.action_id THEN
    RAISE EXCEPTION 'budget_reservations: amounts and links are immutable';
  END IF;
  IF OLD.status <> 'reserved' AND NEW.status <> OLD.status THEN
    RAISE EXCEPTION 'budget_reservations: % is final', OLD.status;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER reservations_guard BEFORE UPDATE ON budget_reservations FOR EACH ROW EXECUTE FUNCTION reservations_guard();

-- The runtime role may only create per-resource accounts (one per payment), never widen a limit.
CREATE FUNCTION budget_accounts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_user = 'airlock_app' THEN
    IF TG_OP = 'INSERT' AND NEW.scope_type <> 'resource' THEN
      RAISE EXCEPTION 'budget_accounts: the runtime role may only create resource accounts';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.limit_minor <> OLD.limit_minor OR NEW.scope_type <> OLD.scope_type
                             OR NEW.scope_id <> OLD.scope_id OR NEW.period_end <> OLD.period_end) THEN
      RAISE EXCEPTION 'budget_accounts: the runtime role may not change limits or scope';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER budget_accounts_guard BEFORE INSERT OR UPDATE ON budget_accounts FOR EACH ROW EXECUTE FUNCTION budget_accounts_guard();

-- ---------------------------------------------------------------- token exchange (ADR-0004)
CREATE TABLE hosts (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id text NOT NULL,
  public_jwk jsonb NOT NULL,                 -- verifies the host's client assertion
  allowed_agents text[] NOT NULL,
  allowed_templates text[] NOT NULL,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE identity_providers (
  tenant_id text NOT NULL REFERENCES tenants(id),
  issuer text NOT NULL,
  audience text NOT NULL,
  jwks jsonb NOT NULL,                       -- {"keys":[...]} public keys
  roles_claim text NOT NULL DEFAULT 'roles',
  PRIMARY KEY (tenant_id, issuer)
);

CREATE TABLE grant_templates (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id text NOT NULL,
  version int NOT NULL,
  allowed_tools text[] NOT NULL,
  limits jsonb NOT NULL,                     -- numeric limits, e.g. {"money_per_call_minor": 5000}
  max_ttl_seconds int NOT NULL CHECK (max_ttl_seconds > 0),
  initiator_rights jsonb NOT NULL,           -- role -> {"tools":[...], "limits":{...}}
  active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (tenant_id, id, version)
);

-- Replay protection for every assertion the token service accepts (host, actor, subject tokens).
CREATE TABLE sts_replay (
  issuer text NOT NULL, jti text NOT NULL, expires_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, jti)
);

ALTER TABLE tasks
  ADD COLUMN host_id text,
  ADD COLUMN external_ref text,
  ADD COLUMN template_id text,
  ADD COLUMN template_version int,
  ADD COLUMN initiator_issuer text,
  ADD COLUMN initiator_subject text;
CREATE UNIQUE INDEX tasks_external_ref ON tasks(tenant_id, host_id, external_ref) WHERE host_id IS NOT NULL;

-- authority_lock now also reports shadow mode (tenant active but in shadow).
CREATE OR REPLACE FUNCTION authority_lock(p_tenant text, p_agent text, p_task text, p_grant text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  SELECT te.status AS te, te.mode AS mode, a.status AS a, t.status AS t, (g.expires_at > now()) AS live,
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
  IF r.mode = 'shadow' THEN RETURN 'shadow'; END IF;
  RETURN 'ok';
END $$;

-- ---------------------------------------------------------------- control plane (owner role, human operated)
-- Kill switch. Sets status, sweeps pending and authorized-but-undispatched actions to denied, releases
-- their reservations, and records everything in the ledger, in one transaction.
CREATE FUNCTION set_agent_status(p_tenant text, p_agent text, p_status text, p_by text)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int := 0; r record;
BEGIN
  IF p_status NOT IN ('active','suspended','killed') THEN RAISE EXCEPTION 'bad status'; END IF;
  UPDATE agents SET status = p_status, status_changed_at = now(), status_changed_by = p_by
   WHERE tenant_id = p_tenant AND id = p_agent;
  IF NOT FOUND THEN RAISE EXCEPTION 'unknown agent'; END IF;
  PERFORM ledger_append(p_tenant, NULL, 'agent.status_changed',
    jsonb_build_object('agent', p_agent, 'status', p_status, 'by', p_by)::text);
  IF p_status <> 'active' THEN
    FOR r IN SELECT id FROM actions WHERE tenant_id = p_tenant AND agent_id = p_agent
               AND state IN ('pending_approval','authorized') FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied',
        jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'kill_switch')::text);
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END $$;

-- Reserve p_amount on every listed account, or on none. Locks accounts in id order (the same order as
-- release and commit), checks headroom and the period under the lock, then records the reservations.
-- Returns NULL on success, or the first account id that lacks headroom.
CREATE FUNCTION reserve_budget(p_tenant text, p_action uuid, p_accounts text[], p_amount bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  IF p_amount <= 0 THEN RAISE EXCEPTION 'reserve_budget: amount must be positive'; END IF;
  IF NOT EXISTS (SELECT 1 FROM actions WHERE id = p_action AND tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'reserve_budget: unknown action';
  END IF;
  FOR r IN SELECT id, limit_minor, committed_minor, reserved_minor, period_start, period_end
             FROM budget_accounts
            WHERE tenant_id = p_tenant AND id = ANY(p_accounts)
            ORDER BY id FOR UPDATE LOOP
    IF now() < r.period_start OR now() >= r.period_end
       OR r.committed_minor + r.reserved_minor + p_amount > r.limit_minor THEN
      RETURN r.id;   -- caller rolls back; nothing has been written
    END IF;
  END LOOP;
  IF (SELECT count(*) FROM budget_accounts WHERE tenant_id = p_tenant AND id = ANY(p_accounts)) <> cardinality(p_accounts) THEN
    RAISE EXCEPTION 'reserve_budget: unknown account';
  END IF;
  UPDATE budget_accounts SET reserved_minor = reserved_minor + p_amount
   WHERE tenant_id = p_tenant AND id = ANY(p_accounts);
  INSERT INTO budget_reservations(tenant_id, account_id, action_id, amount_minor, status)
    SELECT p_tenant, a, p_action, p_amount, 'reserved' FROM unnest(p_accounts) AS a;
  RETURN NULL;
END $$;

-- Release every open reservation of an action. Locks accounts in id order.
CREATE FUNCTION release_reservations(p_action uuid) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  FOR r IN SELECT br.id, br.tenant_id, br.account_id, br.amount_minor
             FROM budget_reservations br
            WHERE br.action_id = p_action AND br.status = 'reserved'
            ORDER BY br.account_id FOR UPDATE LOOP
    PERFORM 1 FROM budget_accounts WHERE tenant_id = r.tenant_id AND id = r.account_id FOR UPDATE;
    UPDATE budget_accounts SET reserved_minor = reserved_minor - r.amount_minor
     WHERE tenant_id = r.tenant_id AND id = r.account_id;
    UPDATE budget_reservations SET status = 'released', resolved_at = now() WHERE id = r.id;
  END LOOP;
END $$;

-- Commit every open reservation of an action (the effect happened).
CREATE FUNCTION commit_reservations(p_action uuid) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  FOR r IN SELECT br.id, br.tenant_id, br.account_id, br.amount_minor
             FROM budget_reservations br
            WHERE br.action_id = p_action AND br.status = 'reserved'
            ORDER BY br.account_id FOR UPDATE LOOP
    PERFORM 1 FROM budget_accounts WHERE tenant_id = r.tenant_id AND id = r.account_id FOR UPDATE;
    UPDATE budget_accounts SET reserved_minor = reserved_minor - r.amount_minor,
                               committed_minor = committed_minor + r.amount_minor
     WHERE tenant_id = r.tenant_id AND id = r.account_id;
    UPDATE budget_reservations SET status = 'committed', resolved_at = now() WHERE id = r.id;
  END LOOP;
END $$;

CREATE FUNCTION set_tenant_status(p_tenant text, p_status text, p_by text)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int := 0; r record;
BEGIN
  IF p_status NOT IN ('active','halted') THEN RAISE EXCEPTION 'bad status'; END IF;
  UPDATE tenants SET status = p_status WHERE id = p_tenant;
  IF NOT FOUND THEN RAISE EXCEPTION 'unknown tenant'; END IF;
  PERFORM ledger_append(p_tenant, NULL, 'tenant.status_changed',
    jsonb_build_object('status', p_status, 'by', p_by)::text);
  IF p_status = 'halted' THEN
    FOR r IN SELECT id FROM actions WHERE tenant_id = p_tenant AND state IN ('pending_approval','authorized') FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied',
        jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'tenant_halt')::text);
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END $$;

-- ---------------------------------------------------------------- privileges
REVOKE ALL ON policy_sets, subjects, subject_identifiers, budget_accounts,
              budget_reservations, hosts, identity_providers, grant_templates, sts_replay FROM PUBLIC;
REVOKE ALL ON FUNCTION set_agent_status(text, text, text, text), set_tenant_status(text, text, text),
                       reserve_budget(text, uuid, text[], bigint), release_reservations(uuid), commit_reservations(uuid) FROM PUBLIC;

GRANT SELECT ON policy_sets TO airlock_app;
GRANT SELECT, INSERT ON subjects, subject_identifiers TO airlock_app;
GRANT SELECT, INSERT ON budget_accounts TO airlock_app;     -- insert: resource accounts only (guard trigger)
GRANT SELECT ON budget_reservations TO airlock_app;         -- writes only through the functions below
GRANT EXECUTE ON FUNCTION reserve_budget(text, uuid, text[], bigint),
                          release_reservations(uuid), commit_reservations(uuid) TO airlock_app;

GRANT SELECT ON tenants, agents, hosts, identity_providers, grant_templates, tool_definitions TO airlock_sts;
GRANT SELECT, INSERT ON tasks, grants, sts_replay TO airlock_sts;
GRANT DELETE ON sts_replay TO airlock_sts;                 -- expiry cleanup only
GRANT EXECUTE ON FUNCTION ledger_append(text, uuid, text, text) TO airlock_sts;
GRANT SELECT ON policy_sets, budget_accounts, budget_reservations TO airlock_verifier;
