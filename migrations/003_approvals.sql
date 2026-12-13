-- Phase 3: out-of-band approvals bound to one action (ADR-0006, ADR-0014).

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'airlock_approver') THEN CREATE ROLE airlock_approver LOGIN; END IF;
END $$;

ALTER TABLE actions
  ADD COLUMN authorized_until timestamptz,
  ADD COLUMN repeat_of uuid REFERENCES actions(id),
  ADD COLUMN result_ciphertext bytea;            -- result for the status tool, encrypted under the subject key

-- keep identity immutability for the new link column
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
     OR NEW.args_ciphertext IS DISTINCT FROM OLD.args_ciphertext OR NEW.force_reason IS DISTINCT FROM OLD.force_reason
     OR NEW.binding_hash IS DISTINCT FROM OLD.binding_hash OR NEW.repeat_of IS DISTINCT FROM OLD.repeat_of THEN
    RAISE EXCEPTION 'actions: identity columns are immutable';
  END IF;
  IF OLD.result_ciphertext IS NOT NULL AND NEW.result_ciphertext IS DISTINCT FROM OLD.result_ciphertext THEN
    RAISE EXCEPTION 'actions: result is write-once';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state THEN
    IF NOT EXISTS (SELECT 1 FROM action_transitions WHERE from_state = OLD.state AND to_state = NEW.state) THEN
      RAISE EXCEPTION 'actions: transition % -> % not allowed', OLD.state, NEW.state;
    END IF;
    -- Only an approver decision (decide_approval, which runs as the owner) can move an action out of
    -- pending_approval to authorized or rejected. The gateway role cannot approve its own requests.
    IF current_user = 'airlock_app' AND OLD.state = 'pending_approval' AND NEW.state IN ('authorized','rejected') THEN
      RAISE EXCEPTION 'actions: only an approver decision can leave pending_approval';
    END IF;
  END IF;
  NEW.updated_at := now();
  NEW.version := OLD.version + 1;
  RETURN NEW;
END $$;
GRANT UPDATE (result_ciphertext) ON actions TO airlock_app;

-- ---------------------------------------------------------------- approvers and approvals
CREATE TABLE approvers (
  tenant_id text NOT NULL REFERENCES tenants(id),
  id text NOT NULL,
  idp_issuer text NOT NULL,
  idp_subject text NOT NULL,
  slack_team_id text,
  slack_user_id text,
  roles text[] NOT NULL,
  status text NOT NULL CHECK (status IN ('active','disabled')),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idp_issuer, idp_subject),
  UNIQUE (slack_team_id, slack_user_id)
);

-- Which IdPs may authenticate approvers. Separate from identity_providers (initiators) on purpose:
-- a token minted for task initiation is not an approver login.
CREATE TABLE approver_idps (
  tenant_id text NOT NULL REFERENCES tenants(id),
  issuer text NOT NULL,
  audience text NOT NULL,
  jwks jsonb NOT NULL,
  PRIMARY KEY (tenant_id, issuer)
);

CREATE TABLE approvals (
  id uuid PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES tenants(id),
  action_id uuid NOT NULL REFERENCES actions(id),
  binding_hash bytea NOT NULL,                   -- keyed HMAC. Never written to the ledger.
  required_role text NOT NULL,
  display_ciphertext bytea NOT NULL,             -- exactly what approvers are shown, encrypted under the subject key
  force_reason text,
  status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired','consumed','invalidated')),
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  approver_id text,
  decided_via text CHECK (decided_via IN ('web','slack')),
  decided_at timestamptz,
  consumed_at timestamptz,
  FOREIGN KEY (tenant_id, approver_id) REFERENCES approvers(tenant_id, id),
  CHECK (expires_at > requested_at)
);
CREATE UNIQUE INDEX one_open_approval ON approvals(action_id) WHERE status IN ('pending','approved');

CREATE FUNCTION approvals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.binding_hash <> OLD.binding_hash OR NEW.action_id <> OLD.action_id OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.display_ciphertext <> OLD.display_ciphertext OR NEW.required_role <> OLD.required_role
     OR NEW.expires_at <> OLD.expires_at THEN
    RAISE EXCEPTION 'approvals: bound columns are immutable';
  END IF;
  IF NOT ((OLD.status = 'pending' AND NEW.status IN ('approved','rejected','expired','invalidated'))
       OR (OLD.status = 'approved' AND NEW.status IN ('consumed','expired','invalidated'))
       OR OLD.status = NEW.status) THEN
    RAISE EXCEPTION 'approvals: % -> % not allowed', OLD.status, NEW.status;
  END IF;
  -- The gateway role may consume an approved approval or void one. It can never approve or reject.
  IF current_user = 'airlock_app' AND NEW.status IS DISTINCT FROM OLD.status
     AND NOT ((OLD.status = 'approved' AND NEW.status = 'consumed') OR NEW.status = 'invalidated') THEN
    RAISE EXCEPTION 'approvals: % -> % not allowed for the runtime role', OLD.status, NEW.status;
  END IF;
  IF current_user = 'airlock_app' AND (NEW.approver_id IS DISTINCT FROM OLD.approver_id OR NEW.decided_via IS DISTINCT FROM OLD.decided_via) THEN
    RAISE EXCEPTION 'approvals: the runtime role cannot record a decision';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER approvals_guard BEFORE UPDATE ON approvals FOR EACH ROW EXECUTE FUNCTION approvals_guard();
CREATE FUNCTION approvals_no_delete() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'approvals are never deleted'; END $$;
CREATE TRIGGER approvals_no_delete BEFORE DELETE OR TRUNCATE ON approvals FOR EACH STATEMENT EXECUTE FUNCTION approvals_no_delete();

CREATE TABLE approver_sessions (
  token_hash bytea PRIMARY KEY,                  -- sha256 of the cookie value; the value itself is never stored
  tenant_id text NOT NULL,
  approver_id text NOT NULL,
  csrf_token text NOT NULL,
  expires_at timestamptz NOT NULL,
  FOREIGN KEY (tenant_id, approver_id) REFERENCES approvers(tenant_id, id)
);

-- ---------------------------------------------------------------- decisions (approver role)
-- The approver service has verified the human's identity (IdP login or signed Slack request) and passes
-- it in. Everything else is checked here, under row locks, in one transaction:
--   approval pending and unexpired, action still pending_approval, approver active with the required role,
--   approver is not the task's initiator (no self-approval, no tenant override).
-- Returns 'ok' or a reason code. Approve: action -> authorized (dispatcher re-checks before sending).
-- Reject: action -> rejected and its reservation is released.
CREATE FUNCTION decide_approval(p_tenant text, p_approval uuid, p_approver text, p_decision text, p_via text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE ap record; ac record; who record; t record;
BEGIN
  IF p_decision NOT IN ('approve','reject') OR p_via NOT IN ('web','slack') THEN RETURN 'BAD_REQUEST'; END IF;
  SELECT * INTO ap FROM approvals WHERE id = p_approval AND tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
  IF ap.status <> 'pending' THEN RETURN 'NOT_PENDING'; END IF;
  SELECT * INTO who FROM approvers WHERE tenant_id = p_tenant AND id = p_approver FOR SHARE;
  IF NOT FOUND OR who.status <> 'active' THEN RETURN 'APPROVER_INACTIVE'; END IF;
  IF NOT (ap.required_role = ANY(who.roles)) THEN RETURN 'ROLE_MISSING'; END IF;
  SELECT * INTO ac FROM actions WHERE id = ap.action_id FOR UPDATE;
  SELECT initiator_issuer, initiator_subject INTO t FROM tasks WHERE tenant_id = ac.tenant_id AND id = ac.task_id;
  -- Without a verified initiator identity we cannot prove separation of duties: refuse.
  IF t.initiator_issuer IS NULL OR t.initiator_subject IS NULL THEN RETURN 'INITIATOR_UNKNOWN'; END IF;
  IF t.initiator_issuer = who.idp_issuer AND t.initiator_subject = who.idp_subject THEN RETURN 'SELF_APPROVAL'; END IF;
  IF ap.expires_at <= now() THEN RETURN 'EXPIRED'; END IF;   -- the sweeper records the expiry
  IF ac.state <> 'pending_approval' THEN RETURN 'NOT_PENDING'; END IF;

  IF p_decision = 'approve' THEN
    UPDATE approvals SET status = 'approved', approver_id = p_approver, decided_via = p_via, decided_at = now() WHERE id = ap.id;
    UPDATE actions SET state = 'authorized', authorized_until = least(ap.expires_at, now() + interval '10 minutes') WHERE id = ac.id;
    PERFORM ledger_append(p_tenant, ac.id, 'approval.granted',
      jsonb_build_object('approval', ap.id, 'approver', p_approver, 'via', p_via)::text);
  ELSE
    UPDATE approvals SET status = 'rejected', approver_id = p_approver, decided_via = p_via, decided_at = now() WHERE id = ap.id;
    PERFORM release_reservations(ac.id);
    UPDATE actions SET state = 'rejected' WHERE id = ac.id;
    PERFORM ledger_append(p_tenant, ac.id, 'approval.rejected',
      jsonb_build_object('approval', ap.id, 'approver', p_approver, 'via', p_via)::text);
  END IF;
  RETURN 'ok';
END $$;

-- Expire pending approvals and authorized-but-undispatched actions past their deadline. Releases budget.
CREATE FUNCTION expire_approvals() RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record; n int := 0;
BEGIN
  FOR r IN SELECT ap.id AS approval, ac.id AS action, ac.tenant_id, ac.state
             FROM approvals ap JOIN actions ac ON ac.id = ap.action_id
            WHERE (ap.status = 'pending' AND ap.expires_at <= now() AND ac.state = 'pending_approval')
               OR (ap.status = 'approved' AND ac.state = 'authorized' AND ac.authorized_until <= now())
            ORDER BY ac.id FOR UPDATE OF ap, ac SKIP LOCKED LOOP
    PERFORM release_reservations(r.action);
    UPDATE approvals SET status = 'expired' WHERE id = r.approval;
    UPDATE actions SET state = 'expired' WHERE id = r.action;
    PERFORM ledger_append(r.tenant_id, r.action, 'approval.expired', jsonb_build_object('approval', r.approval)::text);
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- What an approver page or Slack message may read: the encrypted display snapshot plus its subject key.
CREATE FUNCTION approval_view(p_tenant text, p_approval uuid)
RETURNS TABLE (status text, expires_at timestamptz, required_role text, display_ciphertext bytea, wrapped_dek bytea, action_state text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT ap.status, ap.expires_at, ap.required_role, ap.display_ciphertext, s.wrapped_dek, ac.state::text
    FROM approvals ap
    JOIN actions ac ON ac.id = ap.action_id
    JOIN subjects s ON s.tenant_id = ac.tenant_id AND s.pseudonym = ac.primary_subject AND s.status = 'active'
   WHERE ap.tenant_id = p_tenant AND ap.id = p_approval
$$;

CREATE FUNCTION pending_approvals(p_tenant text)
RETURNS TABLE (id uuid, requested_at timestamptz, expires_at timestamptz, required_role text, force_reason text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, requested_at, expires_at, required_role, force_reason FROM approvals
   WHERE tenant_id = p_tenant AND status = 'pending' AND expires_at > now() ORDER BY requested_at
$$;

-- ---------------------------------------------------------------- kill switch also voids open approvals
CREATE OR REPLACE FUNCTION set_agent_status(p_tenant text, p_agent text, p_status text, p_by text)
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
               AND state IN ('pending_approval','authorized') ORDER BY id FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE approvals SET status = 'invalidated' WHERE action_id = r.id AND status IN ('pending','approved');
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied',
        jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'kill_switch')::text);
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END $$;

CREATE OR REPLACE FUNCTION set_tenant_status(p_tenant text, p_status text, p_by text)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int := 0; r record;
BEGIN
  IF p_status NOT IN ('active','halted') THEN RAISE EXCEPTION 'bad status'; END IF;
  UPDATE tenants SET status = p_status WHERE id = p_tenant;
  IF NOT FOUND THEN RAISE EXCEPTION 'unknown tenant'; END IF;
  PERFORM ledger_append(p_tenant, NULL, 'tenant.status_changed', jsonb_build_object('status', p_status, 'by', p_by)::text);
  IF p_status = 'halted' THEN
    FOR r IN SELECT id FROM actions WHERE tenant_id = p_tenant AND state IN ('pending_approval','authorized') ORDER BY id FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE approvals SET status = 'invalidated' WHERE action_id = r.id AND status IN ('pending','approved');
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied', jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'tenant_halt')::text);
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END $$;

-- ---------------------------------------------------------------- privileges
REVOKE ALL ON approvers, approver_idps, approvals, approver_sessions FROM PUBLIC;
REVOKE ALL ON FUNCTION decide_approval(text, uuid, text, text, text), expire_approvals(),
                       approval_view(text, uuid), pending_approvals(text) FROM PUBLIC;

-- gateway: creates approvals, consumes them at dispatch, reads its own
GRANT SELECT, INSERT ON approvals TO airlock_app;
GRANT UPDATE (status, consumed_at) ON approvals TO airlock_app;     -- consume / invalidate only (guard trigger)
GRANT SELECT ON approvers TO airlock_app;
GRANT EXECUTE ON FUNCTION expire_approvals() TO airlock_app;
GRANT UPDATE (authorized_until) ON actions TO airlock_app;

-- approver service: identity lookups, sessions, and decisions only through the functions above.
-- It cannot read or change actions, budgets or the ledger directly.
GRANT SELECT ON approvers, approver_idps TO airlock_approver;
GRANT SELECT, INSERT, DELETE ON approver_sessions TO airlock_approver;
GRANT EXECUTE ON FUNCTION decide_approval(text, uuid, text, text, text), approval_view(text, uuid),
                          pending_approvals(text), expire_approvals() TO airlock_approver;
GRANT SELECT ON approvals, approvers TO airlock_verifier;
