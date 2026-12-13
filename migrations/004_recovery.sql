-- Phase 4: outcome reconciliation, compensation, email outbox (ADR-0015, ADR-0016).

ALTER TABLE actions
  ADD COLUMN parent_action_id uuid REFERENCES actions(id),   -- set on compensation actions
  ADD COLUMN facts_ciphertext bytea,                          -- resource state read before the write (for compensation)
  ADD COLUMN dispatched_at timestamptz,                       -- when the intent committed; start of the in-flight horizon
  ADD COLUMN reconcile_attempts int NOT NULL DEFAULT 0,
  ADD COLUMN next_reconcile_at timestamptz,
  ADD COLUMN outcome_proof text;                              -- how a failed/succeeded after unknown was proven

CREATE INDEX actions_reconcile ON actions(next_reconcile_at) WHERE state IN ('dispatched','unknown');
CREATE INDEX actions_parent ON actions(parent_action_id) WHERE parent_action_id IS NOT NULL;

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
     OR NEW.binding_hash IS DISTINCT FROM OLD.binding_hash OR NEW.repeat_of IS DISTINCT FROM OLD.repeat_of
     OR NEW.parent_action_id IS DISTINCT FROM OLD.parent_action_id
     OR (OLD.facts_ciphertext IS NOT NULL AND NEW.facts_ciphertext IS DISTINCT FROM OLD.facts_ciphertext)
     OR (OLD.dispatched_at IS NOT NULL AND NEW.dispatched_at IS DISTINCT FROM OLD.dispatched_at) THEN
    RAISE EXCEPTION 'actions: identity columns are immutable';
  END IF;
  IF OLD.result_ciphertext IS NOT NULL AND NEW.result_ciphertext IS DISTINCT FROM OLD.result_ciphertext THEN
    RAISE EXCEPTION 'actions: result is write-once';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state THEN
    IF NOT EXISTS (SELECT 1 FROM action_transitions WHERE from_state = OLD.state AND to_state = NEW.state) THEN
      RAISE EXCEPTION 'actions: transition % -> % not allowed', OLD.state, NEW.state;
    END IF;
    IF current_user = 'airlock_app' AND OLD.state = 'pending_approval' AND NEW.state IN ('authorized','rejected') THEN
      RAISE EXCEPTION 'actions: only an approver decision can leave pending_approval';
    END IF;
    -- failed must mean proven non-execution (state-machine.md): leaving unknown for failed needs a recorded proof
    IF OLD.state = 'unknown' AND NEW.state = 'failed' AND NEW.outcome_proof IS NULL THEN
      RAISE EXCEPTION 'actions: unknown -> failed requires a proof of non-execution';
    END IF;
  END IF;
  NEW.updated_at := now();
  NEW.version := OLD.version + 1;
  RETURN NEW;
END $$;

GRANT UPDATE (dispatched_at, reconcile_attempts, next_reconcile_at, outcome_proof, facts_ciphertext) ON actions TO airlock_app;

-- Share-lock a tenant row for the caller's transaction and return its status (row locks need UPDATE,
-- which the runtime role does not have on tenants). Used by compensation, which a tenant halt must block.
CREATE FUNCTION tenant_lock(p_tenant text) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS
  $$ SELECT status FROM tenants WHERE id = p_tenant FOR SHARE $$;
REVOKE ALL ON FUNCTION tenant_lock(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_lock(text) TO airlock_app;

-- ---------------------------------------------------------------- email outbox
CREATE TABLE email_outbox (
  action_id uuid PRIMARY KEY REFERENCES actions(id),      -- one message per action; doubles as Message-ID and relay idempotency key
  tenant_id text NOT NULL,
  subject_pseudonym text NOT NULL,                        -- whose key encrypts the message
  message_ciphertext bytea NOT NULL,                      -- {to, subject, body} under the subject key
  send_after timestamptz NOT NULL,                        -- the hold: cancellable until then
  status text NOT NULL CHECK (status IN ('held','sending','sent','cancelled','unknown','failed')),
  attempts int NOT NULL DEFAULT 0,
  claimed_at timestamptz,
  sent_at timestamptz,
  relay_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX email_outbox_due ON email_outbox(send_after) WHERE status = 'held';

CREATE FUNCTION email_outbox_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.message_ciphertext <> OLD.message_ciphertext OR NEW.action_id <> OLD.action_id OR NEW.send_after <> OLD.send_after THEN
    RAISE EXCEPTION 'email_outbox: message and hold are immutable';
  END IF;
  IF NOT ((OLD.status = 'held' AND NEW.status IN ('sending','cancelled'))
       OR (OLD.status = 'sending' AND NEW.status IN ('sent','unknown','failed'))
       OR (OLD.status = 'unknown' AND NEW.status IN ('sent','failed'))
       OR OLD.status = NEW.status) THEN
    RAISE EXCEPTION 'email_outbox: % -> % not allowed', OLD.status, NEW.status;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER email_outbox_guard BEFORE UPDATE ON email_outbox FOR EACH ROW EXECUTE FUNCTION email_outbox_guard();
CREATE TRIGGER email_outbox_no_delete BEFORE DELETE OR TRUNCATE ON email_outbox FOR EACH STATEMENT EXECUTE FUNCTION actions_no_delete();

GRANT SELECT, INSERT ON email_outbox TO airlock_app;
GRANT UPDATE (status, attempts, claimed_at, sent_at, relay_id) ON email_outbox TO airlock_app;
GRANT SELECT ON email_outbox TO airlock_verifier;
