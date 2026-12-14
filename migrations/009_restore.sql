-- Restore fencing and restore reconciliation (ADR-0022).
--
-- After a database restore (or a failover that may have lost commits), actions taken after the restore
-- point really happened downstream but the database has no record of them, so dedupe and the approval
-- floors cannot see them: a refund could be repeated. Writes are therefore fenced until a named operator
-- has run restore reconciliation.
--
-- Two detectors:
--   1. Cluster identity: Postgres' system identifier and timeline. A point-in-time restore and a promoted
--      replica get a new timeline; a restore into another cluster gets a new identifier. The value last
--      trusted is stored in write_fence; every write compares it with the live value. No window.
--   2. External checkpoints ahead of the ledger (checked by the gateway at start and periodically, see
--      src/fence.ts). Catches a logical restore into the same cluster, unless the lost window is shorter
--      than the checkpoint interval.

CREATE FUNCTION cluster_identity(OUT cluster_id text, OUT timeline int)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT (SELECT system_identifier::text FROM pg_control_system()), (SELECT timeline_id FROM pg_control_checkpoint())
$$;
REVOKE ALL ON FUNCTION cluster_identity() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION cluster_identity() TO airlock_app;

CREATE TABLE write_fence (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  state text NOT NULL CHECK (state IN ('open', 'fenced')),
  cluster_id text NOT NULL,      -- identity this database last trusted
  timeline int NOT NULL,
  reason text,
  fenced_at timestamptz,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO write_fence(state, cluster_id, timeline, changed_by) SELECT 'open', cluster_id, timeline, 'migration' FROM cluster_identity();
REVOKE ALL ON write_fence FROM PUBLIC;
GRANT SELECT ON write_fence TO airlock_app, airlock_verifier;

-- Called on every downstream-writing path inside its transaction. Deliberately no row lock: a lock on
-- this one row would serialize every write of every tenant. A write that passed the check just before
-- the fence went up is recorded here (it is not a lost action), and restore reconciliation waits out the
-- in-flight horizon after the fence, so its downstream effect is seen too.
CREATE FUNCTION write_fence_check() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
DECLARE f write_fence%ROWTYPE; live record;
BEGIN
  SELECT * INTO f FROM write_fence;
  IF NOT FOUND OR f.state <> 'open' THEN RETURN 'FENCED'; END IF;
  SELECT * INTO live FROM cluster_identity();
  IF live.cluster_id IS DISTINCT FROM f.cluster_id OR live.timeline IS DISTINCT FROM f.timeline THEN RETURN 'FENCED'; END IF;
  RETURN 'ok';
END $$;
REVOKE ALL ON FUNCTION write_fence_check() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION write_fence_check() TO airlock_app;

-- Raise the fence (the safe direction; the gateway may do it). Recorded in the _system ledger.
CREATE FUNCTION fence_writes(p_reason text, p_by text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  UPDATE write_fence SET state = 'fenced', reason = p_reason, fenced_at = now(), changed_by = p_by, changed_at = now() WHERE state = 'open';
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM ledger_append('_system', NULL, 'system.writes_fenced', ledger_canonical(jsonb_build_object('reason', p_reason, 'by', p_by)));
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION fence_writes(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fence_writes(text, text) TO airlock_app;

-- Persist detector 1 (so the fence stays up and is visible even if the identity check is not hit).
CREATE FUNCTION fence_if_cluster_changed(p_by text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE f write_fence%ROWTYPE; live record;
BEGIN
  SELECT * INTO f FROM write_fence;
  SELECT * INTO live FROM cluster_identity();
  IF f.state = 'open' AND (live.cluster_id IS DISTINCT FROM f.cluster_id OR live.timeline IS DISTINCT FROM f.timeline) THEN
    RETURN fence_writes(format('cluster_changed:%s/%s->%s/%s', f.cluster_id, f.timeline, live.cluster_id, live.timeline), p_by);
  END IF;
  RETURN false;
END $$;
REVOKE ALL ON FUNCTION fence_if_cluster_changed(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fence_if_cluster_changed(text) TO airlock_app;

-- Operators may also run restore reconciliation.
CREATE OR REPLACE FUNCTION operator_begin(p_tenant text, p_issuer text, p_subject text, p_jti text, p_expires timestamptz, p_purpose text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE who text;
BEGIN
  IF p_purpose NOT IN ('settle', 'compensate', 'restore') THEN RAISE EXCEPTION 'BAD_PURPOSE'; END IF;
  SELECT id INTO who FROM approvers
   WHERE tenant_id = p_tenant AND idp_issuer = p_issuer AND idp_subject = p_subject
     AND status = 'active' AND 'operator' = ANY(roles)
   FOR SHARE;
  IF who IS NULL THEN RAISE EXCEPTION 'NOT_AN_OPERATOR'; END IF;
  INSERT INTO operator_token_uses(tenant_id, jti, operator_id, purpose, expires_at)
    VALUES (p_tenant, p_jti, who, p_purpose, p_expires)
    ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RAISE EXCEPTION 'TOKEN_REPLAYED'; END IF;
  RETURN who;
END $$;

-- ---------------------------------------------------------------- restore reconciliation steps
-- Only while fenced. Each is called by the restore CLI inside one transaction with operator_begin().

-- A recovered action (an effect from the lost window) cannot have the identity columns: its arguments,
-- subject and dedupe key were in the lost window. Allow exactly that, and nothing else: rows of the
-- per-tenant system agent '_restore', which can never act, in state succeeded. Such a row holds no dedupe
-- slot; it is visible to the cross-task floor through its resource.
ALTER TABLE actions DROP CONSTRAINT writes_have_identity;
ALTER TABLE actions ADD CONSTRAINT writes_have_identity CHECK (risk = 'read' OR state = 'denied'
  OR (identity_key IS NOT NULL AND args_fingerprint IS NOT NULL AND dedupe_mode IS NOT NULL
      AND primary_subject IS NOT NULL AND args_ciphertext IS NOT NULL)
  OR (agent_id = '_restore' AND state = 'succeeded' AND outcome_proof = 'restore_recovered'));

CREATE FUNCTION restore_require_fenced() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF (SELECT state FROM write_fence FOR UPDATE) <> 'fenced' THEN RAISE EXCEPTION 'NOT_FENCED'; END IF;
END $$;

-- The downstream has this action's effect but the restored database thinks it is still open: walk it to
-- succeeded along the allowed edges, consume its approval, commit its budget.
CREATE FUNCTION restore_mark_found(p_tenant text, p_action uuid, p_operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE s text;
BEGIN
  PERFORM restore_require_fenced();
  SELECT state::text INTO s FROM actions WHERE id = p_action AND tenant_id = p_tenant FOR UPDATE;
  IF s IS NULL THEN RETURN 'not_found'; END IF;
  IF s IN ('succeeded', 'partial', 'compensating', 'compensated', 'compensation_failed') THEN RETURN 'already_final'; END IF;
  IF s IN ('denied', 'rejected', 'expired', 'failed') THEN
    -- The database says it never happened; the downstream says it did. A person must look.
    UPDATE actions SET needs_human = true WHERE id = p_action;
    PERFORM ledger_append(p_tenant, p_action, 'action.needs_human',
      ledger_canonical(jsonb_build_object('reason', 'restore_found_effect_for_closed_action', 'state', s, 'operator', p_operator)));
    RETURN 'needs_human';
  END IF;
  IF s = 'pending_approval' THEN
    UPDATE approvals SET status = 'invalidated' WHERE action_id = p_action AND status = 'pending';
    UPDATE actions SET state = 'authorized' WHERE id = p_action;
    s := 'authorized';
  END IF;
  IF s = 'authorized' THEN
    UPDATE approvals SET status = 'consumed', consumed_at = now() WHERE action_id = p_action AND status = 'approved';
    UPDATE actions SET state = 'dispatched', dispatched_at = coalesce(dispatched_at, now()) WHERE id = p_action;
  END IF;
  UPDATE actions SET outcome_proof = 'restore_downstream_found' WHERE id = p_action;
  UPDATE actions SET state = 'succeeded', needs_human = false WHERE id = p_action;
  PERFORM commit_reservations(p_action);
  PERFORM ledger_append(p_tenant, p_action, 'action.reconciled',
    ledger_canonical(jsonb_build_object('outcome', 'succeeded', 'proof', 'restore_downstream_found', 'operator', p_operator)));
  RETURN 'settled';
END $$;

-- The downstream has an effect whose action the restored database never saw. Record it as a recovered,
-- succeeded action on the resource, owned by a per-tenant system agent and task that can never act. Any
-- later write on that resource from a real task then meets the cross-task approval floor.
CREATE FUNCTION restore_record_lost(p_tenant text, p_action uuid, p_tool_definition_id bigint, p_resource_ref text,
                                    p_amount_minor bigint, p_currency text, p_operator text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE t record;
BEGIN
  PERFORM restore_require_fenced();
  IF EXISTS (SELECT 1 FROM actions WHERE id = p_action) THEN RETURN 'exists'; END IF;
  SELECT server_id, name, risk, gateway_name INTO t FROM tool_definitions WHERE id = p_tool_definition_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'restore_record_lost: unknown tool'; END IF;
  INSERT INTO agents(tenant_id, id, owner, status, ceiling, workload_identity, status_changed_by)
    VALUES (p_tenant, '_restore', 'airlock', 'killed', '{}', '{}', 'restore') ON CONFLICT DO NOTHING;
  INSERT INTO tasks(tenant_id, id, agent_id, initiator_id, initiator_kind, status)
    VALUES (p_tenant, '_restore', '_restore', '_restore', 'system_event', 'closed') ON CONFLICT DO NOTHING;
  INSERT INTO grants(tenant_id, id, agent_id, task_id, initiator_id, allowed_tools, resource_scope, limits, inputs, expires_at)
    VALUES (p_tenant, '_restore', '_restore', '_restore', '_restore', '{}', '{}', '{}', '{}', now()) ON CONFLICT DO NOTHING;
  INSERT INTO actions(id, tenant_id, agent_id, grant_id, initiator_id, task_id, tool_definition_id, tool_key, risk,
                      policy_version, state, resource_ref, outcome_proof, dispatched_at)
    VALUES (p_action, p_tenant, '_restore', '_restore', '_restore', '_restore', p_tool_definition_id, t.server_id || ':' || t.name, t.risk,
            'restore', 'succeeded', p_resource_ref, 'restore_recovered', now());
  PERFORM ledger_append(p_tenant, p_action, 'action.recovered',
    ledger_canonical(jsonb_strip_nulls(jsonb_build_object('tool', t.gateway_name, 'resource', p_resource_ref,
      'amount_minor', p_amount_minor, 'currency', p_currency, 'operator', p_operator))));
  RETURN 'recorded';
END $$;

-- Close everything the restored database still has open, conservatively: open approvals may have been
-- decided and used in the lost window, held emails may have been sent. Run after restore_mark_found.
CREATE FUNCTION restore_close_open(p_operator text, OUT actions_denied int, OUT emails_unknown int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
  PERFORM restore_require_fenced();
  actions_denied := 0;
  emails_unknown := 0;
  FOR r IN SELECT id, tenant_id FROM actions WHERE state IN ('pending_approval', 'authorized') ORDER BY id FOR UPDATE LOOP
    PERFORM release_reservations(r.id);
    UPDATE approvals SET status = 'invalidated' WHERE action_id = r.id AND status IN ('pending', 'approved');
    UPDATE actions SET state = 'denied', deny_code = 'RESTORED' WHERE id = r.id;
    PERFORM ledger_append(r.tenant_id, r.id, 'action.denied',
      ledger_canonical(jsonb_build_object('code', 'RESTORED', 'by', 'restore_reconciliation', 'operator', p_operator)));
    actions_denied := actions_denied + 1;
  END LOOP;
  FOR r IN SELECT o.action_id, a.tenant_id FROM email_outbox o JOIN actions a ON a.id = o.action_id
            WHERE o.status IN ('held', 'sending') ORDER BY o.action_id FOR UPDATE OF o LOOP
    UPDATE email_outbox SET status = 'unknown' WHERE action_id = r.action_id;
    UPDATE actions SET needs_human = true WHERE id = r.action_id;
    PERFORM ledger_append(r.tenant_id, r.action_id, 'email.unknown',
      ledger_canonical(jsonb_build_object('reason', 'restore', 'operator', p_operator)));
    emails_unknown := emails_unknown + 1;
  END LOOP;
END $$;

-- Record the lost ledger branches (checkpoints signed for events the restored database no longer has)
-- as ledger events in each chain, so verification can tell an acknowledged restore from tampering, then
-- trust the live cluster identity and open the fence.
--   p_forks: [{tenant, lost_checkpoint_seq, lost_checkpoint_hash, lost_checkpoint_at}]
CREATE FUNCTION restore_finish(p_operator text, p_forks jsonb, p_summary jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE f jsonb; head bigint; live record;
BEGIN
  PERFORM restore_require_fenced();
  FOR f IN SELECT * FROM jsonb_array_elements(coalesce(p_forks, '[]'::jsonb)) LOOP
    SELECT last_seq INTO head FROM ledger_heads WHERE tenant_id = f->>'tenant' FOR UPDATE;
    IF head IS NULL THEN RAISE EXCEPTION 'restore_finish: unknown tenant %', f->>'tenant'; END IF;
    PERFORM ledger_append(f->>'tenant', NULL, 'ledger.restored', ledger_canonical(jsonb_build_object(
      'head_seq', head,
      'lost_checkpoint_seq', (f->>'lost_checkpoint_seq')::bigint,
      'lost_checkpoint_hash', f->>'lost_checkpoint_hash',
      'lost_checkpoint_at', f->>'lost_checkpoint_at',
      'operator', p_operator)));
  END LOOP;
  SELECT * INTO live FROM cluster_identity();
  UPDATE write_fence SET state = 'open', cluster_id = live.cluster_id, timeline = live.timeline, reason = NULL,
                         fenced_at = NULL, changed_by = p_operator, changed_at = now();
  PERFORM ledger_append('_system', NULL, 'system.restore_reconciled',
    ledger_canonical(jsonb_build_object('operator', p_operator, 'summary', coalesce(p_summary, '{}'::jsonb))));
END $$;

REVOKE ALL ON FUNCTION restore_require_fenced(), restore_mark_found(text, uuid, text),
  restore_record_lost(text, uuid, bigint, text, bigint, text, text), restore_close_open(text),
  restore_finish(text, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION restore_mark_found(text, uuid, text), restore_record_lost(text, uuid, bigint, text, bigint, text, text),
  restore_close_open(text), restore_finish(text, jsonb, jsonb) TO airlock_app;
