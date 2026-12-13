-- Ledger payloads written from SQL must be RFC 8785 canonical JSON, like those written by the gateway.
-- jsonb::text is not: it puts a space after ':' and ',' and orders keys by length first. The verifier
-- rejected every agent.status_changed, tenant.status_changed and approval.* event written so far.
--
-- ledger_canonical covers what these functions write: objects with ASCII keys, strings, safe integers,
-- booleans, null and arrays. It raises on anything it cannot serialize exactly as JCS would (non-ASCII
-- keys, where UTF-16 and UTF-8 key order can differ; non-integer or unsafe numbers, whose ECMAScript
-- form differs from numeric output). String escaping matches JSON.stringify: \" \\ \b \f \n \r \t and
-- \u00xx (lowercase) for other control characters; everything else, including non-ASCII, is literal.

CREATE FUNCTION ledger_canonical(v jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path = public, pg_temp AS $$
DECLARE t text := jsonb_typeof(v); parts text[] := '{}'; k text; s text;
BEGIN
  IF t = 'object' THEN
    FOR k IN SELECT key FROM jsonb_object_keys(v) AS key ORDER BY key COLLATE "C" LOOP
      IF k !~ '^[\x20-\x7e]*$' THEN RAISE EXCEPTION 'ledger_canonical: non-ASCII or control character in key'; END IF;
      parts := parts || (to_jsonb(k)::text || ':' || ledger_canonical(v -> k));
    END LOOP;
    RETURN '{' || array_to_string(parts, ',') || '}';
  ELSIF t = 'array' THEN
    SELECT coalesce(array_agg(ledger_canonical(e) ORDER BY i), '{}') INTO parts
      FROM jsonb_array_elements(v) WITH ORDINALITY AS x(e, i);
    RETURN '[' || array_to_string(parts, ',') || ']';
  ELSIF t = 'number' THEN
    s := v::text;
    IF s !~ '^-?(0|[1-9][0-9]{0,15})$' OR abs(s::numeric) > 9007199254740991 THEN
      RAISE EXCEPTION 'ledger_canonical: only safe integers are supported';
    END IF;
    RETURN s;
  ELSE
    RETURN v::text;  -- string (JSON-escaped), true, false, null
  END IF;
END $$;
REVOKE ALL ON FUNCTION ledger_canonical(jsonb) FROM PUBLIC;  -- only the owner's functions call it

-- Same bodies as 003_approvals.sql, with canonical payloads.
CREATE OR REPLACE FUNCTION decide_approval(p_tenant text, p_approval uuid, p_approver text, p_decision text, p_via text)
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
      ledger_canonical(jsonb_build_object('approval', ap.id, 'approver', p_approver, 'via', p_via)));
  ELSE
    UPDATE approvals SET status = 'rejected', approver_id = p_approver, decided_via = p_via, decided_at = now() WHERE id = ap.id;
    PERFORM release_reservations(ac.id);
    UPDATE actions SET state = 'rejected' WHERE id = ac.id;
    PERFORM ledger_append(p_tenant, ac.id, 'approval.rejected',
      ledger_canonical(jsonb_build_object('approval', ap.id, 'approver', p_approver, 'via', p_via)));
  END IF;
  RETURN 'ok';
END $$;

CREATE OR REPLACE FUNCTION expire_approvals() RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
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
    PERFORM ledger_append(r.tenant_id, r.action, 'approval.expired', ledger_canonical(jsonb_build_object('approval', r.approval)));
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

CREATE OR REPLACE FUNCTION set_agent_status(p_tenant text, p_agent text, p_status text, p_by text)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int := 0; r record;
BEGIN
  IF p_status NOT IN ('active','suspended','killed') THEN RAISE EXCEPTION 'bad status'; END IF;
  UPDATE agents SET status = p_status, status_changed_at = now(), status_changed_by = p_by
   WHERE tenant_id = p_tenant AND id = p_agent;
  IF NOT FOUND THEN RAISE EXCEPTION 'unknown agent'; END IF;
  PERFORM ledger_append(p_tenant, NULL, 'agent.status_changed',
    ledger_canonical(jsonb_build_object('agent', p_agent, 'status', p_status, 'by', p_by)));
  IF p_status <> 'active' THEN
    FOR r IN SELECT id FROM actions WHERE tenant_id = p_tenant AND agent_id = p_agent
               AND state IN ('pending_approval','authorized') ORDER BY id FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE approvals SET status = 'invalidated' WHERE action_id = r.id AND status IN ('pending','approved');
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied',
        ledger_canonical(jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'kill_switch')));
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
  PERFORM ledger_append(p_tenant, NULL, 'tenant.status_changed', ledger_canonical(jsonb_build_object('status', p_status, 'by', p_by)));
  IF p_status = 'halted' THEN
    FOR r IN SELECT id FROM actions WHERE tenant_id = p_tenant AND state IN ('pending_approval','authorized') ORDER BY id FOR UPDATE LOOP
      PERFORM release_reservations(r.id);
      UPDATE approvals SET status = 'invalidated' WHERE action_id = r.id AND status IN ('pending','approved');
      UPDATE actions SET state = 'denied', deny_code = 'AGENT_DISABLED' WHERE id = r.id;
      PERFORM ledger_append(p_tenant, r.id, 'action.denied', ledger_canonical(jsonb_build_object('code', 'AGENT_DISABLED', 'by', 'tenant_halt')));
      n := n + 1;
    END LOOP;
  END IF;
  RETURN n;
END $$;
