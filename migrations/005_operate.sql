-- Phase 5: checkpoint signer role, timeline and attention views for humans (ADR-0018, ADR-0019).

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'airlock_signer') THEN CREATE ROLE airlock_signer LOGIN; END IF;
END $$;

-- The checkpoint signer reads ledger heads and nothing else.
GRANT SELECT ON ledger_heads TO airlock_signer;
GRANT EXECUTE ON FUNCTION ledger_ts(timestamptz) TO airlock_signer;

-- Timeline of one action and its compensation children, for the approver service (read-only).
CREATE FUNCTION action_timeline(p_tenant text, p_action uuid)
RETURNS TABLE (seq bigint, recorded_at timestamptz, event_type text, payload text, action_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT e.seq, e.recorded_at, e.event_type, e.payload, e.action_id
    FROM ledger_events e
   WHERE e.tenant_id = p_tenant
     AND e.action_id IN (SELECT id FROM actions WHERE tenant_id = p_tenant AND (id = p_action OR parent_action_id = p_action))
   ORDER BY e.seq
$$;

CREATE FUNCTION action_summary(p_tenant text, p_action uuid)
RETURNS TABLE (id uuid, state text, tool text, risk text, agent_id text, task_id text, deny_code text, outcome_proof text,
               needs_human boolean, created_at timestamptz, updated_at timestamptz, parent_action_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT a.id, a.state::text, t.gateway_name, a.risk::text, a.agent_id, a.task_id, a.deny_code, a.outcome_proof,
         a.needs_human, a.created_at, a.updated_at, a.parent_action_id
    FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id
   WHERE a.tenant_id = p_tenant AND a.id = p_action
$$;

-- Everything a human must look at: unresolved outcomes, partial effects, failed compensations, email not sent.
CREATE FUNCTION attention_queue(p_tenant text)
RETURNS TABLE (id uuid, state text, tool text, agent_id text, task_id text, outcome_proof text, updated_at timestamptz, reason text)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT a.id, a.state::text, t.gateway_name, a.agent_id, a.task_id, a.outcome_proof, a.updated_at,
         CASE WHEN a.state = 'unknown' THEN 'outcome unknown, budget held'
              WHEN a.state = 'partial' THEN 'partial effect'
              WHEN a.state = 'compensation_failed' THEN 'compensation failed'
              WHEN o.status IN ('unknown','failed') THEN 'email ' || o.status
              ELSE 'flagged' END
    FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id
    LEFT JOIN email_outbox o ON o.action_id = a.id
   WHERE a.tenant_id = p_tenant AND a.needs_human
   ORDER BY a.updated_at
$$;

-- Recent actions, newest first, for the timeline index.
CREATE FUNCTION recent_actions(p_tenant text, p_limit int)
RETURNS TABLE (id uuid, state text, tool text, agent_id text, task_id text, deny_code text, needs_human boolean, created_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT a.id, a.state::text, t.gateway_name, a.agent_id, a.task_id, a.deny_code, a.needs_human, a.created_at
    FROM actions a JOIN tool_definitions t ON t.id = a.tool_definition_id
   WHERE a.tenant_id = p_tenant ORDER BY a.created_at DESC LIMIT least(p_limit, 200)
$$;

REVOKE ALL ON FUNCTION action_timeline(text, uuid), action_summary(text, uuid), attention_queue(text), recent_actions(text, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION action_timeline(text, uuid), action_summary(text, uuid), attention_queue(text), recent_actions(text, int) TO airlock_approver;

-- Gauges for metrics, read by the gateway at scrape time.
CREATE FUNCTION ops_gauges() RETURNS TABLE (name text, value double precision)
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT 'unknown_actions', count(*)::float FROM actions WHERE state = 'unknown'
  UNION ALL SELECT 'stuck_dispatched', count(*)::float FROM actions WHERE state = 'dispatched' AND dispatched_at < now() - interval '1 minute'
  UNION ALL SELECT 'needs_human', count(*)::float FROM actions WHERE needs_human
  UNION ALL SELECT 'pending_approvals', count(*)::float FROM approvals WHERE status = 'pending'
  UNION ALL SELECT 'oldest_unknown_seconds', coalesce(extract(epoch FROM now() - min(updated_at)), 0)::float FROM actions WHERE state = 'unknown'
  UNION ALL SELECT 'emails_held', count(*)::float FROM email_outbox WHERE status = 'held'
  UNION ALL SELECT 'reserved_minor_total', coalesce(sum(reserved_minor), 0)::float FROM budget_accounts
$$;
REVOKE ALL ON FUNCTION ops_gauges() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops_gauges() TO airlock_app;
