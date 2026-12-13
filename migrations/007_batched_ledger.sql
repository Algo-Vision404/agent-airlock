-- Batched ledger appends (ADR-0020). The gateway buffers a transaction's events and writes them with
-- one call just before COMMIT, so the tenant's head row is locked for one statement plus the commit,
-- instead of from the transaction's first event onwards. Write-ahead is unchanged: the intent
-- transaction still commits before dispatch, and the outcome transaction after.
--
-- Same chain and hash construction as ledger_append, one row per event, in the order given. Returns
-- the new head sequence and how long the call waited for the head lock (microseconds), for metrics.

CREATE FUNCTION ledger_append_many(p_tenant text, p_actions uuid[], p_types text[], p_payloads text[])
RETURNS TABLE (last_seq bigint, lock_wait_us bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  h ledger_heads%ROWTYPE;
  n int := coalesce(array_length(p_types, 1), 0);
  t0 timestamptz;
  waited bigint;
  ts timestamptz;
  s bigint;
  prev bytea;
  nh bytea;
BEGIN
  IF n = 0 OR n > 256 OR coalesce(array_length(p_actions, 1), 0) <> n OR coalesce(array_length(p_payloads, 1), 0) <> n THEN
    RAISE EXCEPTION 'ledger_append_many: 1 to 256 events, arrays of equal length';
  END IF;
  FOR i IN 1..n LOOP
    PERFORM p_payloads[i]::jsonb;  -- each must be valid JSON (canonical form is checked by verify)
  END LOOP;
  t0 := clock_timestamp();
  SELECT * INTO h FROM ledger_heads WHERE tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'ledger_append: unknown tenant'; END IF;
  waited := (extract(epoch FROM clock_timestamp() - t0) * 1000000)::bigint;
  s := h.last_seq;
  prev := h.last_hash;
  FOR i IN 1..n LOOP
    ts := clock_timestamp();
    s := s + 1;
    nh := sha256(prev || ledger_lp(p_tenant) || int8send(s) || ledger_lp(p_types[i])
                 || ledger_lp(ledger_ts(ts)) || ledger_lp(p_payloads[i]));
    INSERT INTO ledger_events(tenant_id, seq, action_id, event_type, payload, recorded_at, prev_hash, hash)
      VALUES (p_tenant, s, p_actions[i], p_types[i], p_payloads[i], ts, prev, nh);
    prev := nh;
  END LOOP;
  UPDATE ledger_heads SET last_seq = s, last_hash = prev WHERE tenant_id = p_tenant;
  RETURN QUERY SELECT s, waited;
END $$;
REVOKE ALL ON FUNCTION ledger_append_many(text, uuid[], text[], text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger_append_many(text, uuid[], text[], text[]) TO airlock_app, airlock_sts;
