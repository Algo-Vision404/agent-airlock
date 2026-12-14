-- Named, authenticated operators for the operator CLIs (settle, compensate).
--
-- An operator is a registered approver (approvers table) holding the role 'operator', who signs in with
-- an ID token from the tenant's approver IdP minted for `operator_audience`. That audience differs from
-- the approval login audience, so a token for one is refused by the other. Each operator token is used
-- once: its jti is recorded here, inside the transaction that does the operator's action.
--
-- Trust boundary, stated plainly: the token's signature is checked by the CLI (the database cannot verify
-- JWTs), and the CLI runs with the gateway's database role. Whoever can run the CLI with those
-- credentials could call these functions directly. In production, run the CLIs from a controlled host
-- where operators do not hold the credentials themselves.

ALTER TABLE approver_idps ADD COLUMN operator_audience text;
GRANT SELECT ON approver_idps TO airlock_app;

CREATE TABLE operator_token_uses (
  tenant_id text NOT NULL REFERENCES tenants(id),
  jti text NOT NULL,
  operator_id text NOT NULL,
  purpose text NOT NULL,
  used_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, jti),
  FOREIGN KEY (tenant_id, operator_id) REFERENCES approvers(tenant_id, id)
);
REVOKE ALL ON operator_token_uses FROM PUBLIC;
GRANT SELECT ON operator_token_uses TO airlock_verifier;

-- Resolve the verified token's (issuer, subject) to an active operator and spend the token's jti, in the
-- caller's transaction (so a rolled-back action does not spend it). Returns the operator id, or raises
-- with a reason: NOT_AN_OPERATOR, TOKEN_REPLAYED, BAD_PURPOSE.
CREATE FUNCTION operator_begin(p_tenant text, p_issuer text, p_subject text, p_jti text, p_expires timestamptz, p_purpose text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE who text;
BEGIN
  IF p_purpose NOT IN ('settle', 'compensate') THEN RAISE EXCEPTION 'BAD_PURPOSE'; END IF;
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
REVOKE ALL ON FUNCTION operator_begin(text, text, text, text, timestamptz, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION operator_begin(text, text, text, text, timestamptz, text) TO airlock_app;
