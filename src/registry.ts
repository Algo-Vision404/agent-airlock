import { jcs, sha256 } from './canonical.js';
import type { Connector, UpstreamTool } from './connector.js';
import { tx, type Client, type Pool } from './db.js';
import { appendEvent } from './ledger.js';
import type { SecretProvider } from './secrets.js';

export type Risk = 'read' | 'reversible' | 'compensable' | 'irreversible';

export interface ToolRow {
  id: number;
  serverId: string;
  name: string;
  gatewayName: string;
  version: number;
  inputSchema: Record<string, unknown>;
  description: string;
  descriptionHash: Buffer;
  contractId: string;
  risk: Risk;
  category: string;
  status: 'active' | 'quarantined' | 'superseded' | 'rejected';
  identityFields: string[] | null;
  dedupeMode: 'effect' | 'unresolved' | null;
  reconciliationSpec: ReconciliationSpec | null;
  /** Role an approver must hold. A tool without one cannot be approved: approval_required then denies. */
  approvalRole: string | null;
  recoverySpec: Record<string, unknown> | null;
}

/** Declared per write tool at acceptance (ADR-0002, ADR-0005). */
export interface ReconciliationSpec {
  idempotency_support: 'by_key' | 'read_to_verify' | 'none';
  /** Proof kinds this connector can give for ailed. explicit_rejection: a tool error has no effect. */
  non_execution_proof: ('explicit_rejection' | 'key_lookup_after_horizon' | 'fenced')[];
  /** How long the downstream remembers an idempotency key. After that a same-key retry is a new request. */
  key_retention_seconds?: number;
  /** In-flight horizon: request timeout + downstream max processing + clock skew margin. */
  horizon_seconds?: number;
  /** The downstream reports a proven partial effect as a structured error ({partial: true, applied}). */
  reports_partial?: boolean;
}

export type Resolution =
  | { kind: 'active'; tool: ToolRow }
  | { kind: 'quarantined'; tool: ToolRow }
  | { kind: 'unknown' };

interface Row {
  id: number;
  server_id: string;
  name: string;
  gateway_name: string;
  version: number;
  input_schema: Record<string, unknown>;
  description: string;
  description_hash: Buffer;
  contract_id: string;
  risk: Risk;
  category: string;
  status: ToolRow['status'];
  identity_fields: string[] | null;
  dedupe_mode: 'effect' | 'unresolved' | null;
  reconciliation_spec: ReconciliationSpec | null;
  approval_role: string | null;
  recovery_spec: Record<string, unknown> | null;
}

const COLS = `id, server_id, name, gateway_name, version, input_schema, description, description_hash,
              contract_id, risk, category, status, identity_fields, dedupe_mode, reconciliation_spec, approval_role, recovery_spec`;

function toTool(r: Row): ToolRow {
  return {
    id: r.id,
    serverId: r.server_id,
    name: r.name,
    gatewayName: r.gateway_name,
    version: r.version,
    inputSchema: r.input_schema,
    description: r.description,
    descriptionHash: r.description_hash,
    contractId: r.contract_id,
    risk: r.risk,
    category: r.category,
    status: r.status,
    identityFields: r.identity_fields,
    dedupeMode: r.dedupe_mode,
    reconciliationSpec: r.reconciliation_spec,
    approvalRole: r.approval_role,
    recoverySpec: r.recovery_spec,
  };
}

/** A specific tool version, whatever its status (for reconciling or compensating actions taken with it). */
export async function getToolById(pool: Pool | Client, id: number): Promise<ToolRow | undefined> {
  const r = await pool.query<Row>(`SELECT ${COLS} FROM tool_definitions WHERE id = $1`, [id]);
  return r.rows[0] ? toTool(r.rows[0]) : undefined;
}

/** Hash over everything an upstream can change about how a tool looks or behaves to a caller. */
export function hashUpstreamDefinition(t: UpstreamTool): Buffer {
  return sha256(
    jcs({
      name: t.name,
      title: t.title ?? null,
      description: t.description ?? null,
      inputSchema: t.inputSchema ?? null,
      outputSchema: t.outputSchema ?? null,
      annotations: t.annotations ?? null,
      execution: t.execution ?? null,
    }),
  );
}

export class Registry {
  private lastSync = new Map<string, number>();

  constructor(
    private readonly pool: Pool,
    private readonly connector: Connector,
    private readonly secrets: SecretProvider,
    private readonly now: () => number = Date.now,
  ) {}

  /** Look up by the name the agent used. Only an active version is callable. */
  async resolve(gatewayName: string, c: Pool | Client = this.pool): Promise<Resolution> {
    const r = await c.query<Row>(
      `SELECT ${COLS} FROM tool_definitions
        WHERE gateway_name = $1 AND status IN ('active','quarantined')
        ORDER BY (status = 'active') DESC, version DESC LIMIT 1`,
      [gatewayName],
    );
    const row = r.rows[0];
    if (!row) return { kind: 'unknown' };
    const tool = toTool(row);
    return tool.status === 'active' ? { kind: 'active', tool } : { kind: 'quarantined', tool };
  }

  /** Active tools whose gateway name the grant allows. Convenience for tools/list, never relied on for enforcement. */
  async listFor(allowed: readonly string[]): Promise<ToolRow[]> {
    const r = await this.pool.query<Row>(
      `SELECT ${COLS} FROM tool_definitions
        WHERE status = 'active' AND gateway_name = ANY($1) ORDER BY gateway_name`,
      [allowed],
    );
    return r.rows.map(toTool);
  }

  /**
   * Re-read the upstream's tool list if our last check is older than maxAgeMs. Throws if the upstream
   * cannot be checked: the caller denies, because an unverifiable definition is not trusted.
   * Returns true if a check ran.
   */
  async ensureFresh(serverId: string, maxAgeMs: number, timeoutMs: number): Promise<boolean> {
    const last = this.lastSync.get(serverId);
    if (last !== undefined && this.now() - last <= maxAgeMs) return false;
    await this.syncServer(serverId, timeoutMs);
    return true;
  }

  async syncServer(serverId: string, timeoutMs: number): Promise<{ quarantined: string[] }> {
    const s = await this.pool.query<{ endpoint: string; credential_ref: string }>(
      'SELECT endpoint, credential_ref FROM tool_servers WHERE id = $1',
      [serverId],
    );
    const server = s.rows[0];
    if (!server?.endpoint) throw new Error('unknown server');
    const credential = await this.secrets.get(server.credential_ref);
    const upstream = await this.connector.listTools({ endpoint: server.endpoint, credential }, timeoutMs);
    const result = await quarantineDrift(this.pool, serverId, upstream);
    this.lastSync.set(serverId, this.now());
    return result;
  }
}

/**
 * Compare each registered tool with the upstream's current definition. A change quarantines the tool:
 * the active version stops being callable, and the new definition is stored as an unaccepted version
 * for a human to review. A tool the upstream stopped offering is quarantined too.
 */
export async function quarantineDrift(
  pool: Pool,
  serverId: string,
  upstream: UpstreamTool[],
): Promise<{ quarantined: string[] }> {
  const byName = new Map(upstream.map((t) => [t.name, t]));
  const quarantined: string[] = [];
  await tx(pool, async (c) => {
    // Lock the registered rows for this server so two syncs cannot double-record the same drift.
    const rows = await c.query<Row>(
      `SELECT ${COLS} FROM tool_definitions WHERE server_id = $1 AND status IN ('active','quarantined')
        ORDER BY name, version DESC`,
      [serverId],
    );
    const seen = new Set<string>();
    for (const r of rows.rows) {
      if (seen.has(r.name)) continue; // only the newest version of each name matters
      seen.add(r.name);
      const live = byName.get(r.name);
      const liveHash = live ? hashUpstreamDefinition(live) : undefined;
      if (r.status === 'active') {
        if (liveHash && liveHash.equals(r.description_hash)) continue;
        await c.query(`UPDATE tool_definitions SET status = 'quarantined' WHERE id = $1`, [r.id]);
        if (live && liveHash) {
          await insertQuarantinedVersion(c, r, live, liveHash);
        }
        await appendEvent(c, '_system', null, 'tool.quarantined', {
          server: serverId,
          tool: r.gateway_name,
          from_version: r.version,
          reason: live ? 'definition_changed' : 'missing_upstream',
          observed_definition: liveHash ? liveHash.toString('hex') : null,
        });
        quarantined.push(r.gateway_name);
      } else if (live && liveHash && !liveHash.equals(r.description_hash)) {
        // Already quarantined and the upstream changed again. Record the newer observation.
        await c.query(`UPDATE tool_definitions SET status = 'superseded' WHERE id = $1`, [r.id]);
        await insertQuarantinedVersion(c, r, live, liveHash);
        await appendEvent(c, '_system', null, 'tool.quarantined', {
          server: serverId,
          tool: r.gateway_name,
          from_version: r.version,
          reason: 'definition_changed_again',
          observed_definition: liveHash.toString('hex'),
        });
      }
    }
  });
  return { quarantined };
}

async function insertQuarantinedVersion(c: Client, base: Row, live: UpstreamTool, liveHash: Buffer): Promise<void> {
  const next = await c.query<{ v: number }>(
    'SELECT max(version) + 1 AS v FROM tool_definitions WHERE server_id = $1 AND name = $2',
    [base.server_id, base.name],
  );
  // The agent-facing contract (input_schema, contract_id) stays as accepted. Only the observed
  // upstream description and hash are recorded, for the human who reviews it.
  await c.query(
    `INSERT INTO tool_definitions
       (server_id, name, gateway_name, version, input_schema, description, description_hash, contract_id,
        risk, category, identity_fields, dedupe_mode, reconciliation_spec, recovery_spec, field_classes,
        resource_bindings, approval_role, status)
     SELECT server_id, name, gateway_name, $3, input_schema, $4, $5, contract_id,
            risk, category, identity_fields, dedupe_mode, reconciliation_spec, recovery_spec, field_classes,
            resource_bindings, approval_role, 'quarantined'
       FROM tool_definitions WHERE id = $1 AND server_id = $2`,
    [base.id, base.server_id, next.rows[0]?.v ?? base.version + 1, live.description ?? '', liveHash],
  );
}

// ------------------------------------------------------------------ human acceptance (owner role)

export interface RegisterToolSpec {
  serverId: string;
  name: string;
  gatewayName: string;
  inputSchema: Record<string, unknown>;
  description: string;
  upstreamHash: Buffer;
  contractId: string;
  risk: Risk;
  category: 'money' | 'email' | 'ticket' | 'other';
  acceptedBy: string;
  identityFields?: string[];
  dedupeMode?: 'effect' | 'unresolved';
  reconciliationSpec?: ReconciliationSpec;
  recoverySpec?: Record<string, unknown>;
  approvalRole?: string;
}

/** First registration of a tool. Performed by a human through the owner role, never by the runtime. */
export async function registerTool(ownerPool: Pool, s: RegisterToolSpec): Promise<number> {
  return tx(ownerPool, async (c) => {
    const r = await c.query<{ id: number }>(
      `INSERT INTO tool_definitions
         (server_id, name, gateway_name, version, input_schema, description, description_hash, contract_id,
          risk, category, identity_fields, dedupe_mode, reconciliation_spec, recovery_spec, approval_role, status,
          accepted_by, accepted_at)
       VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$15,'active',$14, now()) RETURNING id`,
      [
        s.serverId, s.name, s.gatewayName, s.inputSchema, s.description, s.upstreamHash, s.contractId,
        s.risk, s.category, s.identityFields ?? null, s.dedupeMode ?? null, s.reconciliationSpec ?? null,
        s.recoverySpec ?? null, s.acceptedBy, s.approvalRole ?? null,
      ],
    );
    await appendEvent(c, '_system', null, 'tool.accepted', {
      server: s.serverId,
      tool: s.gatewayName,
      version: 1,
      accepted_by: s.acceptedBy,
    });
    return r.rows[0]!.id;
  });
}

/** A human accepts a quarantined version. The previous versions of that tool become superseded. */
export async function acceptVersion(ownerPool: Pool, definitionId: number, acceptedBy: string): Promise<void> {
  await tx(ownerPool, async (c) => {
    const r = await c.query<Row>(`SELECT ${COLS} FROM tool_definitions WHERE id = $1 FOR UPDATE`, [definitionId]);
    const row = r.rows[0];
    if (!row) throw new Error('unknown definition');
    if (row.status !== 'quarantined') throw new Error('only a quarantined version can be accepted');
    const newest = await c.query<{ v: number }>(
      'SELECT max(version) AS v FROM tool_definitions WHERE server_id = $1 AND name = $2',
      [row.server_id, row.name],
    );
    if (newest.rows[0]?.v !== row.version) throw new Error('a newer version exists; review that one');
    await c.query(
      `UPDATE tool_definitions SET status = 'superseded'
        WHERE server_id = $1 AND name = $2 AND id <> $3 AND status IN ('active','quarantined')`,
      [row.server_id, row.name, row.id],
    );
    await c.query(
      `UPDATE tool_definitions SET status = 'active', accepted_by = $2, accepted_at = now() WHERE id = $1`,
      [row.id, acceptedBy],
    );
    await appendEvent(c, '_system', null, 'tool.accepted', {
      server: row.server_id,
      tool: row.gateway_name,
      version: row.version,
      accepted_by: acceptedBy,
    });
  });
}
