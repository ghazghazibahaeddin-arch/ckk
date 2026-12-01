import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  ReconciliationCollectionDiff,
  ReconciliationReport,
  SchemaMigrationRecord,
  SqlClient,
  SqlExecutor,
} from './types.ts';

export const EXTENDED_COLLECTION_KEYS = [
  'factHistory',
  'conflicts',
  'revalidations',
  'skills',
  'skillImpactReceipts',
  'incidents',
  'correctionPacks',
  'replayPacks',
  'delegations',
  'budgets',
  'mcpServers',
  'capabilityEvidenceReceipts',
  'killSwitches',
  'circuitBreakers',
  'alertWebhooks',
  'webhookDeliveries',
  'simulationRuns',
  'ciGateReports',
  'freshnessPolicies',
  'changeSources',
  'changeEvents',
  'failedChangeEvents',
  'semanticDiffs',
  'dependencyNodes',
  'dependencyEdges',
  'invalidationCascades',
  'toolIdentities',
  'toolDrifts',
  'permissionGrants',
  'mcpUpstreams',
  'mcpGatewayInvocations',
  'factObservations',
  'conflictPolicies',
  'conflictEvaluations',
  'revalidationPlans',
  'vaultSecrets',
  'secretLeases',
  'secretAccessLogs',
  'invocationContexts',
  'dataClassifications',
  'dataFlowPolicies',
  'dataFlowEvaluations',
  'egressPolicies',
  'egressReceipts',
  'behaviorBaselines',
  'behaviorDrifts',
  'safeReplayPacks',
  'sourceHealthProfiles',
  'connectorHarnessReports',
  'connectorSubmissions',
  'sanitizedScanReports',
  'prGuardianReports',
  'trustProfiles',
  'publisherClaims',
] as const;

export const GLOBAL_SHARED_COLLECTIONS = new Set<string>([
  'skills',
  'trustProfiles',
  'sourceHealthProfiles',
]);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type GenericCCKState = Record<string, any>;

function toIsoOrNull(val: unknown): string | null {
  if (val instanceof Date) return Number.isFinite(val.getTime()) ? val.toISOString() : null;
  if (typeof val !== 'string' || !val.trim()) return null;
  const parsed = Date.parse(val);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

function toIsoOrNow(val: unknown): string {
  return toIsoOrNull(val) || new Date().toISOString();
}

function parseJsonValue<T>(val: unknown, fallback: T): T {
  if (val === null || val === undefined) return fallback;
  return val as T;
}

function makeFactPk(tenantId: string, entityId: string, fieldName: string): string {
  return `${tenantId}::${entityId}::${fieldName}`;
}

function resolveCollectionRecordId(
  collection: string,
  item: Record<string, unknown>,
  index: number
): string {
  const idFields = [
    'id',
    'history_id',
    'conflict_id',
    'notice_id',
    'revalidation_id',
    'skill_id',
    'receipt_id',
    'incident_id',
    'pack_id',
    'replay_pack_id',
    'delegation_id',
    'budget_id',
    'server_id',
    'evidence_receipt_id',
    'switch_id',
    'breaker_id',
    'webhook_id',
    'delivery_id',
    'run_id',
    'simulation_id',
    'report_id',
    'policy_id',
    'source_id',
    'event_id',
    'diff_id',
    'node_id',
    'edge_id',
    'cascade_id',
    'tool_id',
    'finding_id',
    'grant_id',
    'upstream_id',
    'invocation_id',
    'observation_id',
    'evaluation_id',
    'plan_id',
    'secret_id',
    'lease_id',
    'audit_id',
    'context_id',
    'rule_id',
    'baseline_id',
    'drift_id',
    'submission_id',
    'scan_id',
    'profile_id',
    'claim_id',
    'challenge_id',
  ];
  for (const field of idFields) {
    const v = item[field];
    if (typeof v === 'string' && v.trim()) {
      return v.trim();
    }
  }
  const hash = crypto
    .createHash('sha256')
    .update(`${collection}:${index}:${JSON.stringify(item)}`)
    .digest('hex')
    .slice(0, 24);
  return `${collection}_${hash}`;
}

interface SnapshotKeySets {
  users: Set<string>;
  sessions: Set<string>;
  workspaces: Set<string>;
  projects: Set<string>;
  agents: Set<string>;
  apiKeys: Set<string>;
  facts: Set<string>;
  dependencies: Set<string>;
  policies: Set<string>;
  pendingApprovals: Set<string>;
  contracts: Set<string>;
  contractExecutions: Set<string>;
  mandates: Set<string>;
  subscriptions: Set<string>;
  checkoutAttempts: Set<string>;
  collectionRecords: Map<string, Set<string>>;
}

function emptyKeySets(): SnapshotKeySets {
  return {
    users: new Set(),
    sessions: new Set(),
    workspaces: new Set(),
    projects: new Set(),
    agents: new Set(),
    apiKeys: new Set(),
    facts: new Set(),
    dependencies: new Set(),
    policies: new Set(),
    pendingApprovals: new Set(),
    contracts: new Set(),
    contractExecutions: new Set(),
    mandates: new Set(),
    subscriptions: new Set(),
    checkoutAttempts: new Set(),
    collectionRecords: new Map(),
  };
}

export class PostgresStorageStore {
  public readonly executor: SqlExecutor;
  private migrationsDir: string;
  private writeChain: Promise<void> = Promise.resolve();
  private localRevision = 0;
  private knownKeys: SnapshotKeySets = emptyKeySets();
  private canUseRuntimeRole = false;

  constructor(executor: SqlExecutor, migrationsDir = path.resolve(process.cwd(), 'migrations')) {
    this.executor = executor;
    this.migrationsDir = migrationsDir;
  }

  public getLocalRevision(): number {
    return this.localRevision;
  }

  public async runMigrations(): Promise<SchemaMigrationRecord[]> {
    await this.executor.exec(`
      CREATE TABLE IF NOT EXISTS cck_schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const files = fs
      .readdirSync(this.migrationsDir)
      .filter((f) => /^\d+_.+\.sql$/.test(f))
      .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]));

    for (const file of files) {
      const version = Number(file.split('_')[0]);
      const fullPath = path.join(this.migrationsDir, file);
      const sql = fs.readFileSync(fullPath, 'utf-8');
      const checksum = crypto.createHash('sha256').update(sql).digest('hex');

      const existing = await this.executor.query<{ version: number; checksum: string; name: string }>(
        'SELECT version, checksum, name FROM cck_schema_migrations WHERE version = $1',
        [version]
      );

      if (existing.rows.length > 0) {
        if (existing.rows[0].checksum !== checksum) {
          throw new Error(
            `MIGRATION_CHECKSUM_MISMATCH: Migration ${version} (${file}) checksum differs from applied record.`
          );
        }
        continue;
      }

      await this.executor.transaction(async (tx) => {
        await tx.exec(sql);
        await tx.query(
          `INSERT INTO cck_schema_migrations (version, name, checksum)
           VALUES ($1, $2, $3)
           ON CONFLICT (version) DO NOTHING`,
          [version, file, checksum]
        );
      });
    }

    // Probe whether current connection permits SET LOCAL ROLE cck_app_runtime inside a transaction
    try {
      await this.executor.transaction(async (tx) => {
        await tx.exec('SET LOCAL ROLE cck_app_runtime');
      });
      this.canUseRuntimeRole = true;
    } catch {
      this.canUseRuntimeRole = false;
    }

    return this.getAppliedMigrations();
  }

  public async getAppliedMigrations(): Promise<SchemaMigrationRecord[]> {
    const res = await this.executor.query<SchemaMigrationRecord>(
      'SELECT version, name, checksum, applied_at::text AS applied_at FROM cck_schema_migrations ORDER BY version ASC'
    );
    return res.rows;
  }

  public async getCurrentSchemaVersion(): Promise<number> {
    const res = await this.executor.query<{ max_ver: number | null }>(
      'SELECT COALESCE(MAX(version), 0)::integer AS max_ver FROM cck_schema_migrations'
    );
    return Number(res.rows[0]?.max_ver || 0);
  }

  /**
   * Executes a callback inside a transaction with PostgreSQL RLS active (`app.tenant_id` set transaction-locally,
   * compatible with Supavisor transaction pooling and direct PostgreSQL connections).
   */
  public async withTenantRls<T>(tenantId: string, fn: (tx: SqlClient) => Promise<T>): Promise<T> {
    if (!tenantId || typeof tenantId !== 'string') {
      throw new Error('TENANT_CONTEXT_REQUIRED: Cannot open tenant RLS transaction without tenantId.');
    }
    return this.executor.transaction(async (tx) => {
      if (this.canUseRuntimeRole) {
        await tx.exec('SET LOCAL ROLE cck_app_runtime');
      }
      await tx.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      return fn(tx);
    });
  }

  /**
   * Executes a pre-authentication or webhook lookup inside a tightly bounded transaction-local lookup context.
   */
  public async withAuthLookupRls<T>(
    contextFlag: 'auth_lookup' | 'webhook_lookup' | 'receipt_share_lookup',
    fn: (tx: SqlClient) => Promise<T>
  ): Promise<T> {
    return this.executor.transaction(async (tx) => {
      if (this.canUseRuntimeRole) {
        await tx.exec('SET LOCAL ROLE cck_app_runtime');
      }
      await tx.query(`SELECT set_config($1, 'on', true)`, [`app.${contextFlag}`]);
      return fn(tx);
    });
  }

  // First-class RLS-enforced repository queries (used directly by endpoints & security tests)
  public async listProjectsForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at FROM cck_projects ORDER BY created_at DESC'
      );
      return res.rows;
    });
  }

  public async createProjectRls(tenantId: string, proj: Record<string, unknown>): Promise<void> {
    await this.withTenantRls(tenantId, async (tx) => {
      await tx.query(
        `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::timestamptz)
         ON CONFLICT (project_id) DO UPDATE SET
           name = EXCLUDED.name,
           description = EXCLUDED.description,
           connectors = EXCLUDED.connectors,
           rate_limit_per_minute = EXCLUDED.rate_limit_per_minute,
           active_agents = EXCLUDED.active_agents`,
        [
          proj.project_id,
          proj.name,
          tenantId,
          proj.description || '',
          JSON.stringify(proj.connectors || ['in_memory_sandbox']),
          Number(proj.rate_limit_per_minute || 1000),
          Number(proj.active_agents ?? 1),
          toIsoOrNow(proj.created_at),
        ]
      );
    });
  }

  public async getApiKeyByHashRls(keyHash: string): Promise<Record<string, unknown> | null> {
    return this.withAuthLookupRls('auth_lookup', async (tx) => {
      const res = await tx.query(
        'SELECT key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at, is_active FROM cck_api_keys WHERE key_hash = $1 LIMIT 1',
        [keyHash]
      );
      return res.rows[0] || null;
    });
  }

  public async listFactsForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT entity_id, field_name, value, source, observed_at, version, state, evidence_id, ttl_seconds, field_fingerprint, tenant_id, risk_class, expires_at, change_timestamps, stability_score FROM cck_facts ORDER BY observed_at DESC'
      );
      return res.rows;
    });
  }

  public async listPoliciesForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level, is_active, is_custom, created_at FROM cck_policies ORDER BY created_at DESC NULLS LAST'
      );
      return res.rows;
    });
  }

  public async listAuditLedgerRls(tenantId: string, limit = 50): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo FROM cck_audit_ledger ORDER BY seq DESC LIMIT $1',
        [limit]
      );
      return res.rows;
    });
  }

  public async appendAuditLedgerRls(tenantId: string, record: Record<string, unknown>): Promise<void> {
    await this.withTenantRls(tenantId, async (tx) => {
      await tx.query(
        `INSERT INTO cck_audit_ledger (audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::timestamptz, $10)
         ON CONFLICT (audit_id) DO NOTHING`,
        [
          record.audit_id,
          record.action_id,
          record.agent_id,
          tenantId,
          record.action_hash,
          record.previous_hash,
          JSON.stringify(record.verdict || {}),
          record.execution_status || 'EVALUATED',
          toIsoOrNow(record.recorded_at),
          Boolean(record.is_demo),
        ]
      );
    });
  }

  public async getSubscriptionForTenantRls(tenantId: string): Promise<Record<string, unknown> | null> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT * FROM cck_subscriptions WHERE tenant_id = $1 LIMIT 1',
        [tenantId]
      );
      return res.rows[0] || null;
    });
  }

  public async hydrateState(
    cleanSeedFactory: () => GenericCCKState,
    targetState?: GenericCCKState
  ): Promise<GenericCCKState> {
    await this.runMigrations();

    const seedCheck = await this.executor.query<{ state_value: unknown }>(
      "SELECT state_value FROM cck_system_state WHERE state_key = 'seed_initialized'"
    );
    const seedInitialized = parseJsonValue<boolean>(seedCheck.rows[0]?.state_value, false);

    if (!seedInitialized) {
      const existingPolicies = await this.executor.query<{ cnt: number }>(
        'SELECT COUNT(*)::integer AS cnt FROM cck_policies'
      );
      if (Number(existingPolicies.rows[0]?.cnt || 0) === 0) {
        const clean = cleanSeedFactory();
        await this.importDatabaseSnapshot(clean, { markSeedInitialized: true });
      } else {
        await this.executor.query(
          `INSERT INTO cck_system_state (state_key, state_value) VALUES ('seed_initialized', 'true'::jsonb)
           ON CONFLICT (state_key) DO UPDATE SET state_value = 'true'::jsonb, updated_at = NOW()`
        );
      }
    }

    const loaded = await this.loadFullStateFromDb(cleanSeedFactory);
    if (targetState) {
      for (const key of Object.keys(loaded)) {
        if (Array.isArray(loaded[key]) && Array.isArray(targetState[key])) {
          targetState[key].splice(0, targetState[key].length, ...loaded[key]);
        } else {
          targetState[key] = loaded[key];
        }
      }
      return targetState;
    }
    return loaded;
  }

  private async loadFullStateFromDb(cleanSeedFactory: () => GenericCCKState): Promise<GenericCCKState> {
    const base = cleanSeedFactory();
    const state: GenericCCKState = {};
    for (const k of Object.keys(base)) {
      state[k] = Array.isArray(base[k]) ? [] : base[k];
    }

    const newKeys = emptyKeySets();

    const {
      sysRows,
      usersRows,
      sessionsRows,
      workspacesRows,
      projectsRows,
      agentsRows,
      apiKeysRows,
      factsRows,
      evidenceRows,
      depRows,
      policyRows,
      approvalRows,
      auditRows,
      receiptRows,
      contractRows,
      execRows,
      mandateRows,
      subRows,
      billHistRows,
      webhookRows,
      checkoutRows,
      collRows,
    } = await this.executor.transaction(async (tx) => {
      const sysRows = await tx.query<{ state_key: string; state_value: unknown }>(
        'SELECT state_key, state_value FROM cck_system_state'
      );
      const usersRows = await tx.query('SELECT * FROM cck_users ORDER BY created_at DESC');
      const sessionsRows = await tx.query('SELECT * FROM cck_sessions ORDER BY created_at DESC');
      const workspacesRows = await tx.query('SELECT * FROM cck_workspaces ORDER BY created_at DESC');
      const projectsRows = await tx.query('SELECT * FROM cck_projects ORDER BY created_at DESC');
      const agentsRows = await tx.query('SELECT * FROM cck_agents ORDER BY created_at DESC');
      const apiKeysRows = await tx.query('SELECT * FROM cck_api_keys ORDER BY created_at DESC');
      const factsRows = await tx.query('SELECT * FROM cck_facts ORDER BY observed_at DESC');
      const evidenceRows = await tx.query('SELECT * FROM cck_evidence ORDER BY observed_at DESC');
      const depRows = await tx.query('SELECT * FROM cck_dependencies ORDER BY created_at DESC');
      const policyRows = await tx.query('SELECT * FROM cck_policies ORDER BY created_at DESC NULLS LAST');
      const approvalRows = await tx.query('SELECT * FROM cck_pending_approvals ORDER BY created_at DESC');
      const auditRows = await tx.query('SELECT * FROM cck_audit_ledger ORDER BY seq DESC');
      const receiptRows = await tx.query('SELECT * FROM cck_receipts ORDER BY seq DESC');
      const contractRows = await tx.query('SELECT * FROM cck_contracts ORDER BY created_at DESC');
      const execRows = await tx.query('SELECT * FROM cck_contract_executions ORDER BY created_at DESC');
      const mandateRows = await tx.query('SELECT * FROM cck_mandates ORDER BY created_at DESC');
      const subRows = await tx.query('SELECT * FROM cck_subscriptions ORDER BY updated_at DESC');
      const billHistRows = await tx.query('SELECT * FROM cck_billing_history ORDER BY processed_at DESC');
      const webhookRows = await tx.query('SELECT * FROM cck_processed_webhooks ORDER BY processed_at DESC');
      const checkoutRows = await tx.query('SELECT * FROM cck_checkout_attempts ORDER BY created_at DESC');
      const collRows = await tx.query<{ collection_name: string; record_id: string; payload: unknown }>(
        'SELECT collection_name, record_id, payload FROM cck_collection_records ORDER BY collection_name ASC, sort_order ASC'
      );
      return {
        sysRows,
        usersRows,
        sessionsRows,
        workspacesRows,
        projectsRows,
        agentsRows,
        apiKeysRows,
        factsRows,
        evidenceRows,
        depRows,
        policyRows,
        approvalRows,
        auditRows,
        receiptRows,
        contractRows,
        execRows,
        mandateRows,
        subRows,
        billHistRows,
        webhookRows,
        checkoutRows,
        collRows,
      };
    });

    for (const s of sysRows.rows) {
      if (s.state_key === 'last_chain_hash') {
        state.lastChainHash = parseJsonValue<string>(s.state_value, '0'.repeat(64));
      } else if (s.state_key === 'adoption_analytics') {
        state.adoptionAnalytics = parseJsonValue(s.state_value, base.adoptionAnalytics);
      } else if (s.state_key === 'state_revision') {
        this.localRevision = Number(parseJsonValue<number>(s.state_value, 0)) || 0;
      }
    }

    state.users = usersRows.rows.map((r) => {
      newKeys.users.add(String(r.user_id));
      return {
        user_id: r.user_id,
        username: r.username,
        ...(r.email ? { email: r.email } : {}),
        display_name: r.display_name,
        password_hash: r.password_hash,
        role: r.role,
        tenant_id: r.tenant_id,
        auth_provider: r.auth_provider,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.sessions = sessionsRows.rows.map((r) => {
      newKeys.sessions.add(String(r.session_id));
      return {
        session_id: r.session_id,
        token_hash: r.token_hash,
        user_id: r.user_id,
        username: r.username,
        display_name: r.display_name,
        role: r.role,
        tenant_id: r.tenant_id,
        auth_provider: r.auth_provider,
        created_at: toIsoOrNow(r.created_at),
        expires_at: toIsoOrNow(r.expires_at),
        revoked: Boolean(r.revoked),
      };
    });

    state.workspaces = workspacesRows.rows.map((r) => {
      newKeys.workspaces.add(String(r.workspace_id));
      return {
        workspace_id: r.workspace_id,
        name: r.name,
        owner_uid: r.owner_uid,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.projects = projectsRows.rows.map((r) => {
      newKeys.projects.add(String(r.project_id));
      return {
        project_id: r.project_id,
        name: r.name,
        tenant_id: r.tenant_id,
        description: r.description || '',
        connectors: parseJsonValue(r.connectors, ['in_memory_sandbox']),
        rate_limit_per_minute: Number(r.rate_limit_per_minute || 1000),
        active_agents: Number(r.active_agents ?? 1),
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.agents = agentsRows.rows.map((r) => {
      newKeys.agents.add(String(r.agent_id));
      return {
        agent_id: r.agent_id,
        project_id: r.project_id,
        tenant_id: r.tenant_id,
        name: r.name,
        framework: r.framework,
        target_capability: r.target_capability,
        target_resource: r.target_resource,
        guardrail_mode: r.guardrail_mode,
        freshness_ttl_seconds: Number(r.freshness_ttl_seconds || 300),
        webhook_url: r.webhook_url || '',
        created_at: toIsoOrNow(r.created_at),
        ...(r.last_seen_at ? { last_seen_at: toIsoOrNow(r.last_seen_at) } : {}),
        ...(r.last_evaluated_at ? { last_evaluated_at: toIsoOrNow(r.last_evaluated_at) } : {}),
        total_evaluations: Number(r.total_evaluations || 0),
        blocked_evaluations: Number(r.blocked_evaluations || 0),
        status: r.status,
        ...(r.key_id ? { key_id: r.key_id } : {}),
      };
    });

    state.apiKeys = apiKeysRows.rows.map((r) => {
      newKeys.apiKeys.add(String(r.key_id));
      const parsedScopes = parseJsonValue<unknown>(r.scopes, ['*']);
      return {
        key_id: r.key_id,
        project_id: r.project_id,
        name: r.name,
        key_prefix: r.key_prefix,
        key_hash: r.key_hash,
        created_at: toIsoOrNow(r.created_at),
        is_active: Boolean(r.is_active),
        scopes: Array.isArray(parsedScopes) && parsedScopes.length > 0 ? parsedScopes.map(String) : ['*'],
        ...(r.last_used_at ? { last_used_at: toIsoOrNow(r.last_used_at) } : {}),
        ...(r.rotated_from_key_id ? { rotated_from_key_id: String(r.rotated_from_key_id) } : {}),
        ...(r.revoked_at ? { revoked_at: toIsoOrNow(r.revoked_at) } : {}),
      };
    });

    state.facts = factsRows.rows.map((r) => {
      newKeys.facts.add(String(r.fact_pk));
      return {
        entity_id: r.entity_id,
        field_name: r.field_name,
        value: parseJsonValue(r.value, null),
        source: r.source,
        observed_at: toIsoOrNow(r.observed_at),
        version: Number(r.version || 1),
        state: r.state,
        ...(r.evidence_id ? { evidence_id: r.evidence_id } : {}),
        ttl_seconds: Number(r.ttl_seconds || 300),
        field_fingerprint: r.field_fingerprint,
        tenant_id: r.tenant_id,
        ...(r.risk_class ? { risk_class: r.risk_class } : {}),
        ...(r.expires_at ? { expires_at: toIsoOrNow(r.expires_at) } : {}),
        change_timestamps: parseJsonValue(r.change_timestamps, []),
        ...(r.stability_score !== null && r.stability_score !== undefined
          ? { stability_score: Number(r.stability_score) }
          : {}),
      };
    });

    state.evidenceList = evidenceRows.rows.map((r) => ({
      evidence_id: r.evidence_id,
      tenant_id: r.tenant_id,
      entity_id: r.entity_id,
      field_name: r.field_name,
      raw_payload: parseJsonValue(r.raw_payload, {}),
      source: r.source,
      observed_at: toIsoOrNow(r.observed_at),
      payload_hash: r.payload_hash,
      metadata: parseJsonValue(r.metadata, {}),
    }));

    state.dependencies = depRows.rows.map((r) => {
      newKeys.dependencies.add(String(r.dep_id));
      return {
        dep_id: r.dep_id,
        tenant_id: r.tenant_id,
        project_id: r.project_id,
        action_capability: r.action_capability,
        required_fact_entity: r.required_fact_entity,
        required_fact_field: r.required_fact_field,
        max_age_seconds: Number(r.max_age_seconds || 300),
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.policies = policyRows.rows.map((r) => {
      newKeys.policies.add(String(r.rule_id));
      return {
        rule_id: r.rule_id,
        ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
        name: r.name,
        description: r.description,
        capability_pattern: r.capability_pattern,
        target_pattern: r.target_pattern,
        action_effect: r.action_effect,
        ...(r.rollout_mode ? { rollout_mode: r.rollout_mode } : {}),
        ...(r.max_amount_usd !== null && r.max_amount_usd !== undefined
          ? { max_amount_usd: Number(r.max_amount_usd) }
          : {}),
        ...(r.blocked_keywords ? { blocked_keywords: parseJsonValue(r.blocked_keywords, []) } : {}),
        risk_level: r.risk_level,
        is_active: Boolean(r.is_active),
        ...(r.is_custom !== null && r.is_custom !== undefined ? { is_custom: Boolean(r.is_custom) } : {}),
        ...(r.created_at ? { created_at: toIsoOrNow(r.created_at) } : {}),
      };
    });

    state.pendingApprovals = approvalRows.rows.map((r) => {
      newKeys.pendingApprovals.add(String(r.approval_id));
      return {
        approval_id: r.approval_id,
        tenant_id: r.tenant_id,
        action_id: r.action_id,
        agent_id: r.agent_id,
        capability: r.capability,
        target: r.target,
        command: r.command,
        reason: r.reason,
        status: r.status,
        created_at: toIsoOrNow(r.created_at),
        ...(r.reviewer ? { reviewer: r.reviewer } : {}),
      };
    });

    state.auditLedger = auditRows.rows.map((r) => ({
      audit_id: r.audit_id,
      action_id: r.action_id,
      agent_id: r.agent_id,
      ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
      action_hash: r.action_hash,
      previous_hash: r.previous_hash,
      verdict: parseJsonValue(r.verdict, {}),
      execution_status: r.execution_status,
      recorded_at: toIsoOrNow(r.recorded_at),
      is_demo: Boolean(r.is_demo),
    }));

    state.receipts = receiptRows.rows.map((r) => ({
      receipt_id: r.receipt_id,
      action_id: r.action_id,
      ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
      timestamp: toIsoOrNow(r.timestamp),
      status: r.status,
      action: parseJsonValue(r.action, {}),
      agent_id: r.agent_id,
      entity_id: r.entity_id,
      relevant_facts: parseJsonValue(r.relevant_facts, []),
      evidence: parseJsonValue(r.evidence, []),
      dependency: parseJsonValue(r.dependency, {}),
      matched_policies: parseJsonValue(r.matched_policies, []),
      verdict: parseJsonValue(r.verdict, {}),
      audit_ref: parseJsonValue(r.audit_ref, {}),
      redacted: Boolean(r.redacted),
      shareable_token: r.shareable_token ? String(r.shareable_token) : '***REDACTED***',
      is_demo: Boolean(r.is_demo),
      ...(r.proof ? { proof: parseJsonValue(r.proof, undefined) } : {}),
    }));

    state.contracts = contractRows.rows.map((r) => {
      newKeys.contracts.add(String(r.contract_id));
      return {
        contract_id: r.contract_id,
        tenant_id: r.tenant_id,
        agent_id: r.agent_id,
        name: r.name,
        description: r.description,
        action_capability: r.action_capability,
        target_resource: r.target_resource,
        permitted_scope: parseJsonValue(r.permitted_scope, []),
        required_evidence_fields: parseJsonValue(r.required_evidence_fields, []),
        applicable_invariants: parseJsonValue(r.applicable_invariants, []),
        expires_at: toIsoOrNow(r.expires_at),
        auth_limit: parseJsonValue(r.auth_limit, {}),
        compensation_supported: Boolean(r.compensation_supported),
        ...(r.compensation_capability ? { compensation_capability: r.compensation_capability } : {}),
        status: r.status,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.contractExecutions = execRows.rows.map((r) => {
      newKeys.contractExecutions.add(String(r.execution_id));
      return {
        execution_id: r.execution_id,
        contract_id: r.contract_id,
        idempotency_key: r.idempotency_key,
        agent_id: r.agent_id,
        capability: r.capability,
        target: r.target,
        target_resource: r.target_resource,
        command: r.command,
        parameters: parseJsonValue(r.parameters, {}),
        state: r.state,
        external_status_verified: Boolean(r.external_status_verified),
        ...(r.external_check_status ? { external_check_status: r.external_check_status } : {}),
        compensation_supported: Boolean(r.compensation_supported),
        ...(r.result_evidence ? { result_evidence: parseJsonValue(r.result_evidence, undefined) } : {}),
        created_at: toIsoOrNow(r.created_at),
        updated_at: toIsoOrNow(r.updated_at),
      };
    });

    state.mandates = mandateRows.rows.map((r) => {
      newKeys.mandates.add(String(r.mandate_id));
      return {
        mandate_id: r.mandate_id,
        tenant_id: r.tenant_id,
        agent_id: r.agent_id,
        name: r.name,
        principal: parseJsonValue(r.principal, {}),
        allowed_actions: parseJsonValue(r.allowed_actions, []),
        allowed_resources: parseJsonValue(r.allowed_resources, []),
        spending_limits: parseJsonValue(r.spending_limits, {}),
        merchant_restrictions: parseJsonValue(r.merchant_restrictions, {}),
        destination_restrictions: parseJsonValue(r.destination_restrictions, {}),
        time_limit: parseJsonValue(r.time_limit, {}),
        status: r.status,
        signature: r.signature,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.subscriptions = subRows.rows.map((r) => {
      newKeys.subscriptions.add(String(r.subscription_id));
      return {
        subscription_id: r.subscription_id,
        tenant_id: r.tenant_id,
        user_id: r.user_id,
        plan_key: r.plan_key,
        plan_tier: r.plan_tier,
        billing_cycle: r.billing_cycle,
        status: r.status,
        ...(r.whop_membership_id ? { whop_membership_id: r.whop_membership_id } : {}),
        ...(r.whop_payment_id ? { whop_payment_id: r.whop_payment_id } : {}),
        ...(r.whop_plan_id ? { whop_plan_id: r.whop_plan_id } : {}),
        ...(r.whop_checkout_id ? { whop_checkout_id: r.whop_checkout_id } : {}),
        manage_url: r.manage_url ?? null,
        current_period_start: toIsoOrNull(r.current_period_start),
        current_period_end: toIsoOrNull(r.current_period_end),
        cancel_at_period_end: Boolean(r.cancel_at_period_end),
        last_event_timestamp_ms: Number(r.last_event_timestamp_ms || 0),
        ...(r.last_event_id ? { last_event_id: r.last_event_id } : {}),
        created_at: toIsoOrNow(r.created_at),
        updated_at: toIsoOrNow(r.updated_at),
      };
    });

    state.billingHistory = billHistRows.rows.map((r) => ({
      history_id: r.history_id,
      event_id: r.event_id,
      ...(r.webhook_id ? { webhook_id: r.webhook_id } : {}),
      event_type: r.event_type,
      tenant_id: r.tenant_id,
      ...(r.user_id ? { user_id: r.user_id } : {}),
      ...(r.plan_id ? { plan_id: r.plan_id } : {}),
      plan_tier: r.plan_tier,
      billing_cycle: r.billing_cycle,
      ...(r.amount_usd !== null && r.amount_usd !== undefined ? { amount_usd: Number(r.amount_usd) } : {}),
      currency: r.currency,
      status: r.status,
      ...(r.membership_id ? { membership_id: r.membership_id } : {}),
      ...(r.payment_id ? { payment_id: r.payment_id } : {}),
      ...(r.checkout_id ? { checkout_id: r.checkout_id } : {}),
      occurred_at: toIsoOrNow(r.occurred_at),
      processed_at: toIsoOrNow(r.processed_at),
      summary: r.summary,
    }));

    state.processedWebhooks = webhookRows.rows.map((r) => ({
      dedup_key: r.dedup_key,
      webhook_id: r.webhook_id,
      event_id: r.event_id,
      event_type: r.event_type,
      ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
      occurred_at_ms: Number(r.occurred_at_ms || 0),
      processed_at: toIsoOrNow(r.processed_at),
      outcome: r.outcome,
    }));

    state.checkoutAttempts = checkoutRows.rows.map((r) => {
      newKeys.checkoutAttempts.add(String(r.checkout_id));
      return {
        checkout_id: r.checkout_id,
        tenant_id: r.tenant_id,
        user_id: r.user_id,
        plan_key: r.plan_key,
        whop_plan_id: r.whop_plan_id,
        purchase_url: r.purchase_url,
        status: r.status,
        sandbox: Boolean(r.sandbox),
        created_at: toIsoOrNow(r.created_at),
        ...(r.completed_at ? { completed_at: toIsoOrNow(r.completed_at) } : {}),
      };
    });

    for (const row of collRows.rows) {
      if (!Array.isArray(state[row.collection_name])) {
        state[row.collection_name] = [];
      }
      state[row.collection_name].push(parseJsonValue(row.payload, {}));
      if (!newKeys.collectionRecords.has(row.collection_name)) {
        newKeys.collectionRecords.set(row.collection_name, new Set());
      }
      newKeys.collectionRecords.get(row.collection_name)!.add(row.record_id);
    }

    this.knownKeys = newKeys;
    return state;
  }

  public async syncIfRemoteChanged(
    targetState: GenericCCKState,
    cleanSeedFactory: () => GenericCCKState
  ): Promise<boolean> {
    await this.flush();
    const res = await this.executor.query<{ state_value: unknown }>(
      "SELECT state_value FROM cck_system_state WHERE state_key = 'state_revision'"
    );
    const remoteRev = Number(parseJsonValue<number>(res.rows[0]?.state_value, 0)) || 0;
    if (remoteRev > this.localRevision) {
      await this.hydrateState(cleanSeedFactory, targetState);
      return true;
    }
    return false;
  }

  public enqueuePersist(state: GenericCCKState): Promise<void> {
    const task = this.writeChain.then(() => this.persistSnapshotInternal(state, { trackDeletions: true }));
    this.writeChain = task.catch((err) => {
      console.error('[CCK Postgres Persistence] Write transaction failed:', err);
    });
    return task;
  }

  public async flush(): Promise<void> {
    await this.writeChain;
  }

  public async importDatabaseSnapshot(
    snapshot: GenericCCKState,
    options: { markSeedInitialized?: boolean } = {}
  ): Promise<void> {
    const task = this.writeChain.then(() =>
      this.persistSnapshotInternal(snapshot, {
        trackDeletions: false,
        markSeedInitialized: options.markSeedInitialized,
      })
    );
    this.writeChain = task.catch((err) => {
      console.error('[CCK Postgres Import] Import transaction failed:', err);
    });
    await task;
  }

  private async persistSnapshotInternal(
    state: GenericCCKState,
    options: { trackDeletions: boolean; markSeedInitialized?: boolean }
  ): Promise<void> {
    const prevKeys = this.knownKeys;
    const nextKeys = emptyKeySets();
    const projectTenantMap = new Map<string, string>();
    for (const p of (state.projects || []) as Array<Record<string, unknown>>) {
      if (typeof p.project_id === 'string' && typeof p.tenant_id === 'string') {
        projectTenantMap.set(p.project_id, p.tenant_id);
      }
    }
    const contractTenantMap = new Map<string, string>();
    for (const c of (state.contracts || []) as Array<Record<string, unknown>>) {
      if (typeof c.contract_id === 'string' && typeof c.tenant_id === 'string') {
        contractTenantMap.set(c.contract_id, c.tenant_id);
      }
    }

    await this.executor.transaction(async (tx) => {
      // 1. Users
      const currentUsers = (state.users || []) as Array<Record<string, unknown>>;
      for (const u of currentUsers) {
        const uid = String(u.user_id);
        nextKeys.users.add(uid);
        await tx.query(
          `INSERT INTO cck_users (user_id, username, email, display_name, password_hash, role, tenant_id, auth_provider, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz)
           ON CONFLICT (user_id) DO UPDATE SET
             username = EXCLUDED.username,
             email = EXCLUDED.email,
             display_name = EXCLUDED.display_name,
             password_hash = EXCLUDED.password_hash,
             role = EXCLUDED.role,
             tenant_id = EXCLUDED.tenant_id,
             auth_provider = EXCLUDED.auth_provider`,
          [
            uid,
            String(u.username),
            u.email ? String(u.email) : null,
            String(u.display_name || u.username),
            String(u.password_hash || ''),
            String(u.role || 'supervisor'),
            String(u.tenant_id),
            String(u.auth_provider || 'password'),
            toIsoOrNow(u.created_at),
          ]
        );
      }

      // 2. Sessions
      const currentSessions = (state.sessions || []) as Array<Record<string, unknown>>;
      for (const s of currentSessions) {
        const sid = String(s.session_id);
        nextKeys.sessions.add(sid);
        await tx.query(
          `INSERT INTO cck_sessions (session_id, token_hash, user_id, username, display_name, role, tenant_id, auth_provider, created_at, expires_at, revoked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10::timestamptz, $11)
           ON CONFLICT (session_id) DO UPDATE SET
             revoked = EXCLUDED.revoked,
             expires_at = EXCLUDED.expires_at,
             role = EXCLUDED.role`,
          [
            sid,
            String(s.token_hash),
            String(s.user_id),
            String(s.username),
            String(s.display_name || s.username),
            String(s.role || 'supervisor'),
            String(s.tenant_id),
            String(s.auth_provider || 'password'),
            toIsoOrNow(s.created_at),
            toIsoOrNow(s.expires_at),
            Boolean(s.revoked),
          ]
        );
      }

      // 3. Workspaces
      for (const w of (state.workspaces || []) as Array<Record<string, unknown>>) {
        const wid = String(w.workspace_id);
        nextKeys.workspaces.add(wid);
        const wTenant = String(w.tenant_id || `tenant_${w.owner_uid || wid}`);
        await tx.query(
          `INSERT INTO cck_workspaces (workspace_id, name, owner_uid, tenant_id, created_at)
           VALUES ($1, $2, $3, $4, $5::timestamptz)
           ON CONFLICT (workspace_id) DO UPDATE SET name = EXCLUDED.name`,
          [wid, String(w.name || 'Workspace'), String(w.owner_uid || ''), wTenant, toIsoOrNow(w.created_at)]
        );
      }

      // 4. Projects
      for (const p of (state.projects || []) as Array<Record<string, unknown>>) {
        const pid = String(p.project_id);
        nextKeys.projects.add(pid);
        await tx.query(
          `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::timestamptz)
           ON CONFLICT (project_id) DO UPDATE SET
             name = EXCLUDED.name,
             description = EXCLUDED.description,
             connectors = EXCLUDED.connectors,
             rate_limit_per_minute = EXCLUDED.rate_limit_per_minute,
             active_agents = EXCLUDED.active_agents`,
          [
            pid,
            String(p.name || 'Project'),
            String(p.tenant_id),
            String(p.description || ''),
            JSON.stringify(p.connectors || ['in_memory_sandbox']),
            Number(p.rate_limit_per_minute || 1000),
            Number(p.active_agents ?? 1),
            toIsoOrNow(p.created_at),
          ]
        );
      }

      // 5. Agents (ensure FK target project exists if custom synthetic project_id is supplied)
      for (const a of (state.agents || []) as Array<Record<string, unknown>>) {
        const aid = String(a.agent_id);
        const pid = String(a.project_id);
        const tid = String(a.tenant_id);
        nextKeys.agents.add(aid);
        if (!nextKeys.projects.has(pid) && !projectTenantMap.has(pid)) {
          await tx.query(
            `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::timestamptz)
             ON CONFLICT (project_id) DO NOTHING`,
            [pid, `Project ${pid}`, tid, 'Auto-provisioned parent project', '["in_memory_sandbox"]', 1000, 1, toIsoOrNow(a.created_at)]
          );
          projectTenantMap.set(pid, tid);
          nextKeys.projects.add(pid);
        }
        await tx.query(
          `INSERT INTO cck_agents (agent_id, project_id, tenant_id, name, framework, target_capability, target_resource, guardrail_mode, freshness_ttl_seconds, webhook_url, created_at, last_seen_at, last_evaluated_at, total_evaluations, blocked_evaluations, status, key_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::timestamptz, $12::timestamptz, $13::timestamptz, $14, $15, $16, $17)
           ON CONFLICT (agent_id) DO UPDATE SET
             name = EXCLUDED.name,
             framework = EXCLUDED.framework,
             target_capability = EXCLUDED.target_capability,
             target_resource = EXCLUDED.target_resource,
             guardrail_mode = EXCLUDED.guardrail_mode,
             freshness_ttl_seconds = EXCLUDED.freshness_ttl_seconds,
             webhook_url = EXCLUDED.webhook_url,
             last_seen_at = EXCLUDED.last_seen_at,
             last_evaluated_at = EXCLUDED.last_evaluated_at,
             total_evaluations = EXCLUDED.total_evaluations,
             blocked_evaluations = EXCLUDED.blocked_evaluations,
             status = EXCLUDED.status,
             key_id = EXCLUDED.key_id`,
          [
            aid,
            pid,
            tid,
            String(a.name || 'Agent'),
            String(a.framework || 'custom_http'),
            String(a.target_capability || '*'),
            String(a.target_resource || '*'),
            String(a.guardrail_mode || 'ENFORCE_AND_BLOCK'),
            Number(a.freshness_ttl_seconds || 300),
            String(a.webhook_url || ''),
            toIsoOrNow(a.created_at),
            toIsoOrNull(a.last_seen_at),
            toIsoOrNull(a.last_evaluated_at),
            Number(a.total_evaluations || 0),
            Number(a.blocked_evaluations || 0),
            String(a.status || 'DISCONNECTED'),
            a.key_id ? String(a.key_id) : null,
          ]
        );
      }

      // 6. API Keys (hashed SHA-256)
      for (const k of (state.apiKeys || []) as Array<Record<string, unknown>>) {
        const kid = String(k.key_id);
        const pid = String(k.project_id);
        const keyTenant = String(k.tenant_id || projectTenantMap.get(pid) || 'tenant_default');
        nextKeys.apiKeys.add(kid);
        if (!nextKeys.projects.has(pid) && !projectTenantMap.has(pid)) {
          await tx.query(
            `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::timestamptz)
             ON CONFLICT (project_id) DO NOTHING`,
            [pid, `Project ${pid}`, keyTenant, 'Auto-provisioned parent project', '["in_memory_sandbox"]', 1000, 1, toIsoOrNow(k.created_at)]
          );
          projectTenantMap.set(pid, keyTenant);
          nextKeys.projects.add(pid);
        }
        const keyScopes = Array.isArray(k.scopes) && k.scopes.length > 0 ? k.scopes : ['*'];
        await tx.query(
          `INSERT INTO cck_api_keys (key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at, is_active, scopes, last_used_at, rotated_from_key_id, revoked_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8, $9::jsonb, $10::timestamptz, $11, $12::timestamptz)
           ON CONFLICT (key_id) DO UPDATE SET
             name = EXCLUDED.name,
             is_active = EXCLUDED.is_active,
             scopes = EXCLUDED.scopes,
             last_used_at = EXCLUDED.last_used_at,
             rotated_from_key_id = EXCLUDED.rotated_from_key_id,
             revoked_at = EXCLUDED.revoked_at`,
          [
            kid,
            pid,
            keyTenant,
            String(k.name || 'API Key'),
            String(k.key_prefix || ''),
            String(k.key_hash),
            toIsoOrNow(k.created_at),
            Boolean(k.is_active),
            JSON.stringify(keyScopes),
            toIsoOrNull(k.last_used_at),
            k.rotated_from_key_id ? String(k.rotated_from_key_id) : null,
            toIsoOrNull(k.revoked_at),
          ]
        );
      }

      // 7. Facts
      for (const f of (state.facts || []) as Array<Record<string, unknown>>) {
        const tid = String(f.tenant_id || 'tenant_default');
        const eid = String(f.entity_id);
        const fn = String(f.field_name);
        const pk = makeFactPk(tid, eid, fn);
        nextKeys.facts.add(pk);
        await tx.query(
          `INSERT INTO cck_facts (fact_pk, tenant_id, entity_id, field_name, value, source, observed_at, version, state, evidence_id, ttl_seconds, field_fingerprint, risk_class, expires_at, change_timestamps, stability_score)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::timestamptz, $8, $9, $10, $11, $12, $13, $14::timestamptz, $15::jsonb, $16)
           ON CONFLICT (fact_pk) DO UPDATE SET
             value = EXCLUDED.value,
             source = EXCLUDED.source,
             observed_at = EXCLUDED.observed_at,
             version = EXCLUDED.version,
             state = EXCLUDED.state,
             evidence_id = EXCLUDED.evidence_id,
             ttl_seconds = EXCLUDED.ttl_seconds,
             field_fingerprint = EXCLUDED.field_fingerprint,
             risk_class = EXCLUDED.risk_class,
             expires_at = EXCLUDED.expires_at,
             change_timestamps = EXCLUDED.change_timestamps,
             stability_score = EXCLUDED.stability_score`,
          [
            pk,
            tid,
            eid,
            fn,
            JSON.stringify(f.value ?? null),
            String(f.source || 'api'),
            toIsoOrNow(f.observed_at),
            Number(f.version || 1),
            String(f.state || 'VALID'),
            f.evidence_id ? String(f.evidence_id) : null,
            Number(f.ttl_seconds || 300),
            String(f.field_fingerprint || ''),
            f.risk_class ? String(f.risk_class) : null,
            toIsoOrNull(f.expires_at),
            JSON.stringify(f.change_timestamps || []),
            f.stability_score !== undefined && f.stability_score !== null ? Number(f.stability_score) : null,
          ]
        );
      }

      // 8. Append-Only Evidence (INSERT ON CONFLICT DO NOTHING — never UPDATE/DELETE)
      for (const ev of (state.evidenceList || []) as Array<Record<string, unknown>>) {
        await tx.query(
          `INSERT INTO cck_evidence (evidence_id, tenant_id, entity_id, field_name, raw_payload, source, observed_at, payload_hash, metadata)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7::timestamptz, $8, $9::jsonb)
           ON CONFLICT (evidence_id) DO NOTHING`,
          [
            String(ev.evidence_id),
            String(ev.tenant_id || 'tenant_default'),
            String(ev.entity_id),
            String(ev.field_name),
            JSON.stringify(ev.raw_payload || {}),
            String(ev.source || 'api'),
            toIsoOrNow(ev.observed_at),
            String(ev.payload_hash || ''),
            JSON.stringify(ev.metadata || {}),
          ]
        );
      }

      // 9. Dependencies
      for (const d of (state.dependencies || []) as Array<Record<string, unknown>>) {
        const did = String(d.dep_id);
        nextKeys.dependencies.add(did);
        await tx.query(
          `INSERT INTO cck_dependencies (dep_id, tenant_id, project_id, action_capability, required_fact_entity, required_fact_field, max_age_seconds, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)
           ON CONFLICT (dep_id) DO UPDATE SET
             action_capability = EXCLUDED.action_capability,
             required_fact_entity = EXCLUDED.required_fact_entity,
             required_fact_field = EXCLUDED.required_fact_field,
             max_age_seconds = EXCLUDED.max_age_seconds`,
          [
            did,
            String(d.tenant_id || 'tenant_default'),
            String(d.project_id || 'proj-default'),
            String(d.action_capability),
            String(d.required_fact_entity),
            String(d.required_fact_field),
            Number(d.max_age_seconds || 300),
            toIsoOrNow(d.created_at),
          ]
        );
      }

      // 10. Policies
      for (const pol of (state.policies || []) as Array<Record<string, unknown>>) {
        const rid = String(pol.rule_id);
        nextKeys.policies.add(rid);
        await tx.query(
          `INSERT INTO cck_policies (rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level, is_active, is_custom, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14::timestamptz)
           ON CONFLICT (rule_id) DO UPDATE SET
             name = EXCLUDED.name,
             description = EXCLUDED.description,
             capability_pattern = EXCLUDED.capability_pattern,
             target_pattern = EXCLUDED.target_pattern,
             action_effect = EXCLUDED.action_effect,
             rollout_mode = EXCLUDED.rollout_mode,
             max_amount_usd = EXCLUDED.max_amount_usd,
             blocked_keywords = EXCLUDED.blocked_keywords,
             risk_level = EXCLUDED.risk_level,
             is_active = EXCLUDED.is_active`,
          [
            rid,
            pol.tenant_id ? String(pol.tenant_id) : null,
            String(pol.name),
            String(pol.description || ''),
            String(pol.capability_pattern || '*'),
            String(pol.target_pattern || '*'),
            String(pol.action_effect || 'BLOCK'),
            pol.rollout_mode ? String(pol.rollout_mode) : null,
            pol.max_amount_usd !== undefined && pol.max_amount_usd !== null ? Number(pol.max_amount_usd) : null,
            pol.blocked_keywords ? JSON.stringify(pol.blocked_keywords) : null,
            String(pol.risk_level || 'HIGH'),
            Boolean(pol.is_active),
            Boolean(pol.is_custom),
            toIsoOrNull(pol.created_at),
          ]
        );
      }

      // 11. Pending Approvals
      for (const ap of (state.pendingApprovals || []) as Array<Record<string, unknown>>) {
        const aid = String(ap.approval_id);
        nextKeys.pendingApprovals.add(aid);
        await tx.query(
          `INSERT INTO cck_pending_approvals (approval_id, tenant_id, action_id, agent_id, capability, target, command, reason, status, created_at, reviewer)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz, $11)
           ON CONFLICT (approval_id) DO UPDATE SET
             status = EXCLUDED.status,
             reviewer = EXCLUDED.reviewer`,
          [
            aid,
            String(ap.tenant_id || 'tenant_default'),
            String(ap.action_id),
            String(ap.agent_id),
            String(ap.capability),
            String(ap.target),
            String(ap.command || ''),
            String(ap.reason || ''),
            String(ap.status || 'PENDING'),
            toIsoOrNow(ap.created_at),
            ap.reviewer ? String(ap.reviewer) : null,
          ]
        );
      }

      // 12. Append-Only Audit Ledger (oldest-first so `seq` preserves chronological hash chain order)
      const audits = [...((state.auditLedger || []) as Array<Record<string, unknown>>)].reverse();
      for (const a of audits) {
        await tx.query(
          `INSERT INTO cck_audit_ledger (audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo)
           VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::timestamptz, $10)
           ON CONFLICT (audit_id) DO NOTHING`,
          [
            String(a.audit_id),
            String(a.action_id),
            String(a.agent_id),
            a.tenant_id ? String(a.tenant_id) : null,
            String(a.action_hash),
            String(a.previous_hash),
            JSON.stringify(a.verdict || {}),
            String(a.execution_status || 'EVALUATED'),
            toIsoOrNow(a.recorded_at),
            Boolean(a.is_demo),
          ]
        );
      }

      // 13. Append-Only Decision Receipts (oldest-first)
      const receipts = [...((state.receipts || []) as Array<Record<string, unknown>>)].reverse();
      for (const r of receipts) {
        await tx.query(
          `INSERT INTO cck_receipts (receipt_id, action_id, tenant_id, timestamp, status, action, agent_id, entity_id, relevant_facts, evidence, dependency, matched_policies, verdict, audit_ref, redacted, shareable_token, is_demo, proof)
           VALUES ($1, $2, $3, $4::timestamptz, $5, $6::jsonb, $7, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12::jsonb, $13::jsonb, $14::jsonb, $15, $16, $17, $18::jsonb)
           ON CONFLICT (receipt_id) DO NOTHING`,
          [
            String(r.receipt_id),
            String(r.action_id),
            r.tenant_id ? String(r.tenant_id) : null,
            toIsoOrNow(r.timestamp),
            String(r.status),
            JSON.stringify(r.action || {}),
            String(r.agent_id),
            String(r.entity_id || '*'),
            JSON.stringify(r.relevant_facts || []),
            JSON.stringify(r.evidence || []),
            JSON.stringify(r.dependency || {}),
            JSON.stringify(r.matched_policies || []),
            JSON.stringify(r.verdict || {}),
            JSON.stringify(r.audit_ref || {}),
            Boolean(r.redacted),
            r.shareable_token && r.shareable_token !== '***REDACTED***'
              ? String(r.shareable_token)
              : null,
            Boolean(r.is_demo),
            r.proof ? JSON.stringify(r.proof) : null,
          ]
        );
      }

      // 14. Contracts
      for (const c of (state.contracts || []) as Array<Record<string, unknown>>) {
        const cid = String(c.contract_id);
        nextKeys.contracts.add(cid);
        await tx.query(
          `INSERT INTO cck_contracts (contract_id, tenant_id, agent_id, name, description, action_capability, target_resource, permitted_scope, required_evidence_fields, applicable_invariants, expires_at, auth_limit, compensation_supported, compensation_capability, status, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11::timestamptz, $12::jsonb, $13, $14, $15, $16::timestamptz)
           ON CONFLICT (contract_id) DO UPDATE SET
             auth_limit = EXCLUDED.auth_limit,
             status = EXCLUDED.status,
             expires_at = EXCLUDED.expires_at`,
          [
            cid,
            String(c.tenant_id || 'tenant_default'),
            String(c.agent_id || 'agt-console'),
            String(c.name),
            String(c.description || ''),
            String(c.action_capability),
            String(c.target_resource),
            JSON.stringify(c.permitted_scope || []),
            JSON.stringify(c.required_evidence_fields || []),
            JSON.stringify(c.applicable_invariants || []),
            toIsoOrNow(c.expires_at),
            JSON.stringify(c.auth_limit || {}),
            Boolean(c.compensation_supported),
            c.compensation_capability ? String(c.compensation_capability) : null,
            String(c.status || 'ACTIVE'),
            toIsoOrNow(c.created_at),
          ]
        );
      }

      // 15. Contract Executions
      for (const ex of (state.contractExecutions || []) as Array<Record<string, unknown>>) {
        const eid = String(ex.execution_id);
        const cid = String(ex.contract_id);
        const tid = String(ex.tenant_id || contractTenantMap.get(cid) || 'tenant_default');
        nextKeys.contractExecutions.add(eid);
        await tx.query(
          `INSERT INTO cck_contract_executions (execution_id, contract_id, tenant_id, idempotency_key, agent_id, capability, target, target_resource, command, parameters, state, external_status_verified, external_check_status, compensation_supported, result_evidence, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14, $15::jsonb, $16::timestamptz, $17::timestamptz)
           ON CONFLICT (execution_id) DO UPDATE SET
             state = EXCLUDED.state,
             external_status_verified = EXCLUDED.external_status_verified,
             external_check_status = EXCLUDED.external_check_status,
             result_evidence = EXCLUDED.result_evidence,
             updated_at = EXCLUDED.updated_at`,
          [
            eid,
            cid,
            tid,
            String(ex.idempotency_key),
            String(ex.agent_id),
            String(ex.capability),
            String(ex.target),
            String(ex.target_resource),
            String(ex.command || ''),
            JSON.stringify(ex.parameters || {}),
            String(ex.state),
            Boolean(ex.external_status_verified),
            ex.external_check_status ? String(ex.external_check_status) : null,
            Boolean(ex.compensation_supported),
            ex.result_evidence ? JSON.stringify(ex.result_evidence) : null,
            toIsoOrNow(ex.created_at),
            toIsoOrNow(ex.updated_at),
          ]
        );
      }

      // 16. Mandates
      for (const m of (state.mandates || []) as Array<Record<string, unknown>>) {
        const mid = String(m.mandate_id);
        nextKeys.mandates.add(mid);
        await tx.query(
          `INSERT INTO cck_mandates (mandate_id, tenant_id, agent_id, name, principal, allowed_actions, allowed_resources, spending_limits, merchant_restrictions, destination_restrictions, time_limit, status, signature, created_at)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7::jsonb, $8::jsonb, $9::jsonb, $10::jsonb, $11::jsonb, $12, $13, $14::timestamptz)
           ON CONFLICT (mandate_id) DO UPDATE SET
             spending_limits = EXCLUDED.spending_limits,
             status = EXCLUDED.status`,
          [
            mid,
            String(m.tenant_id || 'tenant_default'),
            String(m.agent_id),
            String(m.name),
            JSON.stringify(m.principal || {}),
            JSON.stringify(m.allowed_actions || []),
            JSON.stringify(m.allowed_resources || []),
            JSON.stringify(m.spending_limits || {}),
            JSON.stringify(m.merchant_restrictions || {}),
            JSON.stringify(m.destination_restrictions || {}),
            JSON.stringify(m.time_limit || {}),
            String(m.status || 'ACTIVE'),
            String(m.signature || ''),
            toIsoOrNow(m.created_at),
          ]
        );
      }

      // 17. Subscriptions
      for (const sub of (state.subscriptions || []) as Array<Record<string, unknown>>) {
        const sid = String(sub.subscription_id);
        nextKeys.subscriptions.add(sid);
        await tx.query(
          `INSERT INTO cck_subscriptions (subscription_id, tenant_id, user_id, plan_key, plan_tier, billing_cycle, status, whop_membership_id, whop_payment_id, whop_plan_id, whop_checkout_id, manage_url, current_period_start, current_period_end, cancel_at_period_end, last_event_timestamp_ms, last_event_id, created_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::timestamptz, $14::timestamptz, $15, $16, $17, $18::timestamptz, $19::timestamptz)
           ON CONFLICT (subscription_id) DO UPDATE SET
             plan_key = EXCLUDED.plan_key,
             plan_tier = EXCLUDED.plan_tier,
             billing_cycle = EXCLUDED.billing_cycle,
             status = EXCLUDED.status,
             whop_membership_id = EXCLUDED.whop_membership_id,
             whop_payment_id = EXCLUDED.whop_payment_id,
             whop_plan_id = EXCLUDED.whop_plan_id,
             whop_checkout_id = EXCLUDED.whop_checkout_id,
             manage_url = EXCLUDED.manage_url,
             current_period_start = EXCLUDED.current_period_start,
             current_period_end = EXCLUDED.current_period_end,
             cancel_at_period_end = EXCLUDED.cancel_at_period_end,
             last_event_timestamp_ms = EXCLUDED.last_event_timestamp_ms,
             last_event_id = EXCLUDED.last_event_id,
             updated_at = EXCLUDED.updated_at`,
          [
            sid,
            String(sub.tenant_id),
            String(sub.user_id || 'usr-whop'),
            String(sub.plan_key || 'free'),
            String(sub.plan_tier || 'free'),
            String(sub.billing_cycle || 'none'),
            String(sub.status || 'free_active'),
            sub.whop_membership_id ? String(sub.whop_membership_id) : null,
            sub.whop_payment_id ? String(sub.whop_payment_id) : null,
            sub.whop_plan_id ? String(sub.whop_plan_id) : null,
            sub.whop_checkout_id ? String(sub.whop_checkout_id) : null,
            sub.manage_url ? String(sub.manage_url) : null,
            toIsoOrNull(sub.current_period_start),
            toIsoOrNull(sub.current_period_end),
            Boolean(sub.cancel_at_period_end),
            Number(sub.last_event_timestamp_ms || 0),
            sub.last_event_id ? String(sub.last_event_id) : null,
            toIsoOrNow(sub.created_at),
            toIsoOrNow(sub.updated_at),
          ]
        );
      }

      // 18. Append-Only Billing History
      for (const bh of (state.billingHistory || []) as Array<Record<string, unknown>>) {
        await tx.query(
          `INSERT INTO cck_billing_history (history_id, event_id, webhook_id, event_type, tenant_id, user_id, plan_id, plan_tier, billing_cycle, amount_usd, currency, status, membership_id, payment_id, checkout_id, occurred_at, processed_at, summary)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::timestamptz, $17::timestamptz, $18)
           ON CONFLICT (history_id) DO NOTHING`,
          [
            String(bh.history_id),
            String(bh.event_id),
            bh.webhook_id ? String(bh.webhook_id) : null,
            String(bh.event_type),
            String(bh.tenant_id),
            bh.user_id ? String(bh.user_id) : null,
            bh.plan_id ? String(bh.plan_id) : null,
            String(bh.plan_tier || 'free'),
            String(bh.billing_cycle || 'none'),
            bh.amount_usd !== undefined && bh.amount_usd !== null ? Number(bh.amount_usd) : null,
            String(bh.currency || 'USD'),
            String(bh.status),
            bh.membership_id ? String(bh.membership_id) : null,
            bh.payment_id ? String(bh.payment_id) : null,
            bh.checkout_id ? String(bh.checkout_id) : null,
            toIsoOrNow(bh.occurred_at),
            toIsoOrNow(bh.processed_at),
            String(bh.summary || ''),
          ]
        );
      }

      // 19. Append-Only Processed Webhooks (Idempotency)
      for (const pw of (state.processedWebhooks || []) as Array<Record<string, unknown>>) {
        await tx.query(
          `INSERT INTO cck_processed_webhooks (dedup_key, webhook_id, event_id, event_type, tenant_id, occurred_at_ms, processed_at, outcome)
           VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8)
           ON CONFLICT (dedup_key) DO NOTHING`,
          [
            String(pw.dedup_key),
            String(pw.webhook_id),
            String(pw.event_id),
            String(pw.event_type),
            pw.tenant_id ? String(pw.tenant_id) : null,
            Number(pw.occurred_at_ms || 0),
            toIsoOrNow(pw.processed_at),
            String(pw.outcome),
          ]
        );
      }

      // 20. Checkout Attempts
      for (const ca of (state.checkoutAttempts || []) as Array<Record<string, unknown>>) {
        const cid = String(ca.checkout_id);
        nextKeys.checkoutAttempts.add(cid);
        await tx.query(
          `INSERT INTO cck_checkout_attempts (checkout_id, tenant_id, user_id, plan_key, whop_plan_id, purchase_url, status, sandbox, created_at, completed_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10::timestamptz)
           ON CONFLICT (checkout_id) DO UPDATE SET
             status = EXCLUDED.status,
             completed_at = EXCLUDED.completed_at`,
          [
            cid,
            String(ca.tenant_id),
            String(ca.user_id),
            String(ca.plan_key),
            String(ca.whop_plan_id),
            String(ca.purchase_url),
            String(ca.status || 'created'),
            Boolean(ca.sandbox),
            toIsoOrNow(ca.created_at),
            toIsoOrNull(ca.completed_at),
          ]
        );
      }

      // 21. Extended Governance, Assurance & Intelligence Collections
      for (const collName of EXTENDED_COLLECTION_KEYS) {
        const items = (state[collName] || []) as Array<Record<string, unknown>>;
        const idSet = new Set<string>();
        nextKeys.collectionRecords.set(collName, idSet);
        for (let idx = 0; idx < items.length; idx++) {
          const item = items[idx];
          const recordId = resolveCollectionRecordId(collName, item, idx);
          idSet.add(recordId);
          const itemTenant = typeof item.tenant_id === 'string' && item.tenant_id ? item.tenant_id : null;
          const isGlobal = !itemTenant || GLOBAL_SHARED_COLLECTIONS.has(collName);
          await tx.query(
            `INSERT INTO cck_collection_records (collection_name, record_id, tenant_id, is_global, sort_order, payload, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6::jsonb, NOW())
             ON CONFLICT (collection_name, record_id) DO UPDATE SET
               tenant_id = EXCLUDED.tenant_id,
               is_global = EXCLUDED.is_global,
               sort_order = EXCLUDED.sort_order,
               payload = EXCLUDED.payload,
               updated_at = NOW()`,
            [collName, recordId, itemTenant, isGlobal, idx, JSON.stringify(item)]
          );
        }
      }

      // Explicit diff-only deletions on mutable tables (NEVER delete append-only tables!)
      if (options.trackDeletions) {
        const deleteRemoved = async (table: string, pkCol: string, prev: Set<string>, next: Set<string>) => {
          const removed = [...prev].filter((id) => !next.has(id));
          if (removed.length > 0) {
            await tx.query(`DELETE FROM ${table} WHERE ${pkCol} = ANY($1::text[])`, [removed]);
          }
        };

        await deleteRemoved('cck_sessions', 'session_id', prevKeys.sessions, nextKeys.sessions);
        await deleteRemoved('cck_dependencies', 'dep_id', prevKeys.dependencies, nextKeys.dependencies);
        await deleteRemoved('cck_policies', 'rule_id', prevKeys.policies, nextKeys.policies);
        await deleteRemoved('cck_pending_approvals', 'approval_id', prevKeys.pendingApprovals, nextKeys.pendingApprovals);
        await deleteRemoved('cck_api_keys', 'key_id', prevKeys.apiKeys, nextKeys.apiKeys);
        await deleteRemoved('cck_agents', 'agent_id', prevKeys.agents, nextKeys.agents);
        await deleteRemoved('cck_projects', 'project_id', prevKeys.projects, nextKeys.projects);
        await deleteRemoved('cck_facts', 'fact_pk', prevKeys.facts, nextKeys.facts);
        await deleteRemoved('cck_contract_executions', 'execution_id', prevKeys.contractExecutions, nextKeys.contractExecutions);
        await deleteRemoved('cck_contracts', 'contract_id', prevKeys.contracts, nextKeys.contracts);
        await deleteRemoved('cck_mandates', 'mandate_id', prevKeys.mandates, nextKeys.mandates);

        for (const [collName, prevSet] of prevKeys.collectionRecords.entries()) {
          const nextSet = nextKeys.collectionRecords.get(collName) || new Set<string>();
          const removed = [...prevSet].filter((id) => !nextSet.has(id));
          if (removed.length > 0) {
            await tx.query(
              'DELETE FROM cck_collection_records WHERE collection_name = $1 AND record_id = ANY($2::text[])',
              [collName, removed]
            );
          }
        }
      }

      // System state + atomic revision counter
      await tx.query(
        `INSERT INTO cck_system_state (state_key, state_value, updated_at)
         VALUES ('last_chain_hash', $1::jsonb, NOW())
         ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()`,
        [JSON.stringify(state.lastChainHash || '0'.repeat(64))]
      );
      if (state.adoptionAnalytics) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('adoption_analytics', $1::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()`,
          [JSON.stringify(state.adoptionAnalytics)]
        );
      }
      if (options.markSeedInitialized) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('seed_initialized', 'true'::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = 'true'::jsonb, updated_at = NOW()`
        );
      }

      const revRes = await tx.query<{ state_value: unknown }>(
        `INSERT INTO cck_system_state (state_key, state_value, updated_at)
         VALUES ('state_revision', '1'::jsonb, NOW())
         ON CONFLICT (state_key) DO UPDATE SET
           state_value = to_jsonb((COALESCE((cck_system_state.state_value #>> '{}')::bigint, 0) + 1)),
           updated_at = NOW()
         RETURNING state_value`
      );
      this.localRevision = Number(parseJsonValue<number>(revRes.rows[0]?.state_value, this.localRevision + 1)) || this.localRevision + 1;
    });

    this.knownKeys = nextKeys;
  }

  public async getTableCounts(): Promise<Record<string, number>> {
    const tables: Array<[string, string]> = [
      ['users', 'cck_users'],
      ['sessions', 'cck_sessions'],
      ['workspaces', 'cck_workspaces'],
      ['projects', 'cck_projects'],
      ['agents', 'cck_agents'],
      ['apiKeys', 'cck_api_keys'],
      ['facts', 'cck_facts'],
      ['evidenceList', 'cck_evidence'],
      ['dependencies', 'cck_dependencies'],
      ['policies', 'cck_policies'],
      ['pendingApprovals', 'cck_pending_approvals'],
      ['auditLedger', 'cck_audit_ledger'],
      ['receipts', 'cck_receipts'],
      ['contracts', 'cck_contracts'],
      ['contractExecutions', 'cck_contract_executions'],
      ['mandates', 'cck_mandates'],
      ['subscriptions', 'cck_subscriptions'],
      ['billingHistory', 'cck_billing_history'],
      ['processedWebhooks', 'cck_processed_webhooks'],
      ['checkoutAttempts', 'cck_checkout_attempts'],
    ];

    const counts: Record<string, number> = {};
    for (const [label, table] of tables) {
      const res = await this.executor.query<{ cnt: number }>(`SELECT COUNT(*)::integer AS cnt FROM ${table}`);
      counts[label] = Number(res.rows[0]?.cnt || 0);
    }
    const extRes = await this.executor.query<{ collection_name: string; cnt: number }>(
      'SELECT collection_name, COUNT(*)::integer AS cnt FROM cck_collection_records GROUP BY collection_name'
    );
    const extMap = new Map<string, number>(extRes.rows.map((r) => [r.collection_name, Number(r.cnt || 0)]));
    for (const coll of EXTENDED_COLLECTION_KEYS) {
      counts[coll] = extMap.get(coll) || 0;
    }
    return counts;
  }

  public async reconcileAgainstSnapshot(snapshot: GenericCCKState): Promise<ReconciliationReport> {
    const dbCounts = await this.getTableCounts();
    const schemaVersion = await this.getCurrentSchemaVersion();
    const collections: ReconciliationCollectionDiff[] = [];
    let totalSource = 0;
    let totalTarget = 0;
    let allMatched = true;

    const trackedKeys = [
      'users',
      'sessions',
      'workspaces',
      'projects',
      'agents',
      'apiKeys',
      'facts',
      'evidenceList',
      'dependencies',
      'policies',
      'pendingApprovals',
      'auditLedger',
      'receipts',
      'contracts',
      'contractExecutions',
      'mandates',
      'subscriptions',
      'billingHistory',
      'processedWebhooks',
      'checkoutAttempts',
      ...EXTENDED_COLLECTION_KEYS,
    ];

    for (const key of trackedKeys) {
      const srcCnt = Array.isArray(snapshot[key]) ? snapshot[key].length : 0;
      const tgtCnt = dbCounts[key] || 0;
      totalSource += srcCnt;
      totalTarget += tgtCnt;
      const matched = tgtCnt >= srcCnt;
      if (!matched) allMatched = false;
      collections.push({
        collection: key,
        source_count: srcCnt,
        target_count: tgtCnt,
        matched,
      });
    }

    // Tenant ownership integrity check across projects, agents, and API keys
    const ownershipErrors: string[] = [];
    const orphanAgents = await this.executor.query<{ agent_id: string }>(
      `SELECT a.agent_id
       FROM cck_agents a
       LEFT JOIN cck_projects p ON a.project_id = p.project_id
       WHERE p.project_id IS NULL OR (p.tenant_id <> a.tenant_id)`
    );
    for (const row of orphanAgents.rows) {
      ownershipErrors.push(`Agent ${row.agent_id} references missing or cross-tenant project.`);
    }

    const orphanKeys = await this.executor.query<{ key_id: string }>(
      `SELECT k.key_id
       FROM cck_api_keys k
       LEFT JOIN cck_projects p ON k.project_id = p.project_id
       WHERE p.project_id IS NULL OR (p.tenant_id <> k.tenant_id)`
    );
    for (const row of orphanKeys.rows) {
      ownershipErrors.push(`API key ${row.key_id} references missing or cross-tenant project.`);
    }

    // Audit hash chain verification directly from PostgreSQL rows (oldest -> newest)
    const auditRows = await this.executor.query<{
      audit_id: string;
      action_id: string;
      agent_id: string;
      action_hash: string;
      previous_hash: string;
      verdict: unknown;
      recorded_at: string;
    }>('SELECT audit_id, action_id, agent_id, action_hash, previous_hash, verdict, recorded_at FROM cck_audit_ledger ORDER BY seq ASC');

    let expectedPrev = '0'.repeat(64);
    let chainOk = true;
    for (const row of auditRows.rows) {
      if (row.previous_hash !== expectedPrev) {
        chainOk = false;
        break;
      }
      const verdict = parseJsonValue<{ decision?: string; risk_score?: number }>(row.verdict, {});
      const iso = toIsoOrNow(row.recorded_at);
      const rawData = `${row.previous_hash}|${row.audit_id}|${row.action_id}|${row.agent_id}|${verdict.decision}|${verdict.risk_score}|${iso}`;
      const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
      if (recomputed !== row.action_hash) {
        chainOk = false;
        break;
      }
      expectedPrev = row.action_hash;
    }

    return {
      verified: allMatched && ownershipErrors.length === 0 && chainOk && schemaVersion >= 2,
      schema_version: schemaVersion,
      total_source_records: totalSource,
      total_target_records: totalTarget,
      collections,
      ownership_integrity_ok: ownershipErrors.length === 0,
      ownership_errors: ownershipErrors,
      audit_chain_verified: chainOk,
      missing_or_unrecoverable_collections: [],
    };
  }
}
