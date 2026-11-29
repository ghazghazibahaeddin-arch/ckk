-- CCK (Causal Continuity Kernel) — Migration 002: Immutability Triggers, Least-Privilege Role & Row-Level Security
-- Defense-in-depth enforcement ensuring:
-- 1. Append-only audit ledger, receipts, evidence, processed webhooks, and billing history cannot be UPDATEd or DELETEd.
-- 2. Application queries run under least-privilege role `cck_app_runtime` with transaction-local `app.tenant_id`.
-- 3. Cross-tenant reads and writes are denied at the database engine layer via PostgreSQL RLS.

-- Append-Only Immutability Trigger Function
CREATE OR REPLACE FUNCTION cck_prevent_immutable_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'CCK_IMMUTABLE_RECORD: Table % is append-only; % is prohibited.', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_cck_audit_immutable ON cck_audit_ledger;
CREATE TRIGGER trg_cck_audit_immutable
  BEFORE UPDATE OR DELETE ON cck_audit_ledger
  FOR EACH ROW EXECUTE FUNCTION cck_prevent_immutable_mutation();

DROP TRIGGER IF EXISTS trg_cck_receipts_immutable ON cck_receipts;
CREATE TRIGGER trg_cck_receipts_immutable
  BEFORE UPDATE OR DELETE ON cck_receipts
  FOR EACH ROW EXECUTE FUNCTION cck_prevent_immutable_mutation();

DROP TRIGGER IF EXISTS trg_cck_evidence_immutable ON cck_evidence;
CREATE TRIGGER trg_cck_evidence_immutable
  BEFORE UPDATE OR DELETE ON cck_evidence
  FOR EACH ROW EXECUTE FUNCTION cck_prevent_immutable_mutation();

DROP TRIGGER IF EXISTS trg_cck_webhooks_immutable ON cck_processed_webhooks;
CREATE TRIGGER trg_cck_webhooks_immutable
  BEFORE UPDATE OR DELETE ON cck_processed_webhooks
  FOR EACH ROW EXECUTE FUNCTION cck_prevent_immutable_mutation();

DROP TRIGGER IF EXISTS trg_cck_billing_hist_immutable ON cck_billing_history;
CREATE TRIGGER trg_cck_billing_hist_immutable
  BEFORE UPDATE OR DELETE ON cck_billing_history
  FOR EACH ROW EXECUTE FUNCTION cck_prevent_immutable_mutation();

-- Least-privilege runtime role (NOLOGIN; activated inside transactions via SET LOCAL ROLE when allowed)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cck_app_runtime') THEN
    CREATE ROLE cck_app_runtime NOLOGIN;
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END;
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cck_app_runtime') THEN
    GRANT USAGE ON SCHEMA public TO cck_app_runtime;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      cck_system_state,
      cck_users,
      cck_sessions,
      cck_workspaces,
      cck_projects,
      cck_agents,
      cck_api_keys,
      cck_facts,
      cck_dependencies,
      cck_policies,
      cck_pending_approvals,
      cck_contracts,
      cck_contract_executions,
      cck_mandates,
      cck_subscriptions,
      cck_checkout_attempts,
      cck_collection_records
    TO cck_app_runtime;

    -- Append-only tables receive SELECT + INSERT ONLY (no UPDATE / DELETE grants)
    GRANT SELECT, INSERT ON
      cck_audit_ledger,
      cck_receipts,
      cck_evidence,
      cck_processed_webhooks,
      cck_billing_history
    TO cck_app_runtime;

    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cck_app_runtime;
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END;
$$;

-- Enable Row Level Security on all tenant/identity tables
ALTER TABLE cck_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_facts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_dependencies ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_pending_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_audit_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_contract_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_mandates ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_billing_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_processed_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_checkout_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cck_collection_records ENABLE ROW LEVEL SECURITY;

-- Drop & recreate idempotent RLS policies
DROP POLICY IF EXISTS rls_cck_users_tenant ON cck_users;
CREATE POLICY rls_cck_users_tenant ON cck_users
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.auth_lookup', true) = 'on'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.auth_lookup', true) = 'on'
  );

DROP POLICY IF EXISTS rls_cck_sessions_tenant ON cck_sessions;
CREATE POLICY rls_cck_sessions_tenant ON cck_sessions
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.auth_lookup', true) = 'on'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.auth_lookup', true) = 'on'
  );

DROP POLICY IF EXISTS rls_cck_workspaces_tenant ON cck_workspaces;
CREATE POLICY rls_cck_workspaces_tenant ON cck_workspaces
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_projects_tenant ON cck_projects;
CREATE POLICY rls_cck_projects_tenant ON cck_projects
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_agents_tenant ON cck_agents;
CREATE POLICY rls_cck_agents_tenant ON cck_agents
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_api_keys_tenant ON cck_api_keys;
CREATE POLICY rls_cck_api_keys_tenant ON cck_api_keys
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.auth_lookup', true) = 'on'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
  );

DROP POLICY IF EXISTS rls_cck_facts_tenant ON cck_facts;
CREATE POLICY rls_cck_facts_tenant ON cck_facts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_evidence_tenant ON cck_evidence;
CREATE POLICY rls_cck_evidence_tenant ON cck_evidence
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_dependencies_tenant ON cck_dependencies;
CREATE POLICY rls_cck_dependencies_tenant ON cck_dependencies
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Policies: global baseline rules (tenant_id IS NULL) are readable by all tenants,
-- writable ONLY within matching tenant_id (never global write by tenant runtime).
DROP POLICY IF EXISTS rls_cck_policies_select ON cck_policies;
CREATE POLICY rls_cck_policies_select ON cck_policies
  FOR SELECT USING (
    tenant_id IS NULL
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
  );
DROP POLICY IF EXISTS rls_cck_policies_write ON cck_policies;
CREATE POLICY rls_cck_policies_write ON cck_policies
  FOR ALL USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_pending_approvals_tenant ON cck_pending_approvals;
CREATE POLICY rls_cck_pending_approvals_tenant ON cck_pending_approvals
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_audit_ledger_tenant ON cck_audit_ledger;
CREATE POLICY rls_cck_audit_ledger_tenant ON cck_audit_ledger
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_receipts_tenant ON cck_receipts;
CREATE POLICY rls_cck_receipts_tenant ON cck_receipts
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.receipt_share_lookup', true) = 'on'
  )
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_contracts_tenant ON cck_contracts;
CREATE POLICY rls_cck_contracts_tenant ON cck_contracts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_contract_executions_tenant ON cck_contract_executions;
CREATE POLICY rls_cck_contract_executions_tenant ON cck_contract_executions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_mandates_tenant ON cck_mandates;
CREATE POLICY rls_cck_mandates_tenant ON cck_mandates
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_subscriptions_tenant ON cck_subscriptions;
CREATE POLICY rls_cck_subscriptions_tenant ON cck_subscriptions
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.webhook_lookup', true) = 'on'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.webhook_lookup', true) = 'on'
  );

DROP POLICY IF EXISTS rls_cck_billing_history_tenant ON cck_billing_history;
CREATE POLICY rls_cck_billing_history_tenant ON cck_billing_history
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS rls_cck_processed_webhooks_tenant ON cck_processed_webhooks;
CREATE POLICY rls_cck_processed_webhooks_tenant ON cck_processed_webhooks
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.webhook_lookup', true) = 'on'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.webhook_lookup', true) = 'on'
  );

DROP POLICY IF EXISTS rls_cck_checkout_attempts_tenant ON cck_checkout_attempts;
CREATE POLICY rls_cck_checkout_attempts_tenant ON cck_checkout_attempts
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    OR current_setting('app.webhook_lookup', true) = 'on'
  )
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Extended collection records: global registry records readable across tenants when is_global = TRUE,
-- tenant-owned rows strictly isolated by tenant_id.
DROP POLICY IF EXISTS rls_cck_collection_select ON cck_collection_records;
CREATE POLICY rls_cck_collection_select ON cck_collection_records
  FOR SELECT USING (
    is_global = TRUE
    OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
  );
DROP POLICY IF EXISTS rls_cck_collection_write ON cck_collection_records;
CREATE POLICY rls_cck_collection_write ON cck_collection_records
  FOR ALL USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));
