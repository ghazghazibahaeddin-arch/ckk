-- CCK (Causal Continuity Kernel) — Migration 001: Canonical PostgreSQL Schema
-- Covers schema version tracking, system state, all core relational entities,
-- append-only audit/receipt/evidence/webhook ledgers, and indexed collection records.

CREATE TABLE IF NOT EXISTS cck_schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cck_system_state (
  state_key TEXT PRIMARY KEY,
  state_value JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO cck_system_state (state_key, state_value)
VALUES ('state_revision', '0'::jsonb)
ON CONFLICT (state_key) DO NOTHING;

-- 1. Users & Authentication Accounts (Firebase Auth + Local Password + Sandbox)
CREATE TABLE IF NOT EXISTS cck_users (
  user_id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK (role IN ('admin', 'supervisor', 'operator', 'developer', 'viewer')),
  tenant_id TEXT NOT NULL,
  auth_provider TEXT NOT NULL CHECK (auth_provider IN ('password', 'firebase', 'sandbox')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_users_tenant ON cck_users (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_users_email ON cck_users (email) WHERE email IS NOT NULL;

-- 2. Server-Verified Sessions (SHA-256 Token Hashes)
CREATE TABLE IF NOT EXISTS cck_sessions (
  session_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  auth_provider TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_cck_sessions_tenant ON cck_sessions (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_sessions_expires ON cck_sessions (expires_at);

-- 3. Workspaces
CREATE TABLE IF NOT EXISTS cck_workspaces (
  workspace_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  owner_uid TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_workspaces_tenant ON cck_workspaces (tenant_id);

-- 4. Projects
CREATE TABLE IF NOT EXISTS cck_projects (
  project_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  connectors JSONB NOT NULL DEFAULT '["in_memory_sandbox"]'::jsonb,
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 1000,
  active_agents INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_projects_tenant ON cck_projects (tenant_id);

-- 5. Registered AI Agents
CREATE TABLE IF NOT EXISTS cck_agents (
  agent_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES cck_projects(project_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  framework TEXT NOT NULL,
  target_capability TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  guardrail_mode TEXT NOT NULL,
  freshness_ttl_seconds INTEGER NOT NULL DEFAULT 300,
  webhook_url TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ,
  last_evaluated_at TIMESTAMPTZ,
  total_evaluations INTEGER NOT NULL DEFAULT 0,
  blocked_evaluations INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  key_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_cck_agents_tenant ON cck_agents (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_agents_project ON cck_agents (project_id);

-- 6. Agent & Project API Keys (Hashed SHA-256 ONLY — Never Plaintext)
CREATE TABLE IF NOT EXISTS cck_api_keys (
  key_id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES cck_projects(project_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  is_active BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS idx_cck_api_keys_tenant ON cck_api_keys (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_api_keys_project ON cck_api_keys (project_id);

-- 7. Fact Registry
CREATE TABLE IF NOT EXISTS cck_facts (
  fact_pk TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  field_name TEXT NOT NULL,
  value JSONB,
  source TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  state TEXT NOT NULL,
  evidence_id TEXT,
  ttl_seconds INTEGER NOT NULL DEFAULT 300,
  field_fingerprint TEXT NOT NULL,
  risk_class TEXT,
  expires_at TIMESTAMPTZ,
  change_timestamps JSONB NOT NULL DEFAULT '[]'::jsonb,
  stability_score DOUBLE PRECISION,
  UNIQUE (tenant_id, entity_id, field_name)
);
CREATE INDEX IF NOT EXISTS idx_cck_facts_tenant ON cck_facts (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_facts_entity ON cck_facts (tenant_id, entity_id);

-- 8. Cryptographic Evidence Registry (Append-Only)
CREATE TABLE IF NOT EXISTS cck_evidence (
  evidence_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  field_name TEXT NOT NULL,
  raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  source TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL,
  payload_hash TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_cck_evidence_tenant_entity ON cck_evidence (tenant_id, entity_id);

-- 9. Action Precondition Dependencies
CREATE TABLE IF NOT EXISTS cck_dependencies (
  dep_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  action_capability TEXT NOT NULL,
  required_fact_entity TEXT NOT NULL,
  required_fact_field TEXT NOT NULL,
  max_age_seconds INTEGER NOT NULL DEFAULT 300,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_dependencies_tenant ON cck_dependencies (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_dependencies_cap ON cck_dependencies (tenant_id, action_capability);

-- 10. Policies (Global defaults tenant_id IS NULL + Tenant custom rules)
CREATE TABLE IF NOT EXISTS cck_policies (
  rule_id TEXT PRIMARY KEY,
  tenant_id TEXT,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  capability_pattern TEXT NOT NULL,
  target_pattern TEXT NOT NULL,
  action_effect TEXT NOT NULL,
  rollout_mode TEXT,
  max_amount_usd DOUBLE PRECISION,
  blocked_keywords JSONB,
  risk_level TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  is_custom BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cck_policies_tenant ON cck_policies (tenant_id);

-- 11. Human-in-the-Loop Pending Approvals
CREATE TABLE IF NOT EXISTS cck_pending_approvals (
  approval_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  action_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  capability TEXT NOT NULL,
  target TEXT NOT NULL,
  command TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reviewer TEXT
);
CREATE INDEX IF NOT EXISTS idx_cck_approvals_tenant_status ON cck_pending_approvals (tenant_id, status);

-- 12. Tamper-Evident Audit Ledger (Append-Only Hash Chain)
CREATE TABLE IF NOT EXISTS cck_audit_ledger (
  seq BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
  audit_id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tenant_id TEXT,
  action_hash TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  verdict JSONB NOT NULL,
  execution_status TEXT NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL,
  is_demo BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_cck_audit_tenant_seq ON cck_audit_ledger (tenant_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_cck_audit_recorded ON cck_audit_ledger (recorded_at DESC);

-- 13. Decision Receipts (Append-Only HMAC-Signed)
CREATE TABLE IF NOT EXISTS cck_receipts (
  seq BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
  receipt_id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL,
  tenant_id TEXT,
  timestamp TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL,
  action JSONB NOT NULL,
  agent_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  relevant_facts JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
  dependency JSONB NOT NULL DEFAULT '{}'::jsonb,
  matched_policies JSONB NOT NULL DEFAULT '[]'::jsonb,
  verdict JSONB NOT NULL,
  audit_ref JSONB NOT NULL,
  redacted BOOLEAN NOT NULL DEFAULT FALSE,
  shareable_token TEXT,
  is_demo BOOLEAN NOT NULL DEFAULT FALSE,
  proof JSONB
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cck_receipts_shareable_token
  ON cck_receipts (shareable_token)
  WHERE shareable_token IS NOT NULL AND shareable_token <> '' AND shareable_token <> '***REDACTED***';
CREATE INDEX IF NOT EXISTS idx_cck_receipts_tenant_ts ON cck_receipts (tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_cck_receipts_action ON cck_receipts (action_id);

-- 14. Action Execution Contracts
CREATE TABLE IF NOT EXISTS cck_contracts (
  contract_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  action_capability TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  permitted_scope JSONB NOT NULL DEFAULT '[]'::jsonb,
  required_evidence_fields JSONB NOT NULL DEFAULT '[]'::jsonb,
  applicable_invariants JSONB NOT NULL DEFAULT '[]'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL,
  auth_limit JSONB NOT NULL,
  compensation_supported BOOLEAN NOT NULL DEFAULT FALSE,
  compensation_capability TEXT,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_contracts_tenant ON cck_contracts (tenant_id);

-- 15. Contract Executions (Idempotency Enforced)
CREATE TABLE IF NOT EXISTS cck_contract_executions (
  execution_id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  capability TEXT NOT NULL,
  target TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  command TEXT NOT NULL,
  parameters JSONB NOT NULL DEFAULT '{}'::jsonb,
  state TEXT NOT NULL,
  external_status_verified BOOLEAN NOT NULL DEFAULT FALSE,
  external_check_status TEXT,
  compensation_supported BOOLEAN NOT NULL DEFAULT FALSE,
  result_evidence JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (contract_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_cck_contract_exec_tenant ON cck_contract_executions (tenant_id);
CREATE INDEX IF NOT EXISTS idx_cck_contract_exec_contract ON cck_contract_executions (contract_id);

-- 16. Agent Mandates
CREATE TABLE IF NOT EXISTS cck_mandates (
  mandate_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  name TEXT NOT NULL,
  principal JSONB NOT NULL,
  allowed_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
  allowed_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
  spending_limits JSONB NOT NULL,
  merchant_restrictions JSONB NOT NULL,
  destination_restrictions JSONB NOT NULL,
  time_limit JSONB NOT NULL,
  status TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_mandates_tenant ON cck_mandates (tenant_id);

-- 17. Whop Tenant Subscriptions
CREATE TABLE IF NOT EXISTS cck_subscriptions (
  subscription_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL,
  plan_key TEXT NOT NULL,
  plan_tier TEXT NOT NULL,
  billing_cycle TEXT NOT NULL,
  status TEXT NOT NULL,
  whop_membership_id TEXT,
  whop_payment_id TEXT,
  whop_plan_id TEXT,
  whop_checkout_id TEXT,
  manage_url TEXT,
  current_period_start TIMESTAMPTZ,
  current_period_end TIMESTAMPTZ,
  cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
  last_event_timestamp_ms BIGINT NOT NULL DEFAULT 0,
  last_event_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_cck_subs_membership ON cck_subscriptions (whop_membership_id) WHERE whop_membership_id IS NOT NULL;

-- 18. Billing History Ledger (Append-Only)
CREATE TABLE IF NOT EXISTS cck_billing_history (
  history_id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  webhook_id TEXT,
  event_type TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT,
  plan_id TEXT,
  plan_tier TEXT NOT NULL,
  billing_cycle TEXT NOT NULL,
  amount_usd DOUBLE PRECISION,
  currency TEXT NOT NULL,
  status TEXT NOT NULL,
  membership_id TEXT,
  payment_id TEXT,
  checkout_id TEXT,
  occurred_at TIMESTAMPTZ NOT NULL,
  processed_at TIMESTAMPTZ NOT NULL,
  summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cck_billing_hist_tenant ON cck_billing_history (tenant_id, processed_at DESC);

-- 19. Processed Webhooks (Idempotency & Replay Deduplication, Append-Only)
CREATE TABLE IF NOT EXISTS cck_processed_webhooks (
  dedup_key TEXT PRIMARY KEY,
  webhook_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  tenant_id TEXT,
  occurred_at_ms BIGINT NOT NULL,
  processed_at TIMESTAMPTZ NOT NULL,
  outcome TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cck_webhooks_id ON cck_processed_webhooks (webhook_id);

-- 20. Checkout Attempts
CREATE TABLE IF NOT EXISTS cck_checkout_attempts (
  checkout_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  plan_key TEXT NOT NULL,
  whop_plan_id TEXT NOT NULL,
  purchase_url TEXT NOT NULL,
  status TEXT NOT NULL,
  sandbox BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cck_checkout_tenant ON cck_checkout_attempts (tenant_id);

-- 21. Extended Governance, Assurance & Intelligence Collections
-- Preserves exact field structures for remaining CCK collections with explicit tenant & global scoping.
CREATE TABLE IF NOT EXISTS cck_collection_records (
  collection_name TEXT NOT NULL,
  record_id TEXT NOT NULL,
  tenant_id TEXT,
  is_global BOOLEAN NOT NULL DEFAULT FALSE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (collection_name, record_id)
);
CREATE INDEX IF NOT EXISTS idx_cck_coll_tenant_order ON cck_collection_records (collection_name, tenant_id, sort_order);
