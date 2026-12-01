-- CCK (Causal Continuity Kernel) — Migration 003: API Key Lifecycle & Scopes
-- Adds scoped permissions, last_used_at activity timestamp, key rotation lineage, and revocation timestamp.

ALTER TABLE cck_api_keys
  ADD COLUMN IF NOT EXISTS scopes JSONB NOT NULL DEFAULT '["*"]'::jsonb,
  ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS rotated_from_key_id TEXT,
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_cck_api_keys_active ON cck_api_keys (project_id, is_active);
