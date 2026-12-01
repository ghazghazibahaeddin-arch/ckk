# CCK — Supabase PostgreSQL Migration & Persistence Report

**Codebase Migration Readiness:** **VERIFIED (`8/8` PGlite PostgreSQL Tests Passing + CLI Migrations Verified)**  
**Live Remote Supabase Cutover Status:** **BLOCKED (`SUPABASE_DB_URL` Not Configured in Runtime Container)**

---

## 1. Runtime Environment Verification

Executing `npx tsx src/cli/migrate_postgres.ts status` and inspecting `GET /api/v1/info` (`readiness`) on the active `http://127.0.0.1:3000` dev runtime confirmed:
- `postgres_configured`: `false` (`SUPABASE_DB_URL` is unset in the dev container environment).
- Active dev storage mode: `Local JSON Store (Dev)` (`mode: "json"`, `sslRequired: false`).
- Fail-closed production behavior (`resolveStorageConfiguration()`): When `NODE_ENV=production` or `K_SERVICE` is set and `SUPABASE_DB_URL` is missing, CCK refuses silent fallback to ephemeral JSON storage and fails closed.

---

## 2. Canonical PostgreSQL Schema & Migrations Implemented

Three idempotent, checksum-verified SQL migrations live in `/migrations`:

| Migration | Verified Checksum (SHA-256) | Purpose |
| --- | --- | --- |
| `001_initial_schema.sql` | `bd31e4162f59973014a4a397284a1bcbef7a3af35ade6a3a16e2d1a52fce42e7` | Core relational tables (`users`, `sessions`, `workspaces`, `projects`, `agents`, `api_keys`, `facts`, `evidence`, `dependencies`, `policies`, `approvals`, `audit_ledger`, `receipts`, `subscriptions`, `processed_webhooks`, `cck_app_state`, `schema_migrations`). |
| `002_rls_and_immutability.sql` | `df88188090669cb636ef2dd0eb023ce074fb51dc3a12acf113dd9caec0ff1488` | Tenant Row-Level Security (`FORCE ROW LEVEL SECURITY`) for `cck_app_runtime` using `app.tenant_id`, plus append-only database triggers blocking `UPDATE`/`DELETE` on `audit_ledger`, `receipts`, `evidence`, `processed_webhooks`, and `billing_history`. |
| `003_api_key_lifecycle.sql` | `067b9521fda11b5d9bb907a66b33007d632a64bdecf50d5bee3c021c0ee7606e` | Scopes array (`scopes`), rotation lineage (`rotated_from_key_id`), `last_used_at`, and lifecycle audit indexing. |

---

## 3. Executed Database Tests (`tests/ts_tests/postgres_persistence.test.ts` + CLI)

Executed via `npx tsx --test tests/ts_tests/postgres_persistence.test.ts` (`8/8` pass, `0` fail) and `npx tsx src/cli/migrate_postgres.ts migrate --pglite-dir /tmp/cck_pglite_verify`:

1. **Fail-closed Config & Pooler Detection:** Verified Supabase transaction/session pooler detection, SSL validation, and DSN credential redaction.
2. **Idempotent Schema Migrations & Tamper Detection:** Confirmed `001`–`003` apply cleanly and checksum mismatches abort execution.
3. **PostgreSQL Row-Level Security (RLS):** Verified cross-tenant `SELECT`, `UPDATE`, and `DELETE` queries under `cck_app_runtime` are strictly isolated by tenant context.
4. **Append-Only Immutability Triggers:** Verified PostgreSQL rejects `UPDATE` and `DELETE` on `audit_ledger`, `receipts`, `evidence`, `processed_webhooks`, and `billing_history`.
5. **Process Restart Persistence:** Hydrated projects, auth users, scoped API keys, MCP sessions, Action Gate verdicts, human approvals, tamper-evident audit chains, and Whop billing across simulated OS process restarts against PostgreSQL (`PGlite`).
6. **Multi-Instance Concurrency:** Verified two concurrent server/store instances sharing one PostgreSQL backend observe projects, facts, and API keys immediately.
7. **Encrypted Backup Verification & Import:** Verified AES-256-GCM backup decryption and idempotent reconciliation into PostgreSQL.
8. **SSL & Retry Resilience:** Verified `?sslmode=require` SSL parameter handling and transient connection retry backoff without credential leakage.

---

## 4. Required Steps to Complete Live Supabase Cutover

1. Provision/set `SUPABASE_DB_URL` (transaction or session pooler PostgreSQL URI) in Cloud Run Secrets (alongside `CCK_SIGNING_SECRET`, `CCK_HMAC_SECRET`, and `CCK_WEBHOOK_SECRET`).
2. Run `npx tsx src/cli/migrate_postgres.ts migrate` against the target Supabase database to verify `001`–`003` applied cleanly.
3. Run `npx tsx src/cli/migrate_postgres.ts import --file <container_or_encrypted_backup>` to reconcile recovered records.
4. Confirm `GET /api/v1/info` reports `readiness.postgres_configured: true` and `"PostgreSQL"` persistence after rollout.
