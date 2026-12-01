# CCK — Production Data Backup & Reconciliation Report

**Backup Artifact:** `/tmp/cck_prod_recovery_backup.json` (AES-256-GCM encrypted payload)  
**Source Observed (Read-Only):** `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app`  
**Backup Status:** `PARTIAL_BLOCKED`  
**Production Modification Policy:** Zero writes, zero mutations, and zero redeployments were performed against live Cloud Run.

---

## 1. Captured Live Snapshot Manifest Summary

Executed via `src/cli/migrate_postgres.ts backup-live` (`AES-256-GCM`, SHA-256 payload digest `730726e17c08b9e049e8f8ebd074969b7fa3791dc33d6945d76ccbbbf1883824`):

| Collection | Live Production Count / `/api/v1/system/status` | Captured in Backup | Reconciliation Status |
| --- | --- | --- | --- |
| `projects` | `4` | `4` | Reconciled |
| `agents` | `3` | `3` | Reconciled |
| `facts` | `11` | `11` | Reconciled |
| `evidenceList` | `4` | `4` | Reconciled |
| `dependencies` | `4` | `4` | Reconciled |
| `policies` | `3` | `3` | Reconciled |
| `pendingApprovals` | `1` | `1` | Reconciled |
| `auditLedger` | `62` (`54` real + `8` demo) | `62` | Reconciled |
| `receipts` | `62` expected from audit events | `50` | **PARTIAL (`50`-row endpoint cap without pagination on legacy `v0.1.0`)** |
| `contracts` / `contractExecutions` | `2` / `4` | `2` / `4` | Reconciled |
| `mandates` | `2` | `2` | Reconciled |
| `skills` / `skillImpactReceipts` | `6` / `1` | `6` / `1` | Reconciled |
| `incidents` / `conflicts` / `revalidations` | `2` / `1` / `1` | `2` / `1` / `1` | Reconciled |
| `delegations` / `budgets` / `mcpServers` | `5` / `5` / `2` | `5` / `5` / `2` | Reconciled |
| `apiKeysMetadata` | `3` | `3` (metadata only) | **Key hashes unrecoverable via HTTP** |
| `users` | Unknown (`HTTP 404` export) | `0` | **UNRECOVERABLE via HTTP** |
| `sessions` | Unknown (`HTTP 404` export) | `0` | **UNRECOVERABLE via HTTP** |
| `subscriptions` | Unknown (`HTTP 404` on `v0.1.0`) | `0` | **UNRECOVERABLE via HTTP** |

---

## 2. Why Full Reconciliation Is Partially Blocked Without Container Access

1. The legacy `v0.1.0` Cloud Run revision exposes no authenticated full-store JSON export endpoint for password hashes (`users`), session hashes (`sessions`), SHA-256 `apiKeys` hashes, or Whop `subscriptions`.
2. Its `/api/v1/receipts` endpoint hard-caps responses at `50` records without `limit`/`offset` pagination (`12` older receipts are omitted from HTTP reads).
3. Local workspace `data/cck_storage.json` represents local dev/test state and **not** the live `europe-west2` container state.

---

## 3. Required Cutover Protocol Before Replacing `europe-west2` Cloud Run

1. **Extract Live Container Store Directly (GCP Owner Action):** Copy the container's `data/cck_storage.json` / SQLite WAL artifact directly from the running `europe-west2` revision (`838742268934`) or verify with stakeholders whether those `4` projects and `62` audits are smoke/demo artifacts safe to archive rather than migrate.
2. **Import into Supabase PostgreSQL:** Run `npx tsx src/cli/migrate_postgres.ts import --file <extracted_or_decrypted_backup>` once `SUPABASE_DB_URL` is configured, then verify row-count parity (`projects`, `users`, `api_keys`, `facts`, `audit_ledger`, `receipts`, `subscriptions`) before shifting Cloud Run traffic.
3. **Pagination Fix Already Implemented in `v0.2.0`:** The remediated `server.ts` now supports `limit` (`1..200`) + `offset` + `X-Total-Count` on `/api/v1/receipts` and `/api/v1/audits`, eliminating the `50`-row truncation cliff.
