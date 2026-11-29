# CCK — Production Data Backup Report

**Status:** `BLOCKED — PRODUCTION BACKUP NOT POSSIBLE FROM THIS ENVIRONMENT`  
**Target Production Service:** `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app`  
**Secret Safety:** Verified — zero API keys, password hashes, session tokens, or customer PII were accessed, logged, or stored.

---

## 1. Evidence of Live Production Runtime Data Absent from Workspace

Read-only verification against live Cloud Run (`GET /api/v1/health`, `GET /api/v1/info`, `GET /api/v1/system/status`) vs workspace `data/cck_storage.json`:

| Metric / Storage Indicator | Live Cloud Run (`europe-west2`) | Workspace `data/cck_storage.json` | Data Loss Risk on Redeploy |
| --- | --- | --- | --- |
| Active Persistence Backend | `"durable_file_backed_json"` / `"SQLite WAL & File-Backed JSON Store"` | Local JSON file (`317,875` bytes) | **HIGH — ephemeral container filesystem** |
| `active_projects_count` | `4` | `0` | Lost on container replacement |
| `total_facts_tracked` | `11` | `0` | Lost on container replacement |
| `total_audits` (non-demo) | `54` | `0` | Lost on container replacement |
| `demo_audits_count` | `8` | `0` | Lost on container replacement |
| `pending_approvals_count` | `1` | `0` | Lost on container replacement |
| `audit_chain_verified` | `true` | `true` (empty chain) | Chain history lost |

**Conclusion:** The workspace `data/cck_storage.json` is **not** a copy or backup of live production data. Replacing the Cloud Run revision now would permanently destroy live container state (`4` projects, `11` facts, `54` audits, `1` pending approval, plus any associated `users`, `sessions`, `apiKeys` hashes, `agents`, `evidenceList`, `dependencies`, `receipts`, `contracts`, `mandates`, and `subscriptions`).

---

## 2. Authenticated Full-Database Export Feasibility Check

1. **No Authenticated Admin Full-Export Endpoint on Live Revision:**
   - The deployed Cloud Run revision exposes no administrator-only full-store backup route (there is no export endpoint covering `users`, `sessions`, `apiKeys` key hashes, `facts`, `evidenceList`, `dependencies`, `policies`, `pendingApprovals`, `receipts`, `contracts`, `mandates`, `delegations`, `budgets`, `vaultSecrets`, `subscriptions`, `billingHistory`, or `processedWebhooks`).
   - Existing partial endpoints (such as `/api/v1/audits/export`) export only a subset of audit rows and cannot produce a restorable tenant-complete snapshot (most critically omitting `apiKeys` hashes, `users`, `facts`, `dependencies`, and billing state).
2. **No Cloud Run Container / GCP Access from Sandbox:**
   - `gcloud` CLI is not installed in the sandbox environment.
   - Container metadata confirms execution under `ais-sandbox@ais-europe-west1-73074eeb2ef74.iam.gserviceaccount.com` (project `ais-europe-west1-73074eeb2ef74`), with no `GOOGLE_APPLICATION_CREDENTIALS`, no SSH/exec access to the `europe-west2` Cloud Run container (`838742268934`), and no administrator session credentials for live production.
3. **Firestore Database Probe (`intense-chimera-50z9n`):**
   - REST probe to `ai-studio-cckaiagentaction-9ba683bf-f78d-44d8-8e6e-6a6928144f33/documents/system/connection_probe` returned HTTP `404` (`NOT_FOUND` document, confirming DB existence). Server-side Admin SDK access to list/read Firestore collections is blocked pending confirmation of project ownership (`User-owned` vs `Starter Tier`) and IAM grant (`roles/datastore.user`).

---

## 3. Required Owner Actions Before Any Revision Replacement

1. **Do NOT republish or replace the live Cloud Run revision yet.**
2. Have a project administrator verify/export any needed live records from the current Cloud Run service (`europe-west2`, project `838742268934`) or inspect whether those `4` projects / `54` audits are smoke-test artifacts vs customer state that must be preserved.
3. If those live records must be preserved before replacement, deploy/run an authorized backup only with GCP project owner access (or add an authenticated encrypted export step after confirming whether any keys/users must survive cutover).
