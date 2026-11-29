# CCK — Deployment Safety Checklist

**Gate Policy:** Zero data-loss tolerance. Never deploy, publish, or claim migration success without verified backup and durable storage tests.

---

## Pre-Deployment Safety Gates (1–10)

| Gate | Requirement | Status | Verified Evidence / Exact Blocker |
| --- | --- | --- | --- |
| **1** | Live production data protected / backed up before redeploy | `BLOCKED` | Live Cloud Run (`europe-west2`) holds `4` projects, `11` facts, `54` real audits, `1` pending approval in ephemeral JSON storage. No admin full-DB export endpoint or GCP/container access exists to back it up safely. |
| **2** | Ephemeral JSON storage disabled as primary persistence in production | `FAIL` | `server.ts` still persists exclusively to `data/cck_storage.json` (`loadDatabase()` / `persistDatabase()`). Blocked on Firebase Admin SDK ownership & IAM confirmation. |
| **3** | Durable Firestore persistence verified for all server collections | `BLOCKED` | Pending confirmation whether `intense-chimera-50z9n` is User-owned vs Starter Tier and granting `roles/datastore.user` to preview/Cloud Run service accounts. |
| **4** | Data survives server restart cleanly | `PARTIAL (LOCAL ONLY)` | Verified across local Node restarts with `CCK_DATA_FILE`, **NOT** verified on durable Firestore across Cloud Run container restarts. |
| **5** | Two separate server instances read/write consistent shared state | `FAIL` | Local `data/cck_storage.json` is single-instance local disk; shared Firestore backend not yet connected/verified. |
| **6** | Agent API key hashes (`cck_live_...`) persist & authenticate across restarts | `PARTIAL (LOCAL ONLY)` | Persists locally in `data/cck_storage.json`, **not** yet persisted in Firestore (`apiKeys` collection not in `firestore.rules` or server store). |
| **7** | Decision receipts, audit hash chain & approvals persist without tampering | `PARTIAL (LOCAL ONLY)` | SHA-256 chain & HMAC receipts pass locally (`134/134` tests), but server-side Firestore persistence is not yet active. |
| **8** | Whop subscription & webhook deduplication survive restarts without re-grant/downgrade | `PARTIAL (LOCAL ONLY)` | Sandbox lifecycle verified locally; `subscriptions`, `billingHistory`, and `processedWebhooks` are not yet persisted in Firestore. |
| **9** | Cross-tenant isolation enforced at DB/service layer | `PASS (APP) / BLOCKED (SERVER FIRESTORE)` | Server API enforces tenant isolation (`134/134` tests passing); `firestore.rules` enforces client `owner_uid` isolation for `users`, `workspaces`, `projects`, `agents`, `facts`, `evidence`, `receipts`, `audit_events`. |
| **10** | Full MCP + REST + UI + billing regression tests pass after migration | `BLOCKED` | Baseline workspace build, lint, and `134/134` tests passed prior to storage migration; cannot pass post-migration until durable Firestore backend & migration utility are implemented and verified. |

---

## Configuration & Secret Preservation Check

- `firebase-applet-config.json`: Preserved intact (`projectId: intense-chimera-50z9n`, `firestoreDatabaseId: ai-studio-cckaiagentaction-9ba683bf-f78d-44d8-8e6e-6a6928144f33`).
- `firestore.rules` & `firebase-blueprint.json`: Preserved unmodified; `deploy_firebase` was **not** invoked.
- Environment & secrets in sandbox: `GOOGLE_RUNTIME`, `K_SERVICE`, `K_REVISION`, `NODE_ENV` present; no `WHOP_*`, `CCK_SIGNING_SECRET`, or `GOOGLE_APPLICATION_CREDENTIALS` keys exposed or overwritten.
- Production Cloud Run service (`https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app`): Untouched (no deploy or data modification executed).

---

**FINAL DECISION:** `BLOCKED — production data backup or migration is not safe.`
