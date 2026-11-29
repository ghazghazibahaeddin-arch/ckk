# CCK — Persistent Storage Migration Report

**Status:** `BLOCKED`  
**Firebase Project Configured (`firebase-applet-config.json`):** `intense-chimera-50z9n` (Project Number `838742268934`)  
**Firestore Named Database Configured:** `ai-studio-cckaiagentaction-9ba683bf-f78d-44d8-8e6e-6a6928144f33`  
**Active Server Persistence (`server.ts`):** Synchronous in-memory `dbState` serialized to ephemeral local JSON (`data/cck_storage.json` / `CCK_DATA_FILE`)

---

## 1. Local JSON Storage Inspection (`data/cck_storage.json`)

### Read & Write Path Audit (`server.ts`)
- **Path Resolution (`server.ts:404–410`):** `DATA_FILE` defaults to `<cwd>/data/cck_storage.json` (overridable via `CCK_DATA_FILE`).
- **Load on Boot (`loadDatabase()`, `server.ts:1344–1467` & `1853`):** Reads `DATA_FILE` synchronously via `fs.readFileSync`, initializes missing arrays via `getInitialCleanDatabase()`, and seeds default templates when empty.
- **Write (`persistDatabase()`, `server.ts:1842–1850`):** Atomically serializes the entire `dbState` object (`JSON.stringify(dbState, null, 2)`) to a temporary file and renames it over `DATA_FILE` (`fs.renameSync(tmpFile, DATA_FILE)`). Called across 100+ mutation sites in `server.ts`.
- **Client `localStorage` Check (`src/App.tsx`):** Stores only `cck_sandbox_uid` (non-secret sandbox identifier). Session tokens (`cck_session` HttpOnly cookie) and agent API keys are **not** persisted in `localStorage`.

### Exact Storage Schema (`CCKDatabaseSchema`, `server.ts:634–718`) & Workspace Baseline Counts
Workspace `data/cck_storage.json` (`317,875` bytes) holds **clean seeded templates only** (`0` runtime users, keys, facts, audits, receipts, or subscriptions):

| Domain | Collections / Keys in `CCKDatabaseSchema` | Workspace Count | Critical Data & Feature Dependencies |
| --- | --- | --- | --- |
| **Auth & Tenancy** | `users`, `sessions`, `workspaces`, `projects`, `agents`, `apiKeys` | `0` each | Scrypt `password_hash`, SHA-256 `token_hash` (`cck_sess_`), SHA-256 `key_hash` (`cck_live_`), tenant isolation, RBAC, agent heartbeats, MCP Streamable HTTP auth |
| **Action Gate & Integrity** | `facts`, `evidenceList`, `dependencies`, `policies` (`3` seeded), `pendingApprovals`, `auditLedger`, `receipts`, `lastChainHash` (`string`) | `0` runtime (`3` policies) | Zero-Bypass Action Gate verdicts, precondition drift checks, human approvals, SHA-256 tamper-evident audit chain, HMAC-signed Decision Receipts |
| **Assurance Engine** | `contracts` (`1`), `contractExecutions` (`1`), `factHistory`, `conflicts`, `revalidations`, `mandates` (`1`), `skills` (`4`), `skillImpactReceipts`, `incidents` (`1`), `correctionPacks` (`1`), `replayPacks` (`1`) | Seeded templates only | Execution contracts, compensation tracking, principal mandates, verified skills, incident replay packs |
| **Governance & Controls** | `delegations` (`1`), `budgets` (`2`), `mcpServers` (`1`), `capabilityEvidenceReceipts` (`1`), `killSwitches`, `circuitBreakers` (`1`), `alertWebhooks`, `webhookDeliveries`, `simulationRuns`, `ciGateReports` | Seeded templates only | Sub-agent delegation chains, USD/call budgets, upstream MCP registry, emergency kill switches, circuit breakers, signed alert webhooks |
| **Intelligence Batches 1–3** | `freshnessPolicies` (`2`), `changeSources`, `changeEvents`, `failedChangeEvents`, `semanticDiffs`, `dependencyNodes`, `dependencyEdges`, `invalidationCascades`, `toolIdentities`, `toolDrifts`, `permissionGrants`, `mcpUpstreams`, `mcpGatewayInvocations`, `factObservations`, `conflictPolicies`, `conflictEvaluations`, `revalidationPlans`, `vaultSecrets`, `secretLeases`, `secretAccessLogs`, `invocationContexts`, `dataClassifications`, `dataFlowPolicies`, `dataFlowEvaluations`, `egressPolicies`, `egressReceipts`, `behaviorBaselines`, `behaviorDrifts`, `safeReplayPacks`, `sourceHealthProfiles`, `connectorHarnessReports`, `connectorSubmissions`, `sanitizedScanReports`, `prGuardianReports`, `trustProfiles`, `publisherClaims`, `adoptionAnalytics` (object) | `2` freshness policies + analytics object | Change radar, dependency cascades, MCP gateway proxy, ephemeral secret vault leases, data flow & egress guards, trust registry |
| **Whop Billing & Quotas** | `subscriptions`, `billingHistory`, `processedWebhooks`, `checkoutAttempts` | `0` each | Tenant Free/Pro entitlements, StandardWebhooks idempotency deduplication, plan quota enforcement |

---

## 2. Current Firestore Gap (`src/firebase.ts`, `firebase-blueprint.json`, `firestore.rules`)

- **Browser-Only Partial Sync:** `src/firebase.ts` writes only `users`, `projects`, `agents`, and `receipts` from the browser when signed in with Google Firebase Auth.
- **Server-Side Persistence Missing:** `server.ts` has **no** Firestore integration (`firebase-admin` / `@google-cloud/firestore` are not installed or configured). All `apiKeys`, `sessions`, `facts`, `evidenceList`, `dependencies`, `policies`, `pendingApprovals`, `auditLedger`, `contracts`, `mandates`, `subscriptions`, `processedWebhooks`, etc. are kept only on the container filesystem (`data/cck_storage.json`), which is **ephemeral on Cloud Run**.

---

## 3. Exact Migration Blockers Requiring Resolution Before Code Implementation

1. **Production Cloud Run Data Backup Blocker (Cannot Export Ephemeral Runtime State):**
   - Probing live Cloud Run (`https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/api/v1/system/status`) confirmed live runtime records absent from the workspace (`4` active projects, `11` tracked facts, `54` real audits + `8` demo audits, `1` pending approval) running on `"SQLite WAL & File-Backed JSON Store"` (`durable_file_backed_json`).
   - The deployed revision exposes **no** authenticated administrator-only full-database export API (no export for `users`, `sessions`, `apiKeys` hashes, `facts`, `dependencies`, `contracts`, `subscriptions`, etc.), and this sandbox has no Cloud Run container/filesystem or GCP deployer access (`gcloud` unavailable; container runs under `ais-sandbox@ais-europe-west1-73074eeb2ef74.iam.gserviceaccount.com`).
2. **Firebase Project Ownership & Admin SDK IAM Gate:**
   - Server-side Firestore access via `firebase-admin` requires confirming whether `intense-chimera-50z9n` (`838742268934`) is a **User-owned Google Cloud/Firebase project** (with Cloud Billing & IAM enabled) or a **Google-hosted Starter Tier project** (where server-side Admin SDK Firestore writes are unsupported).
   - If user-owned, IAM role `roles/datastore.user` must be granted to:
     - Preview runtime SA (`ais-sandbox@ais-europe-west1-73074eeb2ef74.iam.gserviceaccount.com`) for integration verification, and
     - Production Cloud Run runtime SA on project `838742268934` (`europe-west2`).
3. **Migration Utility & Multi-Instance Validation Pending Unblock:**
   - Once production data is safely backed up by an authorized administrator and project ownership/IAM is confirmed, `server.ts` must switch to durable Firestore persistence (failing closed in production if Firestore is unavailable), paired with an idempotent AES-256-GCM migration utility, `firestore.rules` / `firestore.indexes.json` alignment, and multi-instance restart verification.
