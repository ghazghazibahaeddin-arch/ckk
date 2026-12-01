# CCK — Production Release Checklist & Honest Readiness Verdict

**Overall Release Readiness Classification:** **`PARTIALLY READY` (Application & Staging Verified; Public Production Cutover Blocked on External Infrastructure)**

---

## 1. Verified Pre-Release Engineering & QA Gates (PASSED in Local Dev/Staging)

| Gate | Command / Evidence | Outcome |
| --- | --- | --- |
| **TypeScript Compile & Type Check** | `tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit` | **PASSED (`0` errors)** |
| **Production Frontend & PWA Bundle** | `npm run build` (`vite build` + `dist/sw.js`) | **PASSED (`2.46s`)** |
| **Automated Test Suite** | `npm test` (`148` baseline + `8` new regression tests) | **PASSED (`156/156` across `30` suites)** |
| **PostgreSQL / PGlite Persistence & RLS Suite** | `npx tsx --test tests/ts_tests/postgres_persistence.test.ts` + `migrate_postgres.ts migrate --pglite-dir` | **PASSED (`8/8` + `001`–`003` migrations)** |
| **Real Gemini AI Agent Validation (`@google/genai`)** | `npx tsx scripts/run_real_ai_agent_validation.ts` (`gemini-3.1-flash-lite`) | **PASSED (`10/10` multi-turn scenarios)** |
| **TypeScript & Python SDK E2E Verification** | `npx tsx examples/sdk_consumer_example.ts` + Python `with_cck_guard` test | **PASSED** |
| **MCP Streamable HTTP & CLI Stdio Bridge** | Live `/mcp` (`initialize`, `tools/list`, `tools/call`) + `npx tsx src/cli/cck.ts mcp` | **PASSED** |
| **CLI Static Privacy-Safe Scanner** | `npx tsx src/cli/cck.ts scan . --format json` | **PASSED** |
| **Browser UI QA (Dark/Light, Desktop/Tablet/Mobile)** | Playwright E2E across Auth, Keys, MCP, SDK, API Docs, Status, Gate, Failure Lab, Receipts, Billing, `/api-docs` | **PASSED (`0` pageerrors, `0` 500s, `0` overflow)** |

---

## 2. External Blockers Preventing Immediate `PRODUCTION READY` Cutover

| # | Blocker | Current Observed State | Required Owner Action |
| --- | --- | --- | --- |
| **1** | **Legacy Live Cloud Run Revision (`europe-west2`)** | Untouched by policy; `GET /health` returns `version: "0.1.0"`, `persistence: "durable_file_backed_json"`, unauthenticated endpoints remain live until replaced. | Deploy hardened `v0.2.0` after backup & Supabase provisioning. |
| **2** | **`SUPABASE_DB_URL` Not Set in Runtime** | `GET /api/v1/info` reports `readiness.postgres_configured: false`; dev server runs on `Local JSON Store (Dev)`. | Provision Supabase PostgreSQL URL in Cloud Run secrets & run `migrate_postgres.ts migrate`. |
| **3** | **Production Data Recovery Coverage (`PARTIAL_BLOCKED`)** | `/tmp/cck_prod_recovery_backup.json` captured `4` projects, `11` facts, `62` audits, `50` receipts, etc., but `users`, `sessions`, `apiKeys` hashes, `subscriptions`, and >50 receipts require container filesystem access. | Extract container store from `europe-west2` (or confirm clean reset) and run `migrate_postgres.ts import`. |
| **4** | **Optional Production Env Secrets** | Dev runtime has `CCK_SIGNING_SECRET`, `CCK_WEBHOOK_SECRET`, and `GEMINI_API_KEY`; `CCK_HMAC_SECRET` (`hmac_secret_configured: false`) and `WHOP_COMPANY_API_KEY` are unset. | Configure `CCK_HMAC_SECRET`, `WHOP_COMPANY_API_KEY`, `WHOP_WEBHOOK_SECRET`, and Whop plan IDs in Cloud Run before paid upgrades. |
| **5** | **NPM Upstream Advisories (`bun audit`)** | `6` transitive advisories (`@grpc/grpc-js` via `firebase`; `cross-spawn`, `glob`, `minimatch`, `serialize-javascript` via `vite-plugin-pwa`). | Track upstream `firebase` / `vite-plugin-pwa` major upgrades. |

---

## 3. Release Sign-Off

The CCK application codebase (`v0.2.0`) is **verified ready for staging and release candidate deployment** once the Cloud Run secret provisioning (`SUPABASE_DB_URL`, `CCK_HMAC_SECRET`, `WHOP_*`) and container backup decision above are completed by the infrastructure owner.
