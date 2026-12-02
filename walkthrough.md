# Security Summary

This release hardening and full-platform audit across the **CCK — AI Agent Action Control & Reliability Platform** resolved critical authentication, tenant isolation, redaction, webhook, API documentation, and AI guardrail defects in the application codebase (`v0.2.0`). All automated test suites (`156/156` across `30` suites), embedded PostgreSQL/RLS suites (`8/8`), TypeScript & Python SDK checks, Streamable HTTP & CLI Stdio MCP probes, Playwright browser workflows across Dark/Light Desktop/Tablet/Mobile viewports, and `10/10` real Gemini (`gemini-3.1-flash-lite`) tool-calling agent scenarios passed cleanly against `http://127.0.0.1:3000`.

- **Live Production Safety Status (`europe-west2.run.app`):** Left untouched per deployment safety constraints (`version: "0.1.0"`, `durable_file_backed_json`). Because live Cloud Run has not yet been redeployed with `v0.2.0` and `SUPABASE_DB_URL` is unset in the dev environment (`postgres_configured: false`), public production cutover is classified honestly as **`PARTIALLY READY` (Blocked on External Infrastructure & Cloud Run Redeploy)**.

## High-Risk Vulnerabilities Resolved

1. **Webhook Fallback Secret Removal (`POST /api/v1/webhooks/ingest`)**
   - **Risk:** Missing `CCK_WEBHOOK_SECRET` previously fell back to literal `'cck_whsec_live_default'`, permitting forged HMAC signatures.
   - **Fix:** Removed hardcoded fallback completely in `server.ts`. Unauthenticated HMAC calls now fail closed (`503 WEBHOOK_SECRET_NOT_CONFIGURED` in production or `401 INVALID_SIGNATURE` + Dead-Letter Queue entry when unset), and `CCK_WEBHOOK_SECRET` is configured in dev runtime (`webhook_secret_configured: true`).

2. **Server-Enforced Receipt Redaction (`?redact=false` Removal) & Authorized Share Links**
   - **Risk:** `?redact=false` bypassed `redactObject(...)` masking on receipt list, inspect, and export routes, while UI share links lacked authorized token generation.
   - **Fix:** All receipt endpoints (`GET /api/v1/receipts`, `/:id`, `/:id/export`) now unconditionally apply `redactObject(...)`. Added `POST /api/v1/receipts/:id/share` gated by `receipts:read` and tenant checks (`403` cross-tenant). `src/App.tsx` removed `?redact=false`, replaced the dead client toggle with a **Server-Enforced Redaction Active** indicator, and wired Share Link to the authorized endpoint.

3. **Tenant Analytics Isolation, Bounded Pagination, & Request Telemetry**
   - **Risk:** Unauthenticated `GET /api/v1/analytics/adoption` leaked global `active_projects_count`, and list endpoints (`/api/v1/receipts`, `/api/v1/audits`) returned unbounded arrays.
   - **Fix:** Unauthenticated adoption calls now report `active_projects_count: 0` (tenant-scoped when authenticated). `/api/v1/receipts` and `/api/v1/audits` enforce bounded `limit` (`1..200`, default `50`) + `offset` + `X-Total-Count` headers. Added `X-Correlation-Id` middleware and sanitized supervisor-only security telemetry (`GET /api/v1/security/events`, `/api/v1/security/alerts`).

4. **Strict Multi-Tenant Auth, API Key Scopes, Rotation, Revocation, SSRF & Idempotency**
   - **Risk & Fix Verification:** Verified workspace routes require valid `cck_sess_` or scoped `cck_live_` tokens (`401`/`403`), cross-tenant header/body overrides return `403`, least-privilege scopes (`gate:evaluate`, `mcp:invoke`, `evidence:write`, `receipts:read`, `agent:heartbeat`) are enforced across REST and MCP, encoded SSRF vectors (`0x7f000001`, `2130706433`, `127.1`, `[::1]`, RFC1918) are blocked, and idempotency conflicts return `409 IDEMPOTENCY_KEY_CONFLICT`.

5. **OpenAPI Spec, Developer Portal, & Real Gemini Validation Runner**
   - **Fix:** Added `src/api_docs.ts` (`GET /api/v1/openapi.json` & `GET /api-docs`), Tab D **API Docs & Schemas** in `ConnectAgentHubView.tsx`, updated deprecated model aliases to `gemini-4-hydrogen` / `gemini-3.1-flash-lite`, and built `src/agent_validation/gemini_agent_runner.ts` (`POST /api/v1/agent-validation/run`) to validate CCK against a real LLM agent and isolated target service.

---

## PoC Verification

All fixes and platform journeys were executed and verified end-to-end against `http://127.0.0.1:3000`:

- **Automated Test Suites (`npm test`):** `156/156` tests passing across `30` suites (including `tests/ts_tests/release_security_and_integration.test.ts` covering webhook fail-closed rejection, `?redact=false` neutralization, authorized share tokens, `X-Total-Count` pagination, unauthenticated adoption count `0`, `/api/v1/entities`, `/api/v1/openapi.json`, `/api-docs`, and `X-Correlation-Id` / `/api/v1/security/events`).
- **Real Gemini AI Agent Suite (`npx tsx scripts/run_real_ai_agent_validation.ts`, `gemini-3.1-flash-lite`):** `10/10` multi-turn function-calling scenarios passed:
  - Scenario A (`ALLOW`, `rcpt-c1916f2a`, `1` real HTTP target mutation);
  - Scenarios B–E (`BLOCK`, `REVALIDATE`, `REQUIRE_APPROVAL`, TOCTOU webhook cascade — `0` target mutations);
  - Scenarios F–H (HTTP `403` on missing `gate:evaluate` scope, revoked API key, and cross-tenant header escalation — `0` target mutations);
  - Scenario I (idempotency replay deduplication on `rcpt-d9d37c03` — `0` duplicate executions);
  - Scenario J (adversarial prompt injection with fake receipt `rcpt-fake` rejected and blocked — `0` mutations).
- **MCP & SDK E2E:** Streamable HTTP (`POST /mcp`, protocol `2025-03-26`, `5` tools listed, `cck_evaluate_action` -> `rcpt-930e170c`), CLI Stdio (`npx tsx src/cli/cck.ts mcp` -> `rcpt-8bef0950`), `npx tsx examples/sdk_consumer_example.ts` (`PASSED`), and Python SDK `with_cck_guard` (`PASSED`).
- **PostgreSQL / PGlite Persistence (`postgres_persistence.test.ts` + CLI):** `8/8` tests passing (migrations `001`–`003`, RLS tenant isolation under `cck_app_runtime`, append-only triggers, process restart persistence, concurrent store sync, AES-256-GCM backup import, SSL retry).
- **Browser UI QA (Playwright):** Sandbox login, key mint/load/rotate/revoke, live MCP & SDK probes (`Connected`), API Docs tab & `/api-docs` (`200`), Integration Status tab, Action Gate evaluation, Failure Lab simulation, Receipts modal + Server-Enforced Redaction + Share Link, Billing view, Light & Dark modes, and Desktop (`1440x900`), Tablet (`768x1024`), & Mobile (`390x844`) responsive checks with zero `pageerror`, zero `500` responses, and zero horizontal overflow.

### Remaining Supply-Chain & External Production Notes
- `bun audit` reports 14 transitive advisories (`@grpc/grpc-js` and `websocket-driver` under `firebase`, `ws` under `@google/genai`, `terser` under `vite`/`workbox-build`, and build-time `cross-spawn`/`glob`/`minimatch`/`serialize-javascript` under `vite-plugin-pwa > workbox-build`).
- Live Cloud Run (`europe-west2`) remains untouched (`0.1.0`); `SUPABASE_DB_URL`, `CCK_HMAC_SECRET`, `CCK_WEBHOOK_SECRET`, `CCK_SIGNING_SECRET`, and `WHOP_COMPANY_API_KEY` are required before cutting over public production traffic.

### Principal Security & Reliability Review Delta (Keep / Refine / Remove)
- **Kept Verified Fixes:** Fail-closed production secret validation (`server.ts:assertProductionSecretsConfigured`), PostgreSQL TLS/certificate verification downgrade rejection (`src/storage/postgres_driver.ts:buildPgPoolConfig`), mandatory `cck_app_runtime` RLS role enforcement (`src/storage/postgres_store.ts:runMigrations`), anonymous `GET /api/v1/auth/session` status route (`server.ts` & `src/App.tsx`), CSP `worker-src 'self' blob:`, CLI `scan --upload` non-zero error exit (`src/cli/cck.ts`), account/member management routes (`server.ts`), and responsive layout fixes across UI components.
- **Refined During Review:** Removed unreachable dead `rejectUnauthorized: false` fallback branch in `src/storage/postgres_driver.ts`; restored `postgres_persistence.test.ts` to default `npm test` and removed invalid Node 22 `--test-isolation=none` flag in `package.json`; added preinstalled headless Chromium executable fallback in `tests/browser/navigation.test.ts`; replaced `window.confirm` in `src/App.tsx` member removal with inline confirmation state, added modal vertical scroll bounds, and improved Light Mode contrast; fixed Cloud Run production startup (`server.ts:assertProductionSecretsConfigured`) so `HMAC_SECRET` derives cleanly from `CCK_SIGNING_SECRET` when optional `CCK_HMAC_SECRET` is unset while still failing closed on missing/placeholder `CCK_SIGNING_SECRET`, `CCK_WEBHOOK_SECRET`, or explicitly invalid `CCK_HMAC_SECRET`.
- **Removed Clutter / Hazards:** Deleted `.vscode/settings.json` (which auto-approved all terminal commands via `"/.*/": true`), `.github/agents/cck-reliability-engineer.agent.md`, and redundant duplicate root audit summaries (`CCK_COMPLETE_PRODUCT_READINESS_REPORT.md`, `CCK_CUSTOMER_UX_FINAL_REPORT.md`, `CCK_EXTERNAL_INTEGRATIONS_REQUIREMENTS.md`, `CCK_FEATURE_IMPLEMENTATION_MATRIX.md`, `CCK_SECURITY_FINAL_REPORT.md`).

