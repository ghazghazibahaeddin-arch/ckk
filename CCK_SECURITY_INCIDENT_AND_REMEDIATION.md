# CCK — Security Incident & Remediation Report

**Target Assessed:**
- **Live Cloud Run Production (`https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/`)**: Untouched by policy; still runs historical `v0.1.0` on `durable_file_backed_json`.
- **Remediated Codebase (Local Dev & Staging Candidate, `v0.2.0`)**: Verified on `http://127.0.0.1:3000`.

---

## 1. Confirmed Live Production Exposures (Read-Only Observation)

1. **Unauthenticated Tenant Data Exposure on Legacy Revision (`v0.1.0`):**
   - Live `europe-west2` revision returned JSON payloads without credentials on `/api/v1/projects`, `/api/v1/agents`, `/api/v1/facts`, `/api/v1/evidence`, `/api/v1/policies`, `/api/v1/contracts`, `/api/v1/mandates`, `/api/v1/approvals`, `/api/v1/audits`, and `/api/v1/receipts` (`4` projects, `11` facts, `54` real audits + `8` demo audits, `1` pending approval).
   - Unauthenticated `/api/v1/analytics/adoption` previously exposed global `active_projects_count`.
2. **Ephemeral Persistence Risk on Live Container:**
   - Live Cloud Run reports `persistence: "durable_file_backed_json"` (`SQLite WAL & File-Backed JSON Store`), meaning revision replacement without an out-of-band backup discards container-local state.

---

## 2. Remediations Implemented & Verified in Current Codebase (`server.ts`, `src/App.tsx`, `src/storage/`)

| Finding | Remediation Applied | Verification Evidence |
| --- | --- | --- |
| **Strict Fail-Closed Route Auth & Cross-Tenant Isolation** | All tenant workspace routes (`/api/v1/projects`, `/agents`, `/facts`, `/entities`, `/evidence`, `/policies`, `/contracts`, `/mandates`, `/approvals`, `/audits`, `/receipts`, `/mcp`) require verified `cck_sess_` cookies/tokens or scoped `cck_live_` API keys (`401` / `403`). Cross-tenant `x-tenant-id` or body overrides are rejected with `403`. | `npm test` (`156/156` pass), Gemini Scenario H (`HTTP 403`) |
| **Hardcoded Webhook Default Secret Fallback** | Removed `'cck_whsec_live_default'` fallback from `POST /api/v1/webhooks/ingest`. Unauthenticated HMAC calls now fail closed (`503 WEBHOOK_SECRET_NOT_CONFIGURED` in production or `401 INVALID_SIGNATURE` + Dead-Letter Queue capture). | `tests/ts_tests/release_security_and_integration.test.ts` + `CCK_WEBHOOK_SECRET` verification |
| **`?redact=false` Data Exposure Bypass** | Removed the unredacted escape hatch on `GET /api/v1/receipts`, `GET /api/v1/receipts/:id`, and `GET /api/v1/receipts/:id/export`. `redactObject(...)` is always enforced server-side. Updated `src/App.tsx` to remove `?redact=false` and show **Server-Enforced Redaction Active**. | `tests/ts_tests/release_security_and_integration.test.ts` + Playwright UI check |
| **Authorized Receipt Share Link Minting** | Added `POST /api/v1/receipts/:id/share` gated by `requireAuth(ALL_AUTH_ROLES, 'receipts:read')` and tenant ownership checks (`403` on cross-tenant access). | `release_security_and_integration.test.ts` + Playwright Share Link check |
| **Global Adoption Count Leak** | Fixed `GET /api/v1/analytics/adoption` to return `active_projects_count: 0` when unauthenticated and tenant-scoped counts when authenticated. | `release_security_and_integration.test.ts` |
| **Unbounded List Endpoints** | Enforced bounded pagination (`limit` `1..200`, default `50`; `offset >= 0`) and `X-Total-Count` headers on `/api/v1/receipts` and `/api/v1/audits`. | Live HTTP check (`x-total-count: "1"`) + regression tests |
| **Least-Privilege API Key Scopes, Rotation & Revocation** | Scopes (`gate:evaluate`, `mcp:invoke`, `evidence:write`, `receipts:read`, `agent:heartbeat`, `*`) enforced at API and MCP layers; plaintext keys shown once (`SHA-256` stored); rotation revokes prior key cleanly. | Gemini F (`403`), Gemini G (`403`), Playwright Rotate & Revoke |
| **SSRF, Prompt Injection, Destructive Command & Idempotency Guards** | Evaluated before idempotency replay; blocks alternative IP encodings (`0x7f000001`, `2130706433`, `127.1`, `[::1]`, RFC1918), blocks destructive commands, enforces `409 IDEMPOTENCY_KEY_CONFLICT` on altered payload replay. | `security_red_team_regression.test.ts` + Gemini I, J |
| **Security Telemetry, Alerts & Correlation IDs** | Added `X-Correlation-Id` propagation on every response and sanitized supervisor-only `GET /api/v1/security/events` & `/api/v1/security/alerts` (redacts `cck_live_*`/`cck_sess_*`, flags repeated auth failures). | Live API check + regression tests |
| **Cookie Session Hygiene & CSRF** | Browser tokens removed from `localStorage` (`HttpOnly` cookie session restored via `/api/v1/auth/me` with CSRF `X-Requested-With`/Origin guard). | `npm test` + Playwright |

---

## 3. Supply-Chain & Residual Advisories

- `bun audit` reports **`6` transitive advisories** in upstream dependencies:
  - `@grpc/grpc-js` (pinned via `firebase` client SDK; not invoked by server runtime).
  - `cross-spawn`, `glob`, `minimatch`, `serialize-javascript` (build-time dev dependencies under `vite-plugin-pwa` > `workbox-build`).
- **Live Cloud Run Remediation Gate:** Until the remediated `v0.2.0` build (with `SUPABASE_DB_URL`, `CCK_SIGNING_SECRET`, `CCK_HMAC_SECRET`, and `CCK_WEBHOOK_SECRET`) is deployed to `europe-west2`, public exposure remains active on the legacy `v0.1.0` Cloud Run revision.
