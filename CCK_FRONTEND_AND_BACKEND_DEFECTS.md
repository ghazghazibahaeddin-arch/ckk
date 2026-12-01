# CCK — Frontend & Backend Defects Found and Resolved

**Verification Scope:** Backend (`server.ts`, `src/governance/`, `src/api_docs.ts`, `src/agent_validation/`), Frontend (`src/App.tsx`, `src/components/ConnectAgentHubView.tsx`), Playwright headless QA (`1440x900`, `768x1024`, `390x844` in Dark & Light modes), and `npm test` (`156/156`).

---

## Defects Discovered & Fixed During Audit

| # | Area | Defect Found | Root Cause & Fix Applied | Verification |
| --- | --- | --- | --- | --- |
| **1** | Backend Security | `POST /api/v1/webhooks/ingest` fell back to hardcoded secret `'cck_whsec_live_default'` when `CCK_WEBHOOK_SECRET` was unset | Removed fallback string completely; route fails closed (`503 WEBHOOK_SECRET_NOT_CONFIGURED` in prod or `401 INVALID_SIGNATURE` + DLQ entry when unset). | `release_security_and_integration.test.ts` |
| **2** | Backend Security & UI | `GET /api/v1/receipts`, `/:id`, and `/:id/export` allowed `?redact=false` to disable secret masking; UI `App.tsx` sent `?redact=false` and had a dead client toggle | Enforced server-side `redactObject(...)` unconditionally on all receipt reads/exports; removed `?redact=false` from `App.tsx`; replaced dead toggle with **Server-Enforced Redaction Active** indicator. | `release_security_and_integration.test.ts` + Playwright Receipts modal |
| **3** | Backend & UI Feature | Receipt modal **Share Link** copied an unauthenticated/unsliced URL instead of minting an authorized verification token | Added `POST /api/v1/receipts/:id/share` (`receipts:read` scope + cross-tenant `403` guard) returning `{ share_path }` and wired `App.tsx` Share Link button to it. | `release_security_and_integration.test.ts` + Playwright Share Link |
| **4** | Backend Security | `GET /api/v1/analytics/adoption` leaked global `active_projects_count` to unauthenticated callers | Scoped response to return `0` when unauthenticated and caller tenant count when authenticated. | `release_security_and_integration.test.ts` |
| **5** | Backend API Scalability | `GET /api/v1/receipts` and `/api/v1/audits` returned unbounded lists without pagination metadata | Added `limit` (`1..200`, default `50`), `offset >= 0`, and `X-Total-Count` response header. | Live HTTP pagination test (`x-total-count`) |
| **6** | Backend API | Missing dedicated `GET /api/v1/entities` endpoint documented for entity & precondition inspection | Implemented authenticated tenant-scoped `GET /api/v1/entities` summarizing tracked entities, facts, and dependencies. | Live API verification |
| **7** | Observability & Security | No request correlation headers or sanitized security telemetry/alert endpoints | Added `X-Correlation-Id` middleware + sanitized security event tracker (`GET /api/v1/security/events`, `/api/v1/security/alerts` restricted to supervisors). | Live HTTP telemetry check |
| **8** | Frontend UX & Docs | Missing integrated API docs portal and OpenAPI schema; deprecated `'gemini-1.5-flash'` default string in `server.ts` | Built `src/api_docs.ts` (`GET /api/v1/openapi.json` & `GET /api-docs`), excluded `/api-docs` from SPA fallback, added Tab D **API Docs & Schemas** in `ConnectAgentHubView.tsx`, updated model alias in `server.ts`. | Playwright `/api-docs` (`200`) + `ConnectAgentHubView` Tab D |
| **9** | Frontend Mobile & Footer | Light-mode mobile hamburger button had low contrast (`slate-400` on light header); footer DB label hardcoded static string | Updated mobile menu button contrast classes for Light/Dark modes and synced footer badge dynamically with `systemStatus.database`. | Playwright Tablet & Mobile Light Mode (`0` horizontal overflow) |
| **10** | AI Runner & SDK Check | Deprecated fallback in `examples/sdk_consumer_example.ts` checked `status === 201` (endpoint returns `200`); Gemini runner hit `gemini-4-hydrogen` free-tier `429`/`503` without retry | Updated example assertion (`res.ok`); added exponential backoff retry + `gemini-3.1-flash-lite` default and `REVALIDATE` support in `gemini_agent_runner.ts`. | `examples/sdk_consumer_example.ts` (`PASSED`) + Gemini `10/10` (`PASSED`) |

---

## Expected / Benign Dev Console Observation Noted in Playwright

- Visiting `http://127.0.0.1:3000` unauthenticated triggers an expected `401` on `GET /api/v1/auth/me` before sign-in/sandbox creation.
- Vite dev HMR client (`@vite/client`) logs a benign CSP WebSocket notice on port `24678` because HMR is disabled in this environment (`vite.config.ts`). Zero React `pageerror` exceptions and zero HTTP `500` responses occurred across the entire browser QA flow.
