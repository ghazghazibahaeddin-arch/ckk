# CCK — Bugs Found and Fixed Log

Every defect listed below was independently reproduced during static code inspection, Playwright UI QA, SDK parity testing, or CLI testing, fixed cleanly in source, and re-verified after the fix.

---

### BUG-01: Capability Evaluation Probes Evicted Customer Receipts Globally
- **File:** `server.ts` (`mintDecisionReceipt`)
- **Symptom:** Running `POST /api/v1/agents/:id/evaluate-capability` (up to `200` internal probe evaluations) pushed entries into `dbState.receipts`, causing the global `200`-item slice limit to drop legitimate customer receipts belonging to the same or other tenants.
- **Fix:** Added `ephemeral?: boolean` option and skipped `dbState.receipts` persistence for `ephemeral` or `cap_eval_*` tenants; replaced the global `200`-item cap with a **per-tenant** `200`-receipt retention cap.
- **Verification:** `qa_stabilization_regression.test.ts` test #3 (`200` probes preserved anchor `rcpt-*` and isolated across tenants).

### BUG-02: Registration `displayName` Case Mismatch & `/api/v1/auth/me` Overwrite
- **File:** `server.ts` (`POST /api/v1/auth/register`, `resolveAuthContext`, `GET /api/v1/auth/me`)
- **Symptom:** `src/App.tsx` sent `{ displayName }` (camelCase), while `/api/v1/auth/register` only read `display_name` (snake_case). Additionally, `/api/v1/auth/me` returned `display_name: auth.username`, overwriting the user's real display name on page reload.
- **Fix:** Accepted `display_name || displayName` during registration, stored `displayName` in `AuthenticatedContext`, and returned `auth.displayName || auth.username` from `/api/v1/auth/me`.
- **Verification:** Playwright `displayNamePreservedAfterReload: true` + `qa_stabilization_regression.test.ts` test #1.

### BUG-03: Fail-Closed Action Gate Missing-Param & Exception Branches Dropped `tenant_id`
- **File:** `server.ts` (`evaluateActionGateCore`)
- **Symptom:** When `/api/v1/actions/evaluate` or `/api/v1/gate/evaluate` blocked a request for missing `capability`/`target` or internal exceptions, `recordAuditEntry` and `mintDecisionReceipt` omitted `reqTenant`, hiding blocked audit/receipt records from the tenant's ledger.
- **Fix:** Threaded `reqTenant` (`body?.tenant_id`) into both `recordAuditEntry` and `mintDecisionReceipt` in both fail-closed paths.
- **Verification:** `qa_stabilization_regression.test.ts` test #2.

### BUG-04: Cookie-Authenticated Sessions Blocked (`401`) on `POST /api/v1/webhooks/ingest`
- **File:** `server.ts` (`/api/v1/webhooks/ingest`)
- **Symptom:** Browser users signed in via HttpOnly `cck_session` cookie (after reload when in-memory bearer token was omitted) received `401 Unauthorized` when sending webhook events from UI because `hasAuthToken` only checked `Authorization` and `x-api-key` headers.
- **Fix:** Included `extractSessionCookie(req)` in `hasAuthToken` so `resolveAuthContext(req)` validates cookie sessions + CSRF headers (`X-Requested-With`).
- **Verification:** Playwright Journey B (`evStatus: 200`, `evRevokeStatus: 200`).

### BUG-05: TypeScript & Python SDK `getReceipt()` / `get_receipt()` Field Normalization & Missing `receipt_id`
- **Files:** `packages/cck-ts-sdk/src/{types.ts,client.ts}`, `packages/cck-python-sdk/cck_sdk/{models.py,client.py}`
- **Symptom:** Server receipts nest fields under `status`, `action`, `verdict`, `matched_policies`, `audit_ref`, and `proof`. Both SDKs' `DecisionReceipt` getters left flat fields (`decision`, `capability`, `target_resource`, `risk_score`, `receipt_hash`, `verified_chain_status`) undefined/empty; Python `get_receipt()` lacked `share_token` query support; Python `ExecutionVerdict` omitted `receipt_id`.
- **Fix:** Normalized nested fields in both SDKs, added `share_token` support in Python, added `receipt_id` to Python `ExecutionVerdict`, and rebuilt `packages/cck-ts-sdk/dist/`.
- **Verification:** `qa_stabilization_regression.test.ts` test #4, `/tmp/ext-ts-consumer`, and live Python parity check.

### BUG-06: Mixed Arabic Copy, Inaccurate `"SQLite WAL"` UI Telemetry, Missing `Escape` Close & Mobile `390px` Overflow
- **Files:** `src/App.tsx`, `src/firebase.ts`, `src/components/PWAInstallButton.tsx`, `src/components/AgentPlaygroundModal.tsx`, `src/components/unicorn/{TrustVerifierView,PolicyStudioCiView,PreflightSimulatorView,KillSwitchBreakerView}.tsx`
- **Symptom:** Remaining Arabic UI text appeared across auth/modals/unicorn tabs; header telemetry inaccurately displayed `"SQLite WAL"` / `"cck.db active"`; modals lacked `Escape` key closing and `aria-label`s; `<select>` lacked `aria-label`; long usernames (`sandbox_*@sandbox.cck.local`) caused `476px` horizontal overflow on `390px` mobile screens.
- **Fix:** Translated all remaining UI strings to English, corrected labels to `"Live Engine (JSON Store)"` / `"cck_storage.json active"`, added `Escape` handlers + `aria-label`s, and added `truncate max-w-[96px] sm:max-w-[180px]` + `min-w-0` on the header user badge.
- **Verification:** Playwright 35-tab crawl (`arCount: 0`, `buttonsNoName: 0`, `inputsNoLabel: 0`, mobile `scrollW: 390`).

### BUG-07: `cck connector-test` Crashed on Manifests Missing `declared_capabilities`
- **File:** `src/intelligence/connector_sdk.ts` (`runConnectorTestHarness`)
- **Symptom:** Running `cck connector-test` on a partial manifest without `declared_capabilities` crashed with an unhandled `TypeError: Cannot read properties of undefined (reading 'includes')` instead of returning a structured failed report.
- **Fix:** Added `const declaredCaps = Array.isArray(connector.manifest.declared_capabilities) ? connector.manifest.declared_capabilities : [];` across all harness checks.
- **Verification:** CLI `connector-test` returned structured `10/12` report cleanly on partial manifest and `12/12` pass on full manifest.

### BUG-08: CLI Scanner Summary Omitted `unscanned_summary` & Cloud Compose Used Wrong Runtime
- **Files:** `src/intelligence/scanner.ts`, `docker-compose.cloud.yml`
- **Symptom:** `cck scan --format summary` hid `unscanned_summary` file/privacy skip notices; `docker-compose.cloud.yml` built `cck-dashboard` with the Python `Dockerfile` on port `8000` instead of Node/Express on port `3000`.
- **Fix:** Rendered `Coverage Note:` lines in `formatScanTerminalSummary()` and configured `cck-dashboard` in `docker-compose.cloud.yml` to run `node:22-alpine` on port `3000`.
- **Verification:** `qa_stabilization_regression.test.ts` test #5 + CLI `scan . --format summary`.
