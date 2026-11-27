# CCK — User Journey Test Results

All core customer journeys were executed end-to-end against an isolated staging instance (`http://127.0.0.1:3199` backed by `/tmp/cck_staging_data.json`) using headless Chromium (Playwright) and real API calls.

---

## Journey A: Account Registration, Profile Persistence & Reload Continuity
- **Flow:** Landing screen -> Switch to Sign Up -> Fill Username, Display Name (`QA Lead User`), Password -> Submit -> Verify Overview -> Hard Page Reload (`page.reload()`) -> Open Account & Workspace Profile modal -> Close with `Escape`.
- **Measured Outcomes:**
  - Account created and authenticated via HttpOnly session cookie + tenant bootstrap.
  - `displayNamePreservedAfterReload: true` — `"QA Lead User"` survived reload cleanly (prior `/api/v1/auth/me` username overwrite bug confirmed fixed).
  - `accountModalOpened: true`, `accountModalEscClosed: true`.
  - `arabicCharsOnOverview: 0`, `headerShowsSqlLiteWalClaim: false`.
- **Verdict:** **PASS**

---

## Journey B: Causal Continuity Core (Facts -> Evidence -> Dependency -> Evaluation -> Drift Block -> Approval -> Audit Chain)
- **Flow:** Create entity fact (`order:<ts>.status = paid`) -> Ingest webhook evidence (cookie-authenticated) -> Create dependency (`orders.ship` requires `order:<ts>.status`) -> Evaluate `orders.ship` -> Update order status to `refunded` via webhook -> Attempt double-refund action (`orders.refund`) -> Create `REQUIRE_APPROVAL` policy for `deploy.prod` -> Evaluate `deploy.prod` -> Resolve approval as Supervisor -> Verify SHA-256 audit ledger chain & cryptographic receipt proof + tamper detection.
- **Measured Outcomes:**
  - `POST /api/v1/facts` -> `200`
  - `POST /api/v1/webhooks/ingest` (browser cookie session) -> `200` *(Fixed from 401 regression)*
  - `POST /api/v1/dependencies` -> `200`
  - `POST /api/v1/actions/evaluate` (`orders.ship`) -> **`ALLOW`**
  - `POST /api/v1/webhooks/ingest` (`status = refunded`) -> `200`
  - `POST /api/v1/actions/evaluate` (`orders.refund`) -> **`BLOCK`**
  - `POST /api/v1/actions/evaluate` (`deploy.prod` with `REQUIRE_APPROVAL` policy) -> **`REQUIRE_APPROVAL`**
  - `POST /api/v1/approvals/:id/resolve` (`{ approved: true }`) -> `200` (`APPROVED`)
  - `GET /api/v1/audits/verify-chain` -> `verified: true`
  - `POST /api/v1/receipts/:id/verify-proof` (valid) -> `verified: true`
  - `POST /api/v1/receipts/:id/verify-proof` (`tamper_simulation: { status: 'BLOCK' }`) -> `verified: false` (`tamperDetected: true`)
- **Verdict:** **PASS**

---

## Journey C: Sandbox Mode Onboarding & Sign-Out Flow
- **Flow:** Click Sign Out from authenticated workspace -> Confirm return to unauthenticated Sign-In screen -> Click `"Explore Sandbox"` button -> Verify isolated sandbox tenant workspace initializes.
- **Measured Outcomes:**
  - Sign-out cleared session cookie and returned to login screen.
  - Sandbox login initialized isolated `sandbox_*` workspace and rendered full navigation (`sandboxOk: true`).
- **Verdict:** **PASS**

---

## Journey D: Whop Plans, Free-Tier Quotas, Signed Webhook Upgrade & Cancellation Revert
- **Flow:** Navigate to `"Plans & Billing"` -> Verify catalog -> Click `"Upgrade to Pro"` (unconfigured `WHOP_COMPANY_API_KEY`) -> Exhaust Free project limit (`max_projects = 3`) -> Send StandardWebhooks-signed `payment.succeeded` (`plan_pro_m`) -> Reload UI and inspect Plans & Billing -> Send signed `membership.went_invalid` (`canceled`) -> Refresh status in UI.
- **Measured Outcomes:**
  - Catalog verified: `hasFreePlan: true` (`$0`), `hasProMonthly: true` (`$19`), `hasProAnnual: true` (`$190`), `hasNoTeamPlan: true`.
  - Checkout click without live `WHOP_COMPANY_API_KEY` failed gracefully with clear error banner (`checkoutErrorBannerShown: true`).
  - Free-tier project quota enforced cleanly: `[201, 402, 402, 402]` (with starter projects already counting toward the 3-project Free ceiling).
  - Signed Whop activation webhook -> `200`, UI updated to `PRO ACTIVE` (`proActiveAfterWebhook: true`).
  - Signed Whop cancellation webhook -> `200`, UI reverted cleanly to `FREE` (`revertedToFreeAfterCancel: true`).
- **Verdict:** **PASS**

---

## Journey E: External Ecosystem Consumer Journeys (TS SDK, Python SDK, MCP StdIO, CLI)
- **TypeScript SDK (`@cck/sdk` built `dist/` in `/tmp/ext-ts-consumer`)**: `health()` (`"healthy"`), `evaluateAction()` (`ALLOW`), `getReceipt()` normalized fields + `verified_chain_status: true`, unauthenticated `getReceipt(id, shareToken)` (`ALLOW`). **PASS**
- **Python SDK (`packages/cck-python-sdk` against staging `3199` via stdlib `urllib` `httpx` shim)**: `health()`, `heartbeat()` with `cck_live_` key (`CONNECTED`), `evaluate_action()` returning `receipt_id`, `get_receipt()` normalized fields + `share_token`. **PASS**
- **MCP StdIO Bridge (`src/mcp/stdio_server.ts`)**: `initialize` (`0.2.0`), `tools/list` (4 tools), `tools/call` (`cck_evaluate_action` -> `ALLOW`), unreachable control plane -> fail-closed `BLOCK` with `isError: true`. **PASS**
- **CCK CLI (`src/cli/cck.ts`)**: `scan` (redacts secrets + prints `Coverage Note:`), `connector-test` (partial manifest `10/12` safe failure + full manifest `12/12 passed`), `pr-guard` (`tool_fingerprint_changes` generated). **PASS**
