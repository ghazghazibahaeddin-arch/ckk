# CCK — Test Coverage & Execution Report

**Final Verification Date:** 2026-11-23 UTC  
**Test Execution Command (`npm test`):** `npx tsx --test --test-concurrency=1 tests/ts_tests/*.test.ts` against restarted port `3000` control plane (`data/cck_storage.json` restored cleanly before and after).

---

## 1. Automated TypeScript Test Suite Summary (`128 / 128 Passed`, `0 Failed`)

| Suite # | Test File / Suite Name | Outcome |
|---|---|---|
| 1 | `action_gate.test.ts` — CCK Action Gate & Precondition Verification | PASS |
| 2 | `assurance_capabilities.test.ts` — CCK Assurance Capabilities Verification Suite | PASS |
| 3 | `batch1_core_intelligence.test.ts` — Fact Intelligence, Tool Intelligence & MCP Runtime Enforcement E2E | PASS |
| 4 | `batch2_secure_runtime.test.ts` — Conflict Resolution, Smart Revalidation, Secret Broker, Isolation, Data Flow, Network Egress & Safe Replay E2E | PASS |
| 5 | `batch3_ecosystem.test.ts` — Public Source Health, Connector SDK & 12-Test Harness, CLI Scanner, GitHub PR Guardian & Signed Trust Registry E2E | PASS |
| 6 | `failure_lab.test.ts` — CCK Failure Lab Scenarios | PASS |
| 7 | `governance_assurance.test.ts` — CCK Advanced Agent Governance Verification Suite | PASS |
| 8 | **`qa_stabilization_regression.test.ts` — QA Stabilization Regression Tests (5/5 new tests)** | **PASS** |
| 9 | `real_user_e2e.test.ts` — CCK Real-User Auth, Tenant Isolation & Live Agent E2E Suite | PASS |
| 10 | `receipts_and_security.test.ts` — CCK Decision Receipts & Fail-Closed Security | PASS |
| 11 | `saas_production_e2e.test.ts` — CCK SaaS Production Verification Suite | PASS |
| 12 | `security_comprehensive_audit.test.ts` — CCK Comprehensive Security, Reliability & Multi-Tenant Audit Suite | PASS |
| 13 | `security_red_team.test.ts` — CCK Red Team Security & Penetration Verification Suite (10/10) | PASS |
| 14 | `security_red_team_extended.test.ts` — CCK Extended Security Red Team & Production Hardening Suite (9/9) | PASS |
| 15–19 | `security_red_team_regression.test.ts` — `SEC-REG-01` through `SEC-REG-05` (5/5) | PASS |
| 20 | `unicorn_capabilities.test.ts` — CCK Knockout Unicorn Capabilities E2E & Security Suite (5/5) | PASS |
| 21–23 | `whop_billing.test.ts` — Plan Catalog, Free-Tier Gating & Whop Sandbox E2E (3/3) | PASS |

**Exact Totals:** `128` tests across `26` suites (`128` passed, `0` failed, `0` skipped, duration `38.36s`).

---

## 2. Newly Authored Regression Coverage (`tests/ts_tests/qa_stabilization_regression.test.ts`)

1. `displayName` camelCase registration persisted and returned intact by `GET /api/v1/auth/me`.
2. Missing-parameter fail-closed guard on `/api/v1/gate/evaluate` (`400`) scopes receipt and audit entries to the caller's `tenant_id`.
3. `200` probe evaluations via `POST /api/v1/agents/:id/evaluate-capability` do not evict prior customer receipts (`rcpt-*`), while cross-tenant access returns `403`.
4. Built `@cck/sdk` (`packages/cck-ts-sdk/dist/index.js`) `CCKClient.getReceipt()` normalizes fields cleanly for both authenticated callers (verifying default `shareable_token` redaction) and unauthenticated `shareToken` callers.
5. `npm run cck -- scan . --format summary` outputs `Coverage Note:` diagnostics from `unscanned_summary`.

---

## 3. Additional QA Verification Runs Executed (Staging `127.0.0.1:3199` & Static Checks)

- **Headless Browser E2E (Playwright Chromium):** Auth/reload continuity, 35-tab crawl, 5 Playground presets, Unicorn interactive views, Whop catalog/402/webhook/cancellation flows, Dark/Light contrast (`16.3:1`), Tablet/Mobile responsive (`0` overflow), HTTP 500 & Offline fault injection.
- **Standalone SDK & MCP Verification:** External `@cck/sdk` consumer project + Python `cck_sdk` parity test + MCP StdIO JSON-RPC bridge (`initialize`, `tools/list`, `tools/call`, unreachable fail-closed `BLOCK`).
- **CLI Subcommands:** `cck scan` (secret redaction + summary notes + `--fail-on` exit code `1`), `cck connector-test` (partial & `12/12` full manifest), `cck pr-guard` (tool drift diff).
- **Build & Static Analysis:** `npx tsc --noEmit` (`0` errors), `compile_applet` (Pass), `lint_applet` (Pass), `python3 -m py_compile` across all `.py` files (`0` errors), `vite build` (`1.71s`).
