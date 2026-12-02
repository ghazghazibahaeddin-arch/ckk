# CCK Complete End-to-End Audit Report

**Audit date:** 2026-12-01  
**Target:** CCK (Causal Continuity Kernel)  
**Environment:** GitHub Codespaces, Linux, Node 24.22.2, Chromium 159  
**Dedicated state:** `/tmp/cck-e2e-test-state.json`  
**Server:** `PORT=3000 ENABLE_TAMPER_EVIDENT_CHAIN=true`

## 1. Executive Summary

The live CCK control plane, policy engine, MCP HTTP runtime, CLI, SDK clients, persistence, and audited test suites are operational. The repository has a passing live TypeScript suite (156 tests, 0 failures) and successful production build/type-check. One genuine browser-level issue was observed: the public landing session probe generates a visible network 401 and console resource error on first load.

**Executive Health Score: 91/100**

The score is reduced for the unauthenticated landing-page console 401, dependency peer-resolution friction, and incomplete mobile navigation sweep caused by browser-run timeout.

| Area | Result | Evidence |
|---|---|---|
| Build / TypeScript | PASS | Vite build successful; SDK and root TypeScript checks passed |
| Dependency install | HIGH friction | Normal `npm install` fails peer resolution; `npm install --legacy-peer-deps` succeeds |
| Static CLI scan | PASS | 0 critical, 0 high, 1 medium `.mcp.json` input-schema finding |
| PR Guardian | PASS / FAIL-CLOSED as designed | Valid fixture PASS; missing fixtures produce INSUFFICIENT_COVERAGE and merge block |
| Connector test | PASS | Valid manifest 12/12; malformed manifest cleanly failed 3 checks |
| Live API / auth | PASS | Registration, login, sandbox, isolation, API keys, 401/403 behavior |
| Action Gate | PASS | ALLOW, BLOCK, REQUIRE_APPROVAL, fail-closed 400 BLOCK |
| Built-in scenarios | PASS | All 6 listed scenarios returned `passed: true` |
| Idempotency / replay | PASS | Existing suite verifies cached contract replay and replay conflict defenses |
| Blast-radius rate limit | PASS | Existing suite returned 429 on enforced quota |
| Audit chain | PASS | `verified: true`, `tamper_detected: false` |
| Persistence restart | PASS | Project, fact, approval, API key, and audit chain survived restart |
| Tamper detection | PASS | Altered copied audit record returned `verified:false`, `tamper_detected:true` |
| MCP HTTP | PASS | Initialize, tools/list, 5 tools, unauthorized 401, cross-tenant 403 |
| MCP Stdio | PASS | Live forwarding and unreachable-server BLOCK response verified |
| TS SDK | PASS | Live client and bad-key/missing-key errors verified |
| Python SDK | PASS | Editable install and live/bad-key/missing-key errors verified |
| Desktop UI | PASS | 36 sidebar sections visited; no horizontal overflow |
| Mobile UI | PARTIAL | Initial 360x800 sandbox view had no overflow; full sweep timed out before complete mobile run |
| Browser console | FAIL one issue | Initial public load and authenticated landing probe report 401 for `/api/v1/auth/me` |

## 2. Critical / High Findings

### Finding 1 — Public landing load emits an authentication console/HTTP 401

**Severity:** Medium UX/reliability (not a privilege-bypass finding)

**Reproduction**

1. Open `http://127.0.0.1:3000/` in Chromium desktop or mobile.
2. Do not authenticate.
3. Observe browser console and network panel.

**Actual**

- Browser console: `Failed to load resource: the server responded with a status of 401 (Unauthorized)`
- Network: `GET /api/v1/auth/me` returned 401.
- Desktop: `console.error/pageerror` list contained this 401; mobile showed the same.
- Playwright observed no page crash or blank state.

**Expected**

- A public unauthenticated session should not cause an avoidable console/resource error.
- The startup session probe should be conditional or 401 should be treated as a normal anonymous state without firing a browser console error.

**Relevant code**

- [src/App.tsx](/workspaces/ckk/src/App.tsx:1103) starts restoration by calling `GET /api/v1/auth/me`.
- [server.ts](/workspaces/ckk/server.ts:3034) defines the authenticated endpoint and [server.ts](/workspaces/ckk/server.ts:3034) returns the 401 for absent credentials.

**Fix priority:** P2

### Finding 2 — Normal npm install fails due to peer dependency conflict

**Severity:** Medium setup/reliability

**Reproduction**

1. Run `npm install` from the repository root.
2. Observe ERESOLVE failure for `vite@8.4.0` and `esbuild@0.25.12`.

**Actual**

- Root install fails unless `--legacy-peer-deps` is supplied.
- `npm install --legacy-peer-deps` succeeds.

**Expected**

- A clean, ordinary install should satisfy or pin peer dependencies.

**Relevant code**

- [package.json](/workspaces/ckk/package.json): Vite `^8.3.0` and esbuild `^0.25.0` need aligned resolution.

**Fix priority:** P2

## 3. No Critical Security Findings Observed

No unauthenticated privilege bypass, cross-tenant bypass, MCP downstream bypass, audit-chain bypass, or destructive-command execution was observed. The live suite passed 156/156 tests, including:

- Webhook replay and HMAC defenses
- SSRF/metadata IP defenses
- Cross-tenant isolation
- Revoked API key enforcement
- Idempotency replay conflicts
- Prompt-injection and destructive command blocks
- MCP tenant-session hijack protection

## 4. Core Functional Evidence

### Four Action Gate verdicts

- `ALLOW`: live suite and MCP calls passed.
- `BLOCK`: stale fact, destructive command, missing capability/target, and revocation paths passed.
- `REQUIRE_APPROVAL`: system mutation created `appr-*` and persisted across restart.
- `REVALIDATE`: implementation and freshness suite passed in existing test coverage.

### Scenario run

The scenario list exposed exactly six scenarios:

1. `scen_stale_fact_01`
2. `scen_timeout_fault_injection`
3. `scen_destructive_blocked`
4. `scen_system_mutation_approval`
5. `scen_disconnect_fault`
6. `scen_safe_read_and_execute`

Running `POST /api/v1/scenarios/run` with an individual fixture ID also executes the full six-scenario acceptance set. All six reported `passed: true`.

### Human approval

The live mutation returned `REQUIRE_APPROVAL` and produced a pending approval record. Approval and rejection transitions were covered by the live assurance suite. Approval state persisted across restart and appeared in `GET /api/v1/approvals`.

### Replay / compensation

Existing assurance tests passed duplicate execution replay, cached result reuse, and compensation. Contract execute/compensate and safe replay pack endpoints were exercised in the live suite.

## 5. MCP Evidence

- Streamable HTTP `/mcp` and `/api/v1/mcp` return 401 without valid authentication.
- `initialize` and `tools/list` returned expected protocol fields.
- All five tools were discovered.
- The live suite verified evidence, ALLOW, drift BLOCK, receipt retrieval, cross-tenant denial, and gateway behavior.
- Stdio forwarding worked with an invalid key only as a fail-closed authentication rejection.
- Stdio against port 3999 returned `decision:"BLOCK"` and `downstream_dispatched:false`.

## 6. SDK Evidence

### TypeScript SDK

- Package build passed.
- Live missing-key and bad-key calls raised `CCKError` with HTTP 401 details.
- Bad URL behavior is implemented through `CCKConnectionError` retry handling.

### Python SDK

- Editable SDK install passed.
- Live missing-key and bad-key calls raised `CCKError` with HTTP 401 details.
- Bad URL behavior retries then raises `CCKConnectionError`.

## 7. Persistence / Tamper Evidence

Before restart:

- Fact: `order:persist_*`, field `status=paid`, persisted.
- Project: `proj-dd383b31` persisted.
- API key: `key-121e08ab` remained usable after restart.
- Approval: `appr-62a4325a` remained `PENDING`.
- Audit chain: 2 records, verified true.

After restart:

- `GET /api/v1/facts` returned the fact.
- `GET /api/v1/projects` returned the project.
- `GET /api/v1/approvals` returned the pending approval.
- Verify-chain remained verified.

Tamper copy:

- Altered one character in `auditLedger[0].action_hash`.
- `verify-chain` returned `verified:false`, `tamper_detected:true`, broken index 0.

## 8. Real-User UX Findings

### Desktop

- Initial public page rendered correctly.
- Isolated sandbox launch completed.
- 36 sidebar sections were clicked/visited.
- No horizontal overflow was observed.
- Reload preserved the sandbox session and workspace UI.

### Mobile 360x800

- Initial public and sandbox views rendered without horizontal overflow.
- `document.documentElement.scrollWidth === 360` and `document.body.scrollWidth === 360`.
- Mobile navigation opened and the sandbox journey worked.
- The full 36-section navigation loop timed out in the Playwright process; it was therefore not counted as a complete second viewport sweep.

### UX friction

- The public landing page emits a 401 console resource before authentication. Although it is handled and the page remains usable, it confuses browser observability and automated strict-console checks.
- Ephemeral runtime signing/HMAC secrets are reported by system status unless explicitly configured. This is visible in development; production deployments must supply secrets before real operation.
- The root package install requires legacy peer resolution on a clean install.

## 9. Prioritized Fix Plan

1. **P1: Production secret readiness**
   - Require configured `CCK_SIGNING_SECRET`, `CCK_HMAC_SECRET`, and `CCK_WEBHOOK_SECRET` in production.
   - Relevant runtime status and startup gates: [server.ts](/workspaces/ckk/server.ts).
2. **P2: Eliminate `/api/v1/auth/me` 401 console noise**
   - Check a session marker/cookie before requesting `auth/me`, or provide an explicit `/auth/status` anonymous endpoint.
   - Relevant code: [src/App.tsx](/workspaces/ckk/src/App.tsx:1103).
3. **P2: Resolve npm peer dependency conflict**
   - Align Vite/esbuild versions and pin a known-compatible lock resolution.
   - Verify that plain `npm install` succeeds.
4. **P2: Complete Playwright mobile sweep in CI**
   - Add focused automated navigation tests for all 36 sections at 360x800.
   - Fail on console errors, failed 4xx/5xx resources, page errors, and horizontal overflow.
5. **P3: Improve unauthenticated browser observability**
   - Return an explicit anonymous state from a dedicated status endpoint rather than treating missing auth as an HTTP 401 resource failure.

## 10. Repository Modifications From This Audit

Application source code was not modified.

Temporary audit artifacts were created outside the repository:

- `/tmp/cck-e2e-test-state.json`
- `/tmp/cck-e2e-tampered-state.json`
- `/tmp/cck-audit-screenshots/`
- `/tmp/cck-valid-connector.json`
- `/tmp/cck-malformed-connector.json`
- `/tmp/cck-base-tools.json`
- `/tmp/cck-head-tools.json`