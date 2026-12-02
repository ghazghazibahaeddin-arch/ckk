# CCK Security Audit

**Assessment date:** 2026-12-01  
**Scope:** Current workspace only; synthetic local state; no production database, production service, deployment, migration, or external infrastructure was accessed or changed.

## Executive result

**Status: PASS for the locally verifiable controls; production readiness is not established.** Three medium-severity findings were reproduced and fixed. No unresolved critical or high-severity issue was found in the examined paths. Production PostgreSQL behavior remains unverified because connecting to production was explicitly out of scope.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | `src/storage/postgres_driver.ts` | 240-305 | DSN SSL options could disable required TLS or certificate verification; now rejected when TLS is required. | 9/10 |
| 2 | 🟡 MEDIUM | `src/storage/postgres_store.ts` | 260-322 | Failure to activate `cck_app_runtime` could allow tenant operations to fall back to the owner role; startup and tenant transactions now fail closed. | 8/10 |
| 3 | 🟡 MEDIUM | `server.ts` | 525-538, 12693 | Production startup could proceed with missing or placeholder signing, HMAC, or webhook secrets; startup now rejects the configuration without echoing secret values. | 9/10 |

## Finding details

### 1. PostgreSQL TLS and certificate verification could be weakened

- **Status:** PASS — fixed and regression-tested.
- **Reproduction:** Build a pool configuration with `sslRequired: true` and a connection string containing `sslmode=disable`, `ssl=false`, `sslmode=no-verify`, or disabled certificate validation.
- **Expected:** Reject the configuration; do not silently downgrade transport security.
- **Prior behavior:** DSN SSL parameters could override the required TLS posture.
- **Fix:** `buildPgPoolConfig` rejects TLS-disable and certificate-verification-disable options when TLS is required. The diagnostic now directs operators to configure the Supabase Root CA rather than recommending certificate bypass.
- **Regression evidence:** [postgres_persistence.test.ts](./tests/ts_tests/postgres_persistence.test.ts#L210) passed the required TLS/certificate verification regression in the full Node run. `npm ls vite esbuild --depth=2` is unrelated; no live PostgreSQL endpoint was contacted.

### 2. PostgreSQL runtime RLS role could be skipped

- **Status:** PASS — fixed and locally tested.
- **Reproduction:** Use a synthetic executor that rejects `SET LOCAL ROLE cck_app_runtime`.
- **Expected:** Stop startup and reject tenant transactions; never fall back to an owner-context query.
- **Prior behavior:** Role activation failure could be caught and tenant work could continue.
- **Fix:** Migration startup requires runtime-role activation; tenant and auth-lookup transaction wrappers always set the runtime role.
- **Regression evidence:** [postgres_persistence.test.ts](./tests/ts_tests/postgres_persistence.test.ts#L341) passed the fail-closed role test when run alone. The local synthetic PGlite row-level isolation test also passed when run alone. No external PostgreSQL instance was used.

### 3. Production secret configuration was not fail-closed

- **Status:** PASS — fixed and regression-tested.
- **Reproduction:** Launch a local child in production mode with absent, placeholder, or short signing/HMAC/webhook secrets and explicit temporary JSON rollback flags.
- **Expected:** Fail before persistence initialization; diagnostics identify variable names only.
- **Prior behavior:** A production-mode child could start with those values missing.
- **Fix:** `assertProductionSecretsConfigured` is called before persistence initialization. It rejects missing, placeholder, or shorter-than-32-character values and never prints the configured values. [.env.example](./.env.example#L39) documents the required variables.
- **Regression evidence:** [postgres_persistence.test.ts](./tests/ts_tests/postgres_persistence.test.ts#L255) passed all three synthetic startup cases in the full Node run.

## Other security verification

| Control | Status | Evidence |
|---|---|---|
| Anonymous browser session restoration | PASS | `GET /api/v1/auth/session` returns `200 {authenticated:false}` with `Cache-Control: no-store`; strict `/api/v1/auth/me` remains `401`. [qa_stabilization_regression.test.ts](./tests/ts_tests/qa_stabilization_regression.test.ts#L46) |
| Tenant isolation, API-key scope, invalid/revoked key handling | PASS | [connect_agent_acceptance.test.ts](./tests/ts_tests/connect_agent_acceptance.test.ts#L202): 7 live local tests passed, including separate-tenant MCP Stdio forwarding and cross-tenant restrictions. |
| MCP authorization and session isolation | PASS | [mcp_streamable_http.test.ts](./tests/ts_tests/mcp_streamable_http.test.ts#L17): authenticated initialize/list/call, cross-tenant denial, and the HTTP lifecycle passed. |
| CSP and security headers | PASS | [security_red_team.test.ts](./tests/ts_tests/security_red_team.test.ts#L281) checks standard headers and explicit `worker-src 'self' blob:`. |
| Secret/key leakage checks | PASS | Connect acceptance test confirms API key/hash redaction; production secret regressions assert secret values are absent from output. |
| Webhook HMAC and replay protection | PASS | [saas_production_e2e.test.ts](./tests/ts_tests/saas_production_e2e.test.ts#L101) passed local replay and HMAC tests. |

## Remaining security limits

- No production database, cloud service, external identity provider, or production secret store was accessed. Production TLS/RLS posture must still be verified through an authorized, non-production deployment environment.
- The full Node suite reports **153 passed, 1 failed out of 154** because the PGlite OS-process-restart child exits with `SIGTERM` before readiness. This is recorded as a persistence verification blocker, not a passing PostgreSQL restart result.
- Browser verification blocked all non-loopback requests. It observed attempted client requests to Firestore/Google endpoints but aborted them before network access; Firebase/Google authentication and Firestore connectivity were not tested.
- Re-runs passed the TLS/DSN, runtime RLS role, and missing/placeholder production secret regressions (`4/4`). The complete suite's only failure is a PGlite test-file worker-isolation issue, not a reproduced security finding.

This audit is a local verification record, not a production-readiness approval.
