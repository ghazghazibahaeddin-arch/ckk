# CCK Repair Changelog

**Date:** 2026-12-01  
**Scope:** Surgical local fixes and synthetic verification only. No production service, database, deployment, publication, migration, or external infrastructure was modified.

## Security and data integrity

- **Production secrets:** Added startup validation for signing, HMAC, and webhook secrets before persistence initialization in [server.ts](./server.ts#L525) and documented the required environment variables in [.env.example](./.env.example#L39). Placeholder and short values fail closed; messages include variable names but not secret values.
- **PostgreSQL transport security:** [postgres_driver.ts](./src/storage/postgres_driver.ts#L240) now rejects DSN options that disable TLS or certificate verification when TLS is mandatory. The certificate error now directs operators to configure the Root CA instead of suggesting verification bypass.
- **PostgreSQL RLS:** [postgres_store.ts](./src/storage/postgres_store.ts#L260) makes runtime-role activation mandatory at startup and for tenant/auth-lookup transactions; it no longer continues in owner context after role failure.
- **Anonymous session status:** Added `GET /api/v1/auth/session` with `Cache-Control: no-store`; anonymous callers receive `{authenticated:false}`, while `/api/v1/auth/me` remains private. The frontend restoration call moved to this status endpoint in [App.tsx](./src/App.tsx#L1105).
- **CSP:** Added explicit `worker-src 'self' blob:` for the Firebase-generated worker observed in Chromium, preserving the existing script allowlist in [server.ts](./server.ts#L356).
- **Test isolation:** The concurrent Postgres-store test now points imported server state at a per-test temporary file rather than the default workspace JSON path in [postgres_persistence.test.ts](./tests/ts_tests/postgres_persistence.test.ts#L996). A dedicated JSON restart test verifies projects, facts, API-key heartbeat, audit-chain integrity, and tamper detection on a copy in [json_persistence_restart.test.ts](./tests/ts_tests/json_persistence_restart.test.ts#L102).

## UX and tooling

- Fixed mobile overflow/scrolling in the sidebar, Developer Ecosystem registry, Policy Studio, Trust Passport, and webhook URL cards. The changes are in [App.tsx](./src/App.tsx#L2699), [DeveloperEcosystemView.tsx](./src/components/intelligence/DeveloperEcosystemView.tsx#L542), [PolicyStudioCiView.tsx](./src/components/unicorn/PolicyStudioCiView.tsx#L391), and [TrustVerifierView.tsx](./src/components/unicorn/TrustVerifierView.tsx#L246).
- Aligned root esbuild to `^0.28.0` and added Playwright as a dev dependency in [package.json](./package.json#L42); regenerated [bun.lock](./bun.lock).
- Added the self-contained `npm run test:browser` workflow and usage guidance in [CONTRIBUTING.md](./docs/CONTRIBUTING.md#L34).

## Verification results

| Verification | Result |
|---|---|
| `npm run lint` | PASS |
| `npm run build` | PASS; existing >500 kB chunk warning remains. |
| `npm ls vite esbuild --depth=2` | PASS; Vite 8.4.0 resolves with esbuild 0.28.2 and no peer error. |
| `pytest -q` | PASS; 105 passed. |
| `ruff check src/cck tests` | PASS. |
| Live MCP HTTP, authenticated CLI Stdio, and TypeScript SDK suites on temporary local JSON state | PASS; 20 passed, 0 failed. |
| Python SDK authenticated synthetic ALLOW and BLOCK calls | PASS; used a local agent API key; only decisions were printed. |
| Real-browser sweep | PASS; 1 test passed across 1440×900 and 360×800, covering all 36 navigation entries, keyboard menu activation, anonymous status, and sandbox reload. Non-loopback requests were intercepted. |
| JSON persistence/restart/tamper regression | PASS; 1 passed. |
| Full Node TypeScript suite on isolated synthetic state | PARTIAL; 153 passed, 1 failed out of 154. The remaining failure is the PGlite OS-process-restart test described below. |
| PGlite targeted checks | PASS when run individually for migrations/checksum, RLS role failure, RLS tenant isolation, append-only constraints, concurrent stores, and encrypted backup. The full file cannot complete under the current child-process environment. |

## Remaining blockers

- The complete TypeScript run is **153/154** because Node's default worker isolation makes the `postgres_persistence.test.ts` file fail after test 1b. The exact PGlite subtests, including test 5 OS-process restart, pass individually with `--test-isolation=none`; no code defect was reproduced.
- An isolated PostgreSQL 16 Docker container completed a separate actual database-process restart. A synthetic project and audit record survived; the recomputed audit action hash matched. The temporary container was removed.
- The standalone `connectWithRetry` logic passed with a synthetic executor; no production PostgreSQL was contacted.
- Google/Firebase service behavior and complete interactive browser journeys remain unverified because outbound browser requests were blocked by design.
- The production build's >500 kB chunk warning remains.

## Safety and workspace preservation

- All new integration state was generated under temporary directories and removed by the test harnesses.
- An initial run of the existing concurrent-store test imported `server.ts` before setting `CCK_DATA_FILE`, causing it to load aggregate counts from the pre-existing ignored `data/cck_storage.json`. The file was not inspected directly or modified; its modification time remained unchanged. The test now points to a dedicated temporary file, and subsequent full-suite runs set synthetic state paths for both the test runner and local server.
- The pre-existing staged [E2E_AUDIT_REPORT.md](./E2E_AUDIT_REPORT.md), untracked role instructions, and untracked `.vscode/` content were preserved. No commit was created.

These changes do not constitute production approval.
