# CCK Reliability Report

## Baseline (before repairs)

**Date:** 2026-12-01  
**Repository:** `main` at `0eaea60`  
**Environment:** Linux, Node 24.22.2, npm 11.19.1, Python 3.14.2  
**Scope restriction:** Local workspace only; synthetic data; no production access, deployment, publication, database migration, or external infrastructure changes.

### Worktree baseline

- The existing staged [E2E_AUDIT_REPORT.md](./E2E_AUDIT_REPORT.md) and untracked `.github/agents/cck-reliability-engineer.agent.md` were present before repairs and are preserved.
- No unstaged tracked source changes were present at baseline.
- Integration state is isolated under `/tmp`; no production state was read or changed.

### Baseline verification

| Area | Result | Evidence |
|---|---|---|
| TypeScript checks | PASS | `npm run lint` passed. |
| Production build | PASS | `npm run build` passed; Vite emitted the existing >500 kB chunk warning. |
| PostgreSQL persistence | PASS | `npx tsx --test --test-concurrency=1 tests/ts_tests/postgres_persistence.test.ts`: 8 passed, 0 failed. PGlite and temporary fixtures only. |
| Full TypeScript suite without local service | FAIL / BLOCKED | 156 tests: 9 passed, 13 failed, 134 cancelled; failures included `ECONNREFUSED` on localhost:3000 because no test server was running. |
| Full TypeScript suite with local service | PARTIAL | 156 tests: 155 passed, 1 failed. The remaining failure was the OS-process-restart PGlite test; its child exited before announcing readiness. |
| Python suite | BLOCKED | `pytest -q` could not import `pydantic`; no dependency installation was performed at baseline. |
| Browser, desktop 1440×900 | FAIL (reproduced) | Real Chromium load succeeded using `domcontentloaded`; unauthenticated `GET /api/v1/auth/me` returned 401 and emitted a browser console resource error. `networkidle` timed out on the initial attempt. No horizontal overflow observed. |
| Production secret startup | FAIL (reproduced) | A localhost child started successfully in `NODE_ENV=production` with signing, HMAC, and webhook secrets empty when explicit temporary JSON rollback flags were set. |
| Dependency tree | FAIL (reproduced) | `npm ls vite esbuild --all --depth=2` reports installed Vite 8.4.0 requires esbuild `^0.27.0 || ^0.28.0`, but root `package.json` declares `^0.25.0`. |

### Initial findings to verify/fix

1. Production startup accepts missing signing and HMAC secrets and an unset webhook secret. Source: [server.ts](./server.ts), secret initialization around lines 294–295 and 504–505; startup around line 12627.
2. PostgreSQL TLS can be disabled by `sslmode=disable` despite `sslRequired`. Source: [postgres_driver.ts](./src/storage/postgres_driver.ts), `buildPgPoolConfig` around lines 252–266.
3. RLS runtime-role activation can fail silently and tenant operations then run without `SET LOCAL ROLE`. Source: [postgres_store.ts](./src/storage/postgres_store.ts), migration probe and tenant wrappers around lines 270–324.
4. An unauthenticated browser session probe produces an avoidable 401 console error. Source: [App.tsx](./src/App.tsx), session restoration around lines 1103–1133; [server.ts](./server.ts), `/api/v1/auth/me` around line 3034.
5. Root dependency declarations do not satisfy the installed Vite peer range. Source: [package.json](./package.json), `esbuild` dev dependency.

This is the pre-repair baseline.

## Final assessment

**Overall status: PARTIAL — all three medium security findings are fixed, browser/Python/MCP/SDK/CLI coverage passed, and PostgreSQL records/audit integrity survived an actual Docker database process restart. The complete TypeScript suite is 153 passed and 1 failed; the remaining failure is the PGlite test file under Node's default worker isolation. This is not a production-readiness approval.**

All verification used synthetic state and local processes. Browser requests outside loopback were intercepted. No production service/database, deployment, publication, database migration, or external infrastructure was accessed or changed.

### Findings and repairs

Three medium-severity security findings were reproduced and fixed:

1. PostgreSQL TLS/certificate verification could be weakened by DSN options. [postgres_driver.ts](./src/storage/postgres_driver.ts#L240) now rejects downgrade options when TLS is required.
2. PostgreSQL runtime RLS role activation could fail open. [postgres_store.ts](./src/storage/postgres_store.ts#L260) now requires the runtime role at startup and for tenant/auth-lookup transactions.
3. Production startup accepted missing/placeholder signing, HMAC, or webhook secrets. [server.ts](./server.ts#L525) now fails closed before persistence initialization and does not print secret values.

Other verified repairs include the anonymous session-status endpoint, CSP worker policy, isolated JSON persistence regression coverage, and responsive mobile layouts. Details and regression evidence are in [CCK_SECURITY_AUDIT.md](./CCK_SECURITY_AUDIT.md), [CCK_UX_AUDIT.md](./CCK_UX_AUDIT.md), and [CCK_REPAIR_CHANGELOG.md](./CCK_REPAIR_CHANGELOG.md).

### Final verification

| Area | Result | Evidence |
|---|---|---|
| Lint and production build | PASS | `npm run lint` and `npm run build` passed. The build retains the existing >500 kB chunk warning. |
| Dependency resolution | PASS | `npm ls vite esbuild --depth=2`; Vite 8.4.0 resolves with esbuild 0.28.2. |
| Python SDK and tests | PASS | `pytest -q`: 105 passed. `ruff check src/cck tests`: passed. A synthetic local Python SDK agent-key call produced expected ALLOW and BLOCK decisions. |
| Functional TypeScript suite | PARTIAL | Clean run with an isolated synthetic local server: **153 passed, 1 failed, 0 cancelled out of 154**. The sole file-level failure is [postgres_persistence.test.ts](./tests/ts_tests/postgres_persistence.test.ts); its PGlite subtests pass individually or with `--test-isolation=none`. |
| MCP and CLI | PASS | Local Streamable HTTP lifecycle, tool list/call, cross-tenant restrictions, and authenticated CLI Stdio forwarding passed. |
| TypeScript SDK | PASS | Existing SaaS E2E exercised live local SDK ALLOW/BLOCK guard behavior. Combined targeted MCP/CLI/SDK suites: 20 passed, 0 failed. |
| JSON persistence | PASS | [json_persistence_restart.test.ts](./tests/ts_tests/json_persistence_restart.test.ts#L102): synthetic JSON state survives process restart; project, fact, agent-key heartbeat, audit chain, and tamper detection verified. |
| PostgreSQL persistence | PARTIAL | PGlite subtests pass individually/with isolation disabled. A separate PostgreSQL 16 Docker database passed actual container-process restart with project and audit integrity preservation. The default full-suite PGlite file worker remains the sole TypeScript file failure. |
| Browser UX | PASS for tested scope | `npm run test:browser`: 1 passed. Real Chromium covered all 36 navigation sections at 360×800 and 1440×900, keyboard menu activation, anonymous status, sandbox reload, same-origin failures, and horizontal overflow. Four non-loopback requests (including Firebase/Google hosts) were intercepted; external identity/data flows remain unverified. |

### Remaining blockers and limits

- **PostgreSQL test-file worker isolation:** the complete-suite file-level failure is `tests/ts_tests/postgres_persistence.test.ts` with Node's default worker isolation. Default runner execution stops the file after test 1b; the migration, RLS-role, RLS, append-only, restart, concurrency, backup, and retry subtests pass when isolated or run directly. Test 5 (`End-to-End OS Process Restart Persistence`) passed directly with `--test-isolation=none` at 12.6 seconds. No PGlite code defect was reproduced in the affected subtests.
- **Production PostgreSQL OS/app restart:** a separate isolated PostgreSQL 16 Docker container was used. A synthetic project and audit record were written, the database container was restarted, and CCK reopened the database. Project and audit records persisted; the recomputed audit action hash matched the stored hash. Temporary container was removed.
- **Retry runner:** Direct synthetic-executor `connectWithRetry` verification passed, but the standalone PGlite test-runner variant reported a pending async event.
- **External integrations:** Google/Firebase authentication and Firestore behavior were intentionally not contacted. The browser test intercepted outbound requests before network access. Interactive registration/login, billing, and every dialog/form were not exhaustively browser-tested.
- **Build size:** Vite continues to warn about a chunk exceeding 500 kB.
- **Deployment confidence:** Production PostgreSQL configuration, secret-store integration, and live production behavior were not accessed or validated.

### Workspace and safety notes

- The pre-existing staged [E2E_AUDIT_REPORT.md](./E2E_AUDIT_REPORT.md), untracked role instructions, and untracked `.vscode/` content were preserved. No commit was created.
- An initial concurrent-store test invocation loaded aggregate counts from the pre-existing ignored `data/cck_storage.json` because its server import lacked a temporary `CCK_DATA_FILE`. The file was not inspected or modified; its modification time remained unchanged. The test was corrected to use a dedicated synthetic file, and subsequent full-suite runs isolated synthetic state.
- No migration SQL was changed or run against an external database. All created test state used temporary local files.

The local fixes improve the tested paths, but the remaining persistence and external-integration gaps must be resolved in a safe, authorized test environment before making broader release claims.
