# CCK Feature Implementation Matrix

Status values: PASS, FAIL, PARTIAL, NOT IMPLEMENTED, BLOCKED BY EXTERNAL ACCESS.

| Feature | Frontend location | Backend implementation | Database persistence | Auth/authz | Integration dependencies | Test command | Result | Remaining blockers |
|---|---|---|---|---|---|---|---|---|
| Account profile | Account & Workspace modal | `GET/PUT /api/v1/account/profile` | JSON/PostgreSQL via `persistDatabase` | Bearer/session, tenant match | None | QA stabilization test 6 | PASS | None |
| Password change | Account modal | `POST /api/v1/account/password/change` | Hash update and session revocation persisted | Bearer/session, current password | None | QA stabilization test 6 | PASS | Password recovery email is externally unavailable |
| Organization members | Account modal | `GET/PATCH/DELETE /api/v1/auth/members` | JSON/PostgreSQL via persist | Supervisor/admin tenant scope | None | QA stabilization test 7 | PASS | None |
| Password recovery | NOT IMPLEMENTED | No recovery-token or email-delivery endpoints | None | External email provider required | Email delivery provider | Not executed | NOT IMPLEMENTED | Email provider, recovery URL, and signed token delivery required |
| CLI upload failure | CLI `scan --upload` | Sanitized scanner upload + explicit HTTP/network failure | Upload state remains local | Consent and backend auth where required | CCK upload endpoint/network | QA stabilization test 8 | PASS | External CCK upload endpoint if used |
| Registration/login/logout/session | Auth modal | `/api/v1/auth/register`, `/login`, `/logout`, `/session` | Users/sessions persisted | Rate limit, scrypt, HttpOnly cookie | Firebase optional | QA and real-user suites | PASS | Live Google requires external provider |
| API keys | Connect Agent/API Keys | Key create/list/rotate/revoke routes | SHA-256 key hash, project tenant binding | Scopes, project/tenant ownership | None | Connect agent acceptance suite | PASS | None |
| MCP Streamable HTTP | Connect Agent MCP tab | `/mcp` initialize/list/call lifecycle | MCP sessions/tools/receipts persisted | API key/Bearer/RBAC/tenant | MCP clients | MCP Streamable HTTP suite | PASS | Live external downstreams require credentials |
| MCP Stdio | Connect Agent and CLI | `src/mcp/stdio_server.ts` | Receipts/audit via backend | API key forwarding | MCP client process | MCP and Stdio acceptance tests | PASS | None |
| TypeScript SDK | External package | REST client/guard | Backend persistence | API key/Bearer | Running CCK backend | SaaS E2E/targeted suite | PASS | None |
| Python SDK | `packages/cck-python-sdk` | Python REST client | Backend persistence | API key/Bearer | Running CCK backend | `pytest -q`, live snippet | PASS | None |
| CLI | `src/cli/cck.ts` | Scanner, MCP bridge, connectors, PR guard | Local/synthetic operations | Backend auth where required | Git/network only as feature-specific | CLI/QA suites | PASS | External GitHub credentials only for live PR operations |
| Fact/Evidence/Dependency registries | Facts, intelligence views | REST registry routes | JSON/PostgreSQL | Tenant auth | None | Batch/intelligence suites | PASS | None |
| Action Gate | Action Gate/SDK/MCP | `evaluate_action`/gate routes | Receipts/audit persisted | API key/session/RBAC | Downstream gateway | Action Gate/SaaS suites | PASS | Protected upstream boundary depends on SDK/MCP adoption |
| Approval workflow | Human Approval Queue | Approval list/resolve routes | Pending approval/audit persisted | Supervisor auth | None | Security and approval suites | PASS | None |
| Audit chain | Audit Ledger | Ledger append/verify routes | Append-only PostgreSQL/JSON | Tenant auth | None | Audit/security suites | PASS | PGlite chained worker isolation |
| PostgreSQL migrations/RLS | System internals | `PostgresStorageStore` | PostgreSQL migration tables | Runtime role, RLS | Supabase/PostgreSQL credentials | Isolated PGlite subtests; Docker restart | PARTIAL | Production credentials and PGlite test 5 harness |
| Billing/Whop | Plans & Billing | Checkout/cancel/webhook routes | Subscription/history/webhook dedup persisted | Supervisor tenant auth | Whop account/API/plan IDs/webhook secret | Local sandbox and webhook suites | PARTIAL | Live provider credentials unavailable |
| Google/Firebase | Auth modal | Firebase session exchange and Firestore sync | Server account/workspace plus optional Firestore | Verified Firebase ID token | Firebase project/config/client credentials | Browser blocked external test | BLOCKED BY EXTERNAL ACCESS | Live provider project access |
| Browser desktop/mobile | Browser console | React + local server | Real backend state | Auth/session | Chromium/Playwright | `npm run test:browser` | PASS | Live external provider journeys excluded |
