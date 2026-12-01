# CCK — Complete Feature Inventory

**Audit Baseline:** Workspace `server.ts` (`v0.2.0`), `src/App.tsx`, `src/components/ConnectAgentHubView.tsx`, `src/governance/`, `src/assurance/`, `src/intelligence/`, `src/storage/`, `src/billing/`, `src/mcp/`, `packages/cck-ts-sdk`, `packages/cck-python-sdk`, `src/cli/`.  
**Verification Method:** Executed end-to-end via automated unit/integration test suites (`156/156` passing across `30` suites), real Gemini AI agent tool-calling suite (`10/10` passing), Playwright headless browser QA, live Streamable HTTP & CLI Stdio MCP probes, and Postgres/PGlite persistence harness.

---

## 1. Platform Feature Matrix & Explicit Verification Status

| Domain | Feature | Primary Location | Verification Path | Status |
| --- | --- | --- | --- | --- |
| **Auth & Tenancy** | Password registration, scrypt login, `HttpOnly` cookie sessions (`cck_sess_`), CSRF guard | `server.ts` | `npm test` + Playwright + HTTP API | **VERIFIED** |
| **Auth & Tenancy** | Isolated Sandbox Login (`POST /api/v1/auth/sandbox`) | `server.ts`, `src/App.tsx` | Playwright E2E + `release_security_and_integration.test.ts` | **VERIFIED** |
| **Auth & Tenancy** | Firebase Auth session exchange (`POST /api/v1/auth/firebase`) | `server.ts`, `src/firebase.ts` | Auth middleware + config check | **VERIFIED (Client SDK active; Firebase Admin optional)** |
| **Auth & Tenancy** | Scoped API Keys (`cck_live_`), SHA-256 storage, Rotate & Revoke, least-privilege scopes (`*`, `gate:evaluate`, `mcp:invoke`, `evidence:write`, `receipts:read`, `agent:heartbeat`) | `server.ts`, `ConnectAgentHubView.tsx` | `npm test` + Gemini Scenarios F & G + Playwright UI | **VERIFIED** |
| **Auth & Tenancy** | Multi-role RBAC (`viewer`, `operator`, `supervisor`) & cross-tenant isolation (`403`) | `server.ts` | `ROLE_ENTITLEMENT_TEST_MATRIX.md` + `npm test` + Gemini H | **VERIFIED** |
| **Zero-Bypass Gate** | Precondition evaluation (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `REVALIDATE`) | `server.ts`, `src/governance/` | `npm test` + Gemini A–E, I, J + Playwright Action Gate | **VERIFIED** |
| **Zero-Bypass Gate** | SSRF validation (IPv4/hex/decimal/IPv6/RFC1918), destructive command guard, prompt injection guard | `server.ts` | `security_red_team_regression.test.ts` + Gemini J | **VERIFIED** |
| **Zero-Bypass Gate** | Replay / Idempotency key deduplication (`409 IDEMPOTENCY_KEY_CONFLICT` on mismatch) | `server.ts` | `npm test` + Gemini Scenario I | **VERIFIED** |
| **Facts & Evidence** | Grounded Facts registry, TTL freshness, invalidation (`/api/v1/facts/invalidate`) | `server.ts` | `npm test` + Gemini B, C | **VERIFIED** |
| **Facts & Evidence** | Tracked Entities endpoint (`GET /api/v1/entities`) | `server.ts` | HTTP tenant-scoped verification | **VERIFIED** |
| **Facts & Evidence** | Evidence ledger ingestion (`POST /api/v1/evidence`) & Signed Webhook Change Radar (`POST /api/v1/webhooks/ingest`, fail-closed without fallback secret) | `server.ts` | `release_security_and_integration.test.ts` + Gemini E | **VERIFIED** |
| **Audit & Receipts** | Tamper-evident SHA-256 chained audit ledger + `/api/v1/audits/verify-chain` | `server.ts` | `npm test` + paginated `X-Total-Count` check | **VERIFIED** |
| **Audit & Receipts** | Cryptographic HMAC Decision Receipts, mandatory server-side redaction (`?redact=false` blocked), `POST /api/v1/receipts/:id/share`, public verification | `server.ts`, `src/App.tsx` | `release_security_and_integration.test.ts` + Playwright Receipts modal | **VERIFIED** |
| **Approvals & Risk** | Human Approval Queue, resolve (`APPROVE` / `REJECT`), Slack interactive approval callback | `server.ts`, `src/App.tsx` | `npm test` + Gemini Scenario D | **VERIFIED** |
| **Assurance Engine** | Execution Contracts, Principal Mandates, Verified Skills (`SkillImpactReceipt`), Incident & Correction/Replay Packs | `src/assurance/`, `server.ts` | `npm test` | **VERIFIED** |
| **Controls & Vault** | Sub-agent Delegation Chains, USD/Call Budgets, Kill Switches, Circuit Breakers, Ephemeral Secret Leases, Data Flow & Egress Guards | `src/governance/`, `src/intelligence/`, `server.ts` | `npm test` | **VERIFIED** |
| **MCP Integration** | Streamable HTTP JSON-RPC 2.0 (`/mcp` & `/api/v1/mcp`: `initialize`, `notifications/initialized`, `tools/list`, `tools/call`) | `src/mcp/mcp_server.ts`, `server.ts` | Live `tools/call` probe + `ConnectAgentHubView` UI test | **VERIFIED** |
| **MCP Integration** | Local CLI Stdio MCP Bridge (`npx tsx src/cli/cck.ts mcp`) + Static Privacy-Safe Scanner (`cck scan`) | `src/cli/cck.ts` | `spawnSync` JSON-RPC Stdio test + `cck scan . --format json` | **VERIFIED** |
| **SDKs** | Official TypeScript SDK (`packages/cck-ts-sdk` v0.2.0: `CCKClient`, `withCCKGuard`, `evaluateAction`, `heartbeat`, error classes) | `packages/cck-ts-sdk/` | `tsc` + `npx tsx examples/sdk_consumer_example.ts` | **VERIFIED** |
| **SDKs** | Official Python SDK (`packages/cck-python-sdk` v0.2.0: `CCKClient`, `with_cck_guard`, exception classes) | `packages/cck-python-sdk/` | Live Python HTTP guard execution against `:3000` | **VERIFIED** |
| **Developer Experience** | Connect Your Agent 5-tab hub (MCP Connector, SDK Integration, API Keys & Access, API Docs & Schemas, Integration Status) | `src/components/ConnectAgentHubView.tsx` | Playwright E2E + Dark/Light + Desktop/Tablet/Mobile | **VERIFIED** |
| **Developer Experience** | OpenAPI 3.0.3 JSON (`GET /api/v1/openapi.json`) & HTML Documentation (`GET /api-docs`) | `src/api_docs.ts`, `server.ts` | HTTP `200` + Playwright `/api-docs` check | **VERIFIED** |
| **Security Telemetry** | `X-Correlation-Id` tracing, sanitized security event log & alert thresholds (`GET /api/v1/security/events`, `/api/v1/security/alerts`) | `server.ts` | HTTP auth-failure trigger + supervisor query | **VERIFIED** |
| **AI Agent Validation** | Real LLM-powered Gemini Validation Suite (`POST /api/v1/agent-validation/run`) using `@google/genai` + `gemini-3.1-flash-lite` | `src/agent_validation/gemini_agent_runner.ts` | `10/10` real multi-turn tool-calling scenarios executed | **VERIFIED** |
| **Billing & Quotas** | Whop billing plans (`GET /api/v1/billing/plans`), StandardWebhooks verification, plan quota checks | `src/billing/`, `server.ts` | `npm test` + Playwright Billing UI | **VERIFIED (Live checkout requires `WHOP_COMPANY_API_KEY`)** |
| **Persistence** | Canonical PostgreSQL / Supabase driver + migrations (`001`–`003`), RLS isolation, append-only triggers, encrypted backup/import CLI | `src/storage/`, `migrations/`, `src/cli/migrate_postgres.ts` | `postgres_persistence.test.ts` (`8/8` PGlite) + CLI `migrate --pglite-dir` | **VERIFIED ON EMBEDDED POSTGRES (Live Supabase DSN unset in dev env)** |
| **Live Production (`europe-west2`)** | Cloud Run deployed revision (`v0.1.0`) | `https://...europe-west2.run.app/` | Read-only `GET /health` only (untouched per release policy) | **EXTERNAL BLOCKER — UNREMEDIATED LIVE REVISION** |
