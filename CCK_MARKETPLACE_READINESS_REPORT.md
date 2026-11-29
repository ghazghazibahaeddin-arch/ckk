# CCK — Marketplace Readiness & Glama Connector Report

**Branch Verified:** `release/cck-final-stabilization`  
**Canonical Hosted Remote MCP Endpoint (Once Redeployed):**  
`https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp`  
*(Backward-compatible alias: `/api/v1/mcp`)*

---

## 1. Glama Hosted Connector Investigation & Live Cloud Run Verification

### Exact Endpoint Details (Verified on `release/cck-final-stabilization`)
- **Streamable HTTP Endpoint URL:** `https://<host>/mcp` (canonical) and `https://<host>/api/v1/mcp` (alias)
- **Protocol Versions Supported:** `2025-03-26` (default), `2024-11-05`
- **HTTP Methods Supported:**
  - `POST /mcp` — JSON-RPC 2.0 requests (`initialize`, `ping`, `tools/list`, `tools/call`), JSON-RPC batches, and notifications (`notifications/initialized` -> `202 Accepted` with empty body). Returns `Mcp-Session-Id` header on `initialize` and `Access-Control-Expose-Headers: Mcp-Session-Id`.
  - `GET /mcp` — Authenticated SSE stream (`Accept: text/event-stream` -> `200 text/event-stream` emitting `cck-mcp-stream-ready`, otherwise `406`).
  - `DELETE /mcp` — Terminates active MCP session (`204 No Content`).
- **Required Authentication Headers:**
  - `Authorization: Bearer <CCK_API_KEY>` (project-scoped `cck_live_...` agent credential or active Bearer session token)
  - Optional: `Mcp-Session-Id: <uuid>` (returned on `initialize`; strictly bound to the initializing `tenant_id`, returning `403` on cross-tenant reuse)
- **Exposed Built-In MCP Tools (5 Tools + Tenant-Registered Upstreams):**
  1. `cck_evaluate_action` (`capability`, `target`, optional `entity_id`, `command`, `parameters`, `session_id`, `agent_id`)
  2. `cck_gateway_call` (`tool_name`, `target`, optional `entity_id`, `required_fact_field`, `arguments`)
  3. `cck_record_evidence` (`entity_id`, `field_name`, `value`)
  4. `cck_verify_heartbeat` (`agent_id`)
  5. `cck_get_receipt` (`receipt_id`)
- **Official Client Verification (`@modelcontextprotocol/sdk` v1.32.2):**
  - Executed `Client` + `StreamableHTTPClientTransport` against local staging (`http://127.0.0.1:3000/mcp`): verified `401` unauthenticated fail-closed guard, `cck_live_...` auth, `Mcp-Session-Id`, `listTools()` (5 tools), `cck_verify_heartbeat`, `cck_record_evidence` (`paid` -> `refunded`), `cck_evaluate_action` (`ALLOW` -> `BLOCK`), `cck_get_receipt` (`***REDACTED***` token), `cck_gateway_call` fail-closed block, and `terminateSession()` (`DELETE`).

### Live Cloud Run Production Status: **NOT READY WITHOUT REDEPLOYMENT**
Direct HTTPS probes against `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app` proved the active production deployment still serves a `Thu, 12 Nov 2026` pre-hardening build:
- `POST /mcp` accepts unauthenticated `initialize` and `tools/list` (`200` with only 3 tools, missing `cck_gateway_call` and `cck_get_receipt`).
- `POST /mcp` with `notifications/initialized` returns `404 Method not found: notifications/initialized`, which breaks Glama / Streamable HTTP SDK clients during handshake.
- `GET /mcp` returns `200 text/html` (SPA fallback HTML) rather than SSE / `406`.
- `GET /api/v1/billing/plans` returns `404`.

**Recommendation:** Merge/deploy `release/cck-final-stabilization` to Cloud Run (once authorized), re-run the `@modelcontextprotocol/sdk` probe against the live `https://.../mcp` URL, create a dedicated Glama test workspace API key (`cck_live_...`) for Glama's Bearer Test Profile, and then submit to Glama.

---

## 2. Package Assets Prepared (`release/cck-final-stabilization`)

| Artifact | Purpose | Status |
|---|---|---|
| `server.json` | Official MCP Registry manifest (`io.github.ghazghazibahaeddin-arch/cck`, schema `2025-12-11`) | Ready in branch |
| `public/cck-icon-400.png` | Exact `400x400` PNG marketplace logo rendered from `public/icon.svg` | Verified (`400x400` PNG, 72 KB) |
| `GET /privacy` & `GET /terms` | Public HTML legal policy pages required by marketplaces | Live in `server.ts` + verified in Playwright |
| `llms-install.md` | Agent-readable MCP setup guide (Cline / Claude / Cursor) | Ready in branch |
| `MARKETPLACE_LISTING.md` | Full store listing copy (capabilities, security, links, support email) | Ready in branch |
| `MARKETPLACE_SHORT_DESCRIPTION.md` | Character-bounded summaries (<=80, <=160, <=250 chars) | Ready in branch |
| `MARKETPLACE_INSTALLATION_GUIDE.md` | Streamable HTTP, StdIO CLI, and `curl` verification guide | Ready in branch |
| `MARKETPLACE_PLATFORM_CHECKLIST.md` | Platform-by-platform audit (Glama, Official Registry, LobeHub, Cline, Docker MCP Catalog) | Ready in branch |
