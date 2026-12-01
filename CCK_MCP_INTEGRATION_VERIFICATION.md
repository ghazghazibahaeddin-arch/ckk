# CCK — MCP Integration Verification Report

**Protocol Implemented:** MCP `2025-03-26` (Streamable HTTP `/mcp` + `/api/v1/mcp` alias & CLI Stdio `npx tsx src/cli/cck.ts mcp`)  
**Verification Status:** **VERIFIED END-TO-END (HTTP + CLI Stdio + UI Discovery/Probe)**

---

## 1. Exposed MCP Tools & Scope Requirements

Verified via authenticated `tools/list` response on `POST http://127.0.0.1:3000/mcp`:
1. `cck_evaluate_action` — Pre-execution Action Gate verdict & cryptographic receipt (requires `mcp:invoke` + `gate:evaluate`).
2. `cck_gateway_call` — Governed proxy invocation to registered upstream MCP servers.
3. `cck_record_evidence` — Record grounded observation/evidence into tenant registry (requires `evidence:write`).
4. `cck_verify_heartbeat` — Verify agent credentials and update `CONNECTED` heartbeat telemetry (requires `agent:heartbeat`).
5. `cck_get_receipt` — Fetch redacted decision receipt (requires `receipts:read`).

---

## 2. Real Executed Handshake & Tool Call Evidence

### A. Streamable HTTP (`POST http://127.0.0.1:3000/mcp`)
Authenticated with a freshly minted scoped `cck_live_` token (`scopes: ["mcp:invoke", "gate:evaluate", "receipts:read"]` on workspace `proj-eb08bfdf`):
1. **`initialize`** -> HTTP `200`, returned `mcp-session-id` header and `protocolVersion: "2025-03-26"`.
2. **`notifications/initialized`** -> Accepted cleanly with `mcp-session-id`.
3. **`tools/list`** -> Returned all `5` registered tools (`cck_evaluate_action`, `cck_gateway_call`, `cck_record_evidence`, `cck_verify_heartbeat`, `cck_get_receipt`).
4. **`tools/call` (`cck_evaluate_action`)** -> Returned `decision: "ALLOW"`, `receipt_id: "rcpt-930e170c"`, `action_id: "act-6bc522ae"`, `audit_id: "aud-8720bc00-4"`, and HMAC signature (`cck_sig_v1_...`).

### B. CLI Stdio Bridge (`npx tsx src/cli/cck.ts mcp`)
Executed via `child_process.spawnSync` piping newline-delimited JSON-RPC over stdin (`CCK_URL=http://127.0.0.1:3000` + `CCK_API_KEY`):
- Process exit code: `0`, `2` JSON-RPC responses returned (`initialize` + `tools/call`).
- `tools/call` (`cck_evaluate_action`, command `stdio_dispatch()`) -> Returned `decision: "ALLOW"`, `receipt_id: "rcpt-8bef0950"`, `audit_id: "aud-d59b3b25-6"`.

### C. Negative Auth & Scope Tests (Verified in `npm test` + Gemini Scenarios F, G, H)
- Missing/invalid/revoked `cck_live_` tokens rejected with JSON-RPC `-32001` / HTTP `401` or `403`.
- Key holding `receipts:read` only rejected when invoking `cck_evaluate_action` (`gate:evaluate` missing -> `403 INSUFFICIENT_KEY_SCOPE`).
- Cross-tenant `x-tenant-id` mismatch rejected with `403`.

### D. Browser UI Verification (`Connect Your Agent -> MCP Connector`)
Playwright E2E verified one-click **Mint Key & Load**, JSON client configuration generators (**Claude Code**, **Cursor**, **VS Code**, **Local Stdio**), copy actions, and **Test MCP Connection** transitioning badge state to **`Connected`**.
