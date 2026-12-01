# CCK — Customer Onboarding Guide

Follow these exact steps to connect your AI agent, IDE, or service to CCK (**Causal Continuity Kernel**).

---

## Step 1: Authenticate & Open Your Workspace
1. Open the CCK Console and sign in with email/password, Google Firebase Auth, or click **Launch Isolated Sandbox** for immediate tenant-isolated testing.
2. Navigate to **Connect Your Agent** in the left sidebar.

---

## Step 2: Mint a Least-Privilege API Key (`cck_live_...`)
1. Open the **API Keys & Access** tab.
2. Enter a descriptive key name (for example, `Claude Code MCP Key`) and select only the required scopes:
   - `gate:evaluate` — Pre-execution Action Gate checks
   - `mcp:invoke` — Streamable HTTP `/mcp` & CLI Stdio tool execution
   - `evidence:write` — Grounded evidence & webhook updates
   - `receipts:read` — Signed Decision Receipt lookup
   - `agent:heartbeat` — Agent readiness heartbeat
3. Click **Issue API Key** and copy the token immediately. Plaintext tokens are displayed once and stored only as SHA-256 hashes. Use **Rotate** or **Revoke** from the workspace keys table at any time.

---

## Step 3: Connect via MCP (Claude Code, Cursor, VS Code, or Local Stdio)
1. Open the **MCP Connector** tab.
2. Choose your client tab (**Claude Code**, **Cursor**, **VS Code**, or **Local Stdio**) and click **Copy JSON Config**.
   - Streamable HTTP Endpoint: `<BASE_URL>/mcp` (header `Authorization: Bearer <CCK_API_KEY>`)
   - Local Stdio Command: `npx tsx src/cli/cck.ts mcp` (with `CCK_URL` and `CCK_API_KEY`)
3. Paste your key (or click **Load into Tester**) and run **Test MCP Connection**. Confirm status changes to **`Connected`** and all `5` CCK tools appear.

---

## Step 4: Wrap External Side Effects with the SDK
Open the **SDK Integration** tab to copy ready-to-run TypeScript (`packages/cck-ts-sdk`) or Python (`packages/cck-python-sdk`) code using `withCCKGuard` / `with_cck_guard`.

- **Fail-Closed Enforcement Boundary:** CCK governs every tool/mutation routed through `withCCKGuard`, `with_cck_guard`, `POST /api/v1/actions/evaluate`, or `/mcp`. Any tool call that skips CCK wrappers is unguarded by definition.
- Handle verdicts deterministically:
  - `ALLOW` -> execute downstream action and persist `receipt_id`
  - `BLOCK` -> halt immediately (`CCKBlockedError`)
  - `REVALIDATE` -> re-fetch source facts (`CCKRevalidationRequiredError`)
  - `REQUIRE_APPROVAL` -> pause for supervisor approval (`CCKApprovalRequiredError`)

Click **Run Live SDK Check** in the UI to verify connectivity (`Connected`).

---

## Step 5: Inspect Facts, Receipts, Approvals & API Docs
- View **Action Gate** and **CCK Failure Lab** to test drift scenarios and inspect redacted cryptographic receipts (**Share Link** generates authorized verification URLs).
- Browse **API Docs & Schemas** (or visit `/api-docs` and `/api/v1/openapi.json`) for complete endpoint schemas, pagination (`limit`, `offset`, `X-Total-Count`), `X-Correlation-Id` headers, and error codes.
