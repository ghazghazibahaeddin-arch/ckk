# CCK — Causal Continuity Kernel

**Positioning:** Decision Integrity Infrastructure for Autonomous AI Agents  
**MCP Server Name:** `cck-mcp-server` (`v0.2.0`)  
**Protocol Version:** MCP `2025-03-26` (and `2024-11-05` fallback)  
**Supported Transports:** Streamable HTTP (`POST`/`GET`/`DELETE /mcp`), Local StdIO Bridge (`npx tsx src/cli/cck.ts mcp`)  
**Authentication:** Fail-closed Bearer token (`Authorization: Bearer cck_live_...` or tenant session token)

---

## What CCK Does

Autonomous AI agents routinely invoke external tools, issue refunds, deploy services, and mutate databases based on **stale memory, poisoned context, or invalidated state**.

**CCK (Causal Continuity Kernel)** inserts a physical, fail-closed **Action Gate & MCP Runtime Enforcement Gateway** between AI agents and real-world side effects. Before an agent executes a protected tool call or state mutation, CCK verifies live preconditions, evidence freshness TTLs, delegation scopes, budget caps, emergency kill switches, and policy rules — returning one of four deterministic verdicts:

- `ALLOW` — Preconditions verified fresh and compliant; mints a cryptographic SHA-256 Decision Receipt.
- `BLOCK` — Precondition drift, stale/invalidated evidence, prompt injection, SSRF target, or policy violation detected; execution is halted fail-closed.
- `REQUIRE_APPROVAL` — Sensitive mutation routed to a supervisor human-approval queue.
- `REVALIDATE` — Stale or conflicting evidence detected; fresh confirmation required before proceeding.

---

## Exposed MCP Tools (`tools/list`)

1. **`cck_evaluate_action`** — Evaluate a planned agent capability/target/command against live facts, precondition dependencies, policies, kill switches, and budgets before execution.
2. **`cck_gateway_call`** — Invoke a registered downstream MCP upstream tool physically gated by the CCK Runtime Enforcement Gateway (`ALLOW` only).
3. **`cck_record_evidence`** — Record verified external state observations (`entity_id`, `field_name`, `value`) via the idempotent Change Radar with automatic drift invalidation.
4. **`cck_verify_heartbeat`** — Verify agent connectivity and update tenant-scoped `last_seen_at` status (`DISCONNECTED` -> `CONNECTED`).
5. **`cck_get_receipt`** — Retrieve an immutable, tenant-scoped SHA-256 Decision Receipt (`shareable_token` redacted automatically on MCP read).

*Plus dynamic `[CCK Enforced MCP Upstream]` tools registered per tenant in the CCK MCP Runtime Gateway.*

---

## Security & Trust Properties

- **Fail-Closed By Default:** Missing credentials return `401 Unauthorized` (`WWW-Authenticate: Bearer realm="CCK MCP Server"`). Viewer roles cannot invoke mutating tools (`403 Forbidden`).
- **Tenant & Session Isolation:** `Mcp-Session-Id` bindings enforce strict tenant matching (`403` on cross-tenant replay).
- **Tamper-Evident Audit Ledger:** Every gate verdict appends to a SHA-256 hash-chained audit ledger with verifiable Decision Receipts.
- **SSRF, Prompt-Injection & Idempotency Defenses:** Blocks loopback/cloud-metadata targets (`169.254.169.254`), prompt-override command patterns, and replay duplicates.
- **No Unauthenticated Bypasses:** Every action evaluation and gateway call requires a verified tenant/project credential.

---

## Support, Policies & Links

- **Repository:** https://github.com/ghazghazibahaeddin-arch/cck
- **Hosted Control Plane:** https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app
- **Hosted MCP Endpoint:** `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp`
- **Privacy Policy:** `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/privacy`
- **Terms of Service:** `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/terms`
- **Billing / Early Access:** https://whop.com/baha-1a44/cck-pro-early-access/
- **Security & Maintainer Contact:** `bahaghazghazi@gmail.com`
