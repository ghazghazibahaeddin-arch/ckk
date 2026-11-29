# CCK — Remaining Blockers & Production Cutover Prerequisites

No blocker weakens fail-closed security or core CCK execution in the verified codebase (`release/cck-final-stabilization`). However, the following external operational steps must be completed before marking CCK `MARKETPLACE READY` and announcing public launch:

---

## 1. Live Cloud Run Deployment Runs Outdated Nov 12 Revision (CRITICAL FOR GLAMA & PUBLIC REMOTE MCP)
- **Observation:** Probing `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app` returned `last-modified: Thu, 12 Nov 2026 14:13:07 GMT` static assets, `404` on `/api/v1/billing/plans`, unauthenticated `200` on `POST /mcp`, and `404` on `notifications/initialized`.
- **Action Required:** With owner approval, merge `release/cck-final-stabilization` into `main`, push to GitHub, deploy to Cloud Run (`europe-west2`), and run a live `@modelcontextprotocol/sdk` verification test against `https://.../mcp`.

## 2. Live Whop API Credentials (`WHOP_COMPANY_API_KEY`) Not Configured in Sandbox Container
- **Observation:** `POST /api/v1/billing/checkout` returns fail-safe HTTP `503` when `WHOP_COMPANY_API_KEY` is absent; full signed StandardWebhooks lifecycle (`payment.succeeded`, replay deduplication, `membership.went_invalid` downgrade, quota enforcement) is verified in sandbox mode.
- **Action Required:** Configure `WHOP_COMPANY_API_KEY`, `WHOP_WEBHOOK_SECRET`, `WHOP_PRO_MONTHLY_PLAN_ID`, and `WHOP_PRO_ANNUAL_PLAN_ID` in Cloud Run secrets before processing live paid upgrades.

## 3. Upstream Dependency Advisories (`bun audit` — 5 Transitive Items)
- **Observation:** `bun audit` reports 5 transitive advisories:
  1. `@grpc/grpc-js@1.9.16` (1 high, 1 low — pinned by `firebase@13.1.0` > `@firebase/firestore`; CCK uses Firestore Web SDK client-side, not Node gRPC server).
  2. `glob@11.1.0`, `minimatch@10.2.6 / 5.1.9`, `serialize-javascript@7.1.2` (2 moderate, 1 low — build-time only under `vite-plugin-pwa@2.0.0`).
- **Action Required:** Monitor upstream `firebase` and `vite-plugin-pwa` major releases or configure package overrides in CI after verifying ABI compatibility.

## 4. CI Runner Needed for Live Firestore Emulator Rules Tests & Python `pytest`
- **Observation:** Container environment lacks a JVM (`java`) binary for `firebase emulators:exec` and lacks `pytest` / `httpx` wheels; all 95 `.py` files pass `python3 -m py_compile` and `firestore.rules` passed static review untouched.
- **Action Required:** Run Firebase Emulator security-rule tests and `pip install -e ".[dev]" -e packages/cck-python-sdk && pytest` in GitHub Actions / Cloud Build.

## 5. Docker MCP Catalog Entrypoint Alignment
- **Observation:** Root `Dockerfile` currently targets the Python FastAPI runtime (`cck.cli.main run-server` on `:8000`), whereas the hardened Streamable HTTP `/mcp` server and `cck mcp` StdIO bridge execute via Node/TypeScript (`server.ts` / `src/cli/cck.ts`).
- **Action Required:** Add a Node/TypeScript MCP container target before submitting a PR to `docker/mcp-registry`.

## 6. Vite Main Frontend Bundle Chunk Size Advisory
- **Observation:** `vite build` bundles secondary dashboard views synchronously (~1.8 MB uncompressed JS).
- **Action Required:** Optionally split secondary dashboard views (`React.lazy()`) post-launch to improve initial load time.
