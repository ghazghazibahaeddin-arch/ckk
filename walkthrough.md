# Security Summary

This security audit and hardening pass across the **CCK — AI Agent Action Control & Reliability Platform** resolved high-impact vulnerabilities across authentication, session management, webhook ingestion, action-gate enforcement, SSRF filtering, tenant isolation, and verification integrity. All changes were compiled, type-checked, and verified end-to-end against the live Express/Vite server (`123/123` automated tests passing across `25` suites).

## High-Risk Vulnerabilities Resolved

1. **Webhook Cross-Tenant Fact Tampering & Delayed Replay Rejection**
   - **Risk:** `POST /api/v1/webhooks/ingest` previously accepted a client-supplied `x-tenant-id` header or `tenant_id` field even when signed with the default fallback secret, allowing an attacker to alter facts in another tenant's workspace. Timestamp freshness checks also occurred after payload field validation.
   - **Fix:** In `server.ts`, production environments now fail closed (`503`) if `CCK_WEBHOOK_SECRET` is missing for unauthenticated HMAC webhooks, default fallback signatures are blocked (`403`) from targeting non-default tenants, and `ingestChangeRadarPayload` no longer allows cross-tenant fact lookup collisions. Timestamp replay validation (`X-CCK-Timestamp` / `X-Timestamp`) now executes before body field checks so expired requests fail fast with `401 EXPIRED_TIMESTAMP`.

2. **Action Gate Idempotency Cache Bypass & Payload Conflict**
   - **Risk:** Idempotency lookup in `evaluateActionGateCore` ran *before* SSRF, prompt-injection, and destructive-command checks, did not compare action payloads bound to an idempotency key, and matched unowned seeded executions across tenants.
   - **Fix:** Security guards (SSRF, prompt injection, destructive command detection) now evaluate *before* idempotency replay. Idempotency records are strictly bound to `(tenant_id, idempotency_key)` and compared against a SHA-256 request fingerprint (`capability`, `target`, `command`, `parameters`), rejecting altered payloads with `409 IDEMPOTENCY_KEY_CONFLICT` (`decision: BLOCK`).

3. **Encoded & Private-Network SSRF Bypasses in Action Gate**
   - **Risk:** `evaluateActionGateCore` checked only string literals (`localhost`, `127.0.0.1`, `169.254.169.254`), allowing hex (`http://0x7f000001`), decimal (`http://2130706433`), shorthand (`http://127.1`), IPv6 loopback (`http://[::1]`), and RFC1918 private addresses (`10.0.0.x`, `192.168.x.x`) to pass.
   - **Fix:** All URL-shaped targets and callback parameters (`target`, `target_url`, `endpoint_url`, `webhook_url`, `callback_url`) are now validated through `isRadarUrlSafe(..., false)`, while client-controlled `allow_loopback` overrides across Radar, MCP, Revalidation, and Egress routes are disabled in production unless `CCK_ALLOW_TEST_LOOPBACK=true`.

4. **Browser Token Persistence in `localStorage` & Cookie CSRF Protection**
   - **Risk:** Session tokens (`cck_user_session`) were stored in `localStorage`, exposing credentials to client-side script access, and receipt share links omitted the required `share_token`.
   - **Fix:** `server.ts` now issues `HttpOnly` session cookies (`SameSite=None; Secure; Partitioned` over HTTPS, `SameSite=Lax` on local HTTP) on registration, login, Firebase session exchange, and sandbox creation, with CSRF enforcement (`X-Requested-With` or matching `Origin`) on cookie-authenticated mutations. `src/App.tsx` keeps tokens in React memory only, scrubs legacy `cck_user_session` keys from `localStorage`, restores browser sessions via `GET /api/v1/auth/me` with `credentials: 'include'`, and includes `share_token` on generated receipt verification links.

5. **Global Baseline Policy/Resource Tampering, Heartbeat DoS, & Cross-Tenant Leaks**
   - **Risk:** Tenants could disable built-in global policies (`POL-SEC-001`), revoke unowned global contracts/mandates/skills, corrupt an agent's `CONNECTED` status via unauthenticated heartbeats, disable adoption analytics globally for all tenants, or inject arbitrary properties in `/api/v1/workspace/sync`.
   - **Fix:** Global unowned policies, contracts, mandates, and skills now reject modification/deletion (`403 FORBIDDEN`). Unauthenticated heartbeat calls return `401`/`403` without mutating `agent.status`. Workspace sync maps an explicit field allowlist only. Analytics opt-out (`PUT /api/v1/analytics/privacy-settings`) is isolated per tenant (`tenant_opt_outs[tenantId]`), and `GET /api/v1/audits/verify-chain` scopes `total_records` to the caller's tenant.

6. **De-Stubbing Security Verification Endpoints & Hardening Secret Fallbacks**
   - **Risk:** `POST /api/v1/scenarios/run` returned hardcoded results, `POST /api/v1/agents/:id/evaluate-capability` used `Math.random()` and always returned `100%` pass, `executeReplayPackHarness` always marked tests passed, static fallback secrets existed in `server.ts`, `governance_engine.ts`, and `secret_broker.ts`, and `docker-compose.cloud.yml` contained a literal database password.
   - **Fix:** Scenarios now execute real isolated `evaluateActionGateCore` vectors (`6/6` verified); capability evaluations run real gate/skill checks with measured p95 latency; replay harnesses validate patch definitions, test invariants, and secret redaction; runtime signing fallbacks use `crypto.randomBytes(32)`; checkout/CI origins are host-validated; `docker-compose.cloud.yml` uses `${POSTGRES_PASSWORD:-CHANGE_ME_LOCAL_DEV}`; and `firebase-blueprint.json` + `firestore.rules` synchronize roles (`supervisor`) and bound `workspaces.members` list size (`<= 100`).

---

## PoC Verification

All findings were tested against the live server on `http://127.0.0.1:3000` before and after remediation using synthetic test tenants (`alpha` and `bravo`) and permanent automated regression tests (`tests/ts_tests/security_red_team_regression.test.ts`):

- **Spoofed Webhook Fact Mutation:**
  - *Before:* Signed payload with `x-tenant-id: <victim>` mutated the victim tenant's fact to `INVALIDATED` (`200 OK`).
  - *After:* Rejected with `403 FORBIDDEN`; victim fact remained `VALID`. Expired timestamps fail with `401 EXPIRED_TIMESTAMP`.
- **Idempotency Bypass & Payload Tampering:**
  - *Before:* Reusing a benign `idempotency_key` (or seeded `seed-settled-998`) with `command: "rm -rf /"` returned cached `ALLOW`.
  - *After:* Destructive payloads return `decision: "BLOCK"` (`POL-SEC-001`), altered benign payloads return `409 IDEMPOTENCY_KEY_CONFLICT`, and cross-tenant `seed-settled-998` does not hit cache.
- **Alternative-Encoded SSRF (`0x7f000001`, `2130706433`, `127.1`, `[::1]`, `10.0.0.15`):**
  - *Before:* Returned `decision: "ALLOW"`.
  - *After:* Every vector returns `decision: "BLOCK"` matched to `POL-SEC-SSRF`.
- **Global Policy Tampering (`PATCH`/`DELETE /api/v1/policies/POL-SEC-001`):**
  - *Before:* Any tenant supervisor could disable `POL-SEC-001` (`200 OK`).
  - *After:* Rejected with `403 FORBIDDEN`.
- **Unauthenticated Heartbeat Status Corruption:**
  - *Before:* Unauthenticated `POST /api/v1/agents/:id/heartbeat` overwrote `status` to `INVALID_CREDENTIALS`.
  - *After:* Returns `401 INVALID_CREDENTIALS` while preserving `status: "CONNECTED"`.
- **Per-Tenant Analytics Opt-Out Isolation:**
  - *Before:* Tenant B opting out disabled recording for Tenant A.
  - *After:* Tenant B's opt-out suppresses only Tenant B (`recorded: false`) while Tenant A remains `recorded: true`.
- **HttpOnly Cookie Auth, CSRF Guard, De-Stubbed Scenarios & RBAC/Billing:**
  - `POST /api/v1/auth/register` sets `HttpOnly` `cck_session`; cross-origin cookie `POST` without `X-Requested-With` returns `403 CSRF_CHECK_FAILED`.
  - `POST /api/v1/scenarios/run` executes all `6` live checks (`6/6` passed).
  - `POST /api/v1/agents/:id/evaluate-capability` fails authentically (`0%` pass rate) when passed a revoked skill.
  - Multi-role RBAC (`viewer`, `operator`, `supervisor`) and Free (`$0`) vs Pro (`$19/mo`, `$190/yr`) gating verified (`123/123` tests passing, `npm run build` and `tsc --noEmit` passing with zero errors).

### Remaining Supply-Chain Advisories (`bun audit`)
- `5` transitive advisories remain in upstream dependencies (`@grpc/grpc-js` under `firebase`, and `glob`, `minimatch`, `serialize-javascript` under build-time `vite-plugin-pwa`). No direct code exposure exists in runtime routes, and upgrading these requires bumping upstream major versions of `firebase` / `vite-plugin-pwa`.
