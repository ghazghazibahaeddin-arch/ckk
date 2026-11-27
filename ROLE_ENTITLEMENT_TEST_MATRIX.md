# CCK — Role, RBAC, Tenant Isolation & Plan Entitlement Test Matrix

All checks below were executed against live staging (`http://127.0.0.1:3199`) via `/tmp/qa_backend_rbac.mjs` and verified in automated regression tests (`tests/ts_tests/security_red_team_regression.test.ts`, `tests/ts_tests/whop_billing.test.ts`).

---

## 1. Multi-Role RBAC Verification (`requireAuth`)

| Actor / Role | Action / Endpoint Attempted | Expected Result | Observed HTTP Status / Outcome | Pass |
|---|---|---|---|---|
| Self-Register (`POST /api/v1/auth/register`) with `role: "admin"` | Attempt privilege self-escalation on registration | Ignored / clamped to workspace role (never `admin`) | `201` with non-admin tenant role (`selfEscalationOnRegisterPrevented: true`) | PASS |
| Supervisor invites member with `role: "admin"` (`POST /api/v1/auth/members`) | Attempt inviting unauthorized `admin` role | Clamped safely to allowed member role (`operator` / `viewer`) | `201` with `user.role === "operator"` (never `admin`) | PASS |
| `viewer` | `GET /api/v1/receipts` (read receipts in own tenant) | Allowed (`ALL_AUTH_ROLES`) | `200 OK` | PASS |
| `viewer` | `POST /api/v1/projects` (create workspace project) | Forbidden | `403 FORBIDDEN` | PASS |
| `viewer` | `POST /api/v1/approvals/:id/resolve` | Forbidden | `403 FORBIDDEN` | PASS |
| `operator` | `POST /api/v1/policies` (modify firewall policy) | Forbidden (`SUPERVISOR_ROLES` required) | `403 FORBIDDEN` | PASS |
| `developer` | `POST /api/v1/projects/:id/keys` (mint project API key) | Forbidden (`SUPERVISOR_ROLES` required) | `403 FORBIDDEN` | PASS |
| `supervisor` | `POST /api/v1/approvals/:id/resolve` | Allowed (`SUPERVISOR_ROLES`) | `200 OK` (`APPROVED`) | PASS |
| `agent` (`cck_live_...` API key) | `POST /api/v1/actions/evaluate` & `POST /api/v1/agents/:id/heartbeat` | Allowed (`AGENT` scoped execution) | `200 OK` | PASS |
| `agent` (`cck_live_...` API key) | `POST /api/v1/auth/members` | Forbidden | `403 FORBIDDEN` | PASS |

---

## 2. Multi-Tenant & Cross-Tenant Isolation Matrix

| Cross-Tenant Vector | Test Scenario | Observed HTTP Status | Pass |
|---|---|---|---|
| Receipt inspection | Tenant B requests Tenant A's `receipt_id` (`GET /api/v1/receipts/:id`) | `403 FORBIDDEN` | PASS |
| Header tenant spoofing | Tenant B sends `x-tenant-id: <tenantA>` (`GET /api/v1/receipts`) | `403 FORBIDDEN` | PASS |
| Project API key listing | Tenant B requests `GET /api/v1/projects/:projA/keys` | `403 FORBIDDEN` | PASS |
| Capability probe retention | Tenant A mints `rcpt-A`, runs `evaluate-capability` (`200` probe cycles) -> reads `rcpt-A` | `200 OK` (not evicted by probes or other tenants) | PASS |
| Shared receipt token | Unauthenticated fetch without `share_token` / with invalid `share_token` | `401` / `403`; valid token returns `200 OK` | PASS |
| Default receipt redaction | `GET /api/v1/receipts/:id` (default `redact=true`) | `shareable_token` masked as `"***REDACTED***"` | PASS |

---

## 3. SSRF & Whop Billing Entitlement Matrix

| Security / Billing Vector | Input / Scenario | Observed Result | Pass |
|---|---|---|---|
| Alert Webhook SSRF (Cloud Metadata) | `POST /api/v1/alert-webhooks` with `http://169.254.169.254/latest/meta-data/` | `400 Bad Request` (blocked before save/egress) | PASS |
| Alert Webhook SSRF (Loopback) | `POST /api/v1/alert-webhooks` with `http://127.0.0.1:8080/internal` | `400 Bad Request` (blocked before save/egress) | PASS |
| Pricing Catalog Guard | `GET /api/v1/billing/subscription` + Pricing UI | Free `$0`, Pro Monthly `$19`, Pro Annual `$190`; zero Team plan | PASS |
| Free Tier Project Quota | Create >3 projects on Free plan | `[201, 402, 402, 402]` (`402 Payment Required` at cap) | PASS |
| Whop Stale Timestamp | Signed webhook older than tolerance window (`-600s`) | `401 Unauthorized` | PASS |
| Whop Event Replay | Identical signed `evt_rep_*` sent twice | 1st: `"outcome":"applied"`, 2nd: `"outcome":"ignored_duplicate"` | PASS |
| Whop Cancellation Lifecycle | Signed `membership.went_invalid` webhook | `200 OK`; tenant reverts cleanly from `PRO ACTIVE` to `FREE` | PASS |
