# CCK — UI Interaction Audit Report

**Target Staging Environment:** `http://127.0.0.1:3199` (Chromium headless via Playwright)  
**Viewports Tested:** Desktop (`1440x900`), Tablet (`768x1024`), Mobile (`390x844`)

---

## 1. Navigation & Localization Sweep (35 Views)

All **35 sidebar navigation tabs** were clicked sequentially in an authenticated browser session on Desktop (`1440x900`):
- **Arabic / Mixed-Language Regression Check:** `0 / 35` tabs contained Arabic characters (`[\u0600-\u06FF]`). Landing page and modals also scored `0` Arabic characters.
- **Persistence Telemetry Honesty Check:** Removed misleading `"SQLite WAL"` and `"cck.db active"` UI strings from header badges and system telemetry; replaced with `"Live Engine (JSON Store)"` and `"cck_storage.json active"` (while retaining accurate reference to Python runtime adapters in the architecture overview card).
- **Horizontal Overflow (`scrollWidth <= innerWidth`):**
  - Desktop (`1440x900`): `0 / 35` tabs overflowed (`scrollW: 1440`).
  - Tablet (`768x1024`): `overflowX: false` (`scrollW: 768`).
  - Mobile (`390x844`): **Caught & Fixed** initial `476px` header overflow caused by un-truncated `{currentUser.username}` badge; after applying `truncate max-w-[96px] sm:max-w-[180px]` + `min-w-0`, re-verification measured `overflowX: false` (`scrollW: 390`).

---

## 2. Modals, Drawers & Keyboard Interactions

| Interactive Surface | Trigger & Interaction | Escape Key Dismissal | Close Button `aria-label` | Result |
|---|---|---|---|---|
| Public Trust Registry Overlay | Landing button `"Public Trust Registry"` | Verified (`closedOnEsc: true`) | Present | PASS |
| Account & Workspace Profile Modal | Header profile button (`aria-label="Account and workspace profile"`) | Verified (`accountModalEscClosed: true`) | `aria-label="Close modal"` | PASS |
| Agent Action Playground (`AgentPlaygroundModal`) | Fleet tab `"Playground"` -> evaluated all 5 presets (`ALLOW`, `BLOCK` x4) | Verified (`closedOnEsc: true`) | `aria-label="Close modal"` | PASS |
| PWA Install Prompt Modal (`PWAInstallButton`) | iOS/PWA prompt trigger | `Escape` listener verified in code | `aria-label="Close modal"` | PASS |
| Project / Fact / Dependency / Agent Modals | Open & close controls across main console | `Escape` listener wired globally (`src/App.tsx:1138-1156`) | `aria-label="Close modal"` added | PASS |

---

## 3. Unicorn & Core Interactive Flows Verified in UI

- **Agent Playground 5 Presets (`AgentPlaygroundModal`)**:
  1. `Valid Action (ALLOW)` -> `VERDICT: ALLOW`
  2. `Double Charge` -> `VERDICT: BLOCK`
  3. `Prompt Injection` -> `VERDICT: BLOCK`
  4. `Metadata SSRF` -> `VERDICT: BLOCK`
  5. `Budget Exceeded` -> `VERDICT: BLOCK`
- **Trust Registry & Verifier (`TrustVerifierView`)**: Rendered in English; verified receipt proof + tamper detection via UI/API.
- **Pre-Flight Simulator (`PreflightSimulatorView`)**: Executed live dry-run rendering decision badge without state mutation.
- **Policy Studio & CI Gate (`PolicyStudioCiView`)**: Executed policy validation check rendering pass/block summary.
- **Kill Switch & Breakers (`KillSwitchBreakerView`)**: Loaded cleanly in English; `aria-label="Delete webhook"` verified on delete control.
- **Plans & Billing (`BillingPricingView`)**: Verified `$0` Free, `$19` Pro Monthly, `$190` Pro Annual, zero Team plan, checkout error banner when `WHOP_COMPANY_API_KEY` is unconfigured, webhook `PRO ACTIVE` state refresh, and cancellation revert back to `FREE`.

---

## 4. Fault Injection & Console Cleanliness

- **Simulated Server Error (HTTP `500` via `page.route` on `/api/v1/billing/subscription`)**: Error recovery notification rendered (`err500Visible: true`), UI remained interactive without uncaught exceptions.
- **Simulated Network Disconnection (`context.setOffline(true)`)**: Offline fail-closed banner rendered immediately (`offlineBannerVisible: true`).
- **Runtime Page Errors:** `pageErrors: []` (`0` uncaught JS exceptions across the entire Playwright run).
