# CCK — Performance, Build & Accessibility Report

**Measured Environment:** Staging `http://127.0.0.1:3199`, Playwright Chromium headless, Vite `v8.3.5` production build.

---

## 1. Production Build & Asset Footprint (`npm run build`)

- **Build Duration:** `1.71s` (`1,702` modules transformed)
- **Generated Artifacts:**
  - `dist/index.html`: `1.61 kB` (`gzip: 0.61 kB`)
  - `dist/assets/index-BJTCV-_6.css`: `81.79 kB` (`gzip: 12.18 kB`)
  - `dist/assets/index-ZIL-tkmG.js`: `1,815.02 kB` (`gzip: 433.51 kB`) *(Vite emits >500 kB chunk-size advisory; candidate for future `React.lazy()` route/tab code-splitting)*
  - `dist/registerSW.js`: `0.13 kB` + PWA precache `5` entries (`1855.04 KiB` via `dist/sw.js` + `dist/workbox-25613826.js`)

---

## 2. Browser Navigation & Web Vitals Telemetry (Playwright Overview Load)

| Metric | Measured Value | Target / Threshold | Status |
|---|---|---|---|
| `domContentLoadedEventEnd` | `844 ms` | `< 1500 ms` | PASS |
| `loadEventEnd` | `846 ms` | `< 2000 ms` | PASS |
| First Contentful Paint (`FCP`) | `904 ms` | `< 1800 ms` | PASS |
| Overview DOM Node Count | `550` nodes | `< 1500` nodes | PASS |

---

## 3. Accessibility (WCAG AA/AAA) & Keyboard Audits

### Contrast Ratio Verification (`sampleContrast` across Dark & Light Themes)
- **Dark Theme (`#root > div` background `oklch(0.129 0.042 264.695)` vs heading `oklch(0.968 0.007 247.896)`):** **`16.3 : 1`** (Exceeds WCAG AAA `7.0:1`)
- **Light Theme (`#root > div` background `oklch(0.984 0.003 247.858)` vs heading `oklch(0.208 0.042 265.755)`):** **`16.3 : 1`** (Exceeds WCAG AAA `7.0:1`)

### Interactive Control & Form Semantics Audit
- **Buttons Without Accessible Name (`buttonsNoName`):** `0` *(Added `aria-label="Close modal"` across modal headers in `App.tsx`, `AgentPlaygroundModal.tsx`, `PWAInstallButton.tsx`; `aria-label="Delete webhook"` in `KillSwitchBreakerView.tsx`; `aria-label="Toggle Dark / Light Mode"` and `aria-label="Account and workspace profile"` in `App.tsx` header)*
- **Inputs/Selects Without Label or Placeholder (`inputsNoLabel`):** `0` *(Fixed missing `aria-label="Active workspace project"` on header `<select>`)*
- **Keyboard Escape Dismissal:**
  - Verified live via Playwright `Escape` key on Public Trust Registry (`closedOnEsc: true`), Account & Workspace Profile modal (`accountModalEscClosed: true`), and Agent Playground Modal (`closedOnEsc: true`).

---

## 4. Responsive Layout Verification (`scrollWidth <= innerWidth`)

| Viewport | Scope Checked | `scrollW` / `innerW` | Horizontal Overflow |
|---|---|---|---|
| Desktop (`1440 x 900`) | All `35 / 35` sidebar tabs crawled | `1440 / 1440` on every tab | **0 tabs overflow** |
| Tablet (`768 x 1024`) | Dashboard & Plans/Billing | `768 / 768` | **No overflow** |
| Mobile (`390 x 844`) | Header & Console (after truncating username badge) | `390 / 390` *(fixed from `476`)* | **No overflow** |
