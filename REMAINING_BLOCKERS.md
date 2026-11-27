# CCK — Remaining Blockers & Environment Constraints

While **all staging acceptance criteria passed (`128/128` TS tests + full Playwright UI QA)**, the following external environment dependencies or non-blocking advisories could not be fully executed or resolved inside the sandboxed container and must be addressed before production cutover:

---

## 1. Live Whop Checkout API Key (`WHOP_COMPANY_API_KEY`) Not Provisioned in Container
- **Observed Impact:** Calling `POST /api/v1/billing/checkout` returns HTTP `503` with a graceful configuration error message in `BillingPricingView.tsx` (`"WHOP_COMPANY_API_KEY not configured"`).
- **What Was Verified:** Signed StandardWebhooks lifecycle (`payment.succeeded`, replay deduplication, stale timestamp rejection, `membership.went_invalid` cancellation revert) and Free-tier `402` quota gating passed end-to-end with test webhook secret.
- **Required Action:** Configure production `WHOP_COMPANY_API_KEY`, `WHOP_WEBHOOK_SECRET`, `WHOP_PRO_MONTHLY_PLAN_ID`, and `WHOP_PRO_ANNUAL_PLAN_ID` secrets in Cloud Run before enabling live Whop checkout links.

---

## 2. Dependency Vulnerability Audit Blocked by Missing `package-lock.json` (`ENOLOCK`)
- **Observed Impact:** Running `npm audit --omit=dev` fails with `ENOLOCK` because the repository commits `bun.lock` rather than `package-lock.json`. Five upstream dependency advisories flagged in `walkthrough.md` remain un-remediated without lockfile resolution.
- **Required Action:** Run `npm i --package-lock-only && npm audit --omit=dev` (or Bun security audit) in CI and bump affected transitive packages (`npm audit fix` / selective overrides) prior to production release.

---

## 3. Local Firestore Emulator Unavailable (No Java Runtime)
- **Observed Impact:** `firebase emulators:exec --only firestore` could not execute in the container because no JVM (`java`) binary is installed.
- **What Was Verified:** Static security audit of `firestore.rules` (unmodified) vs `firebase-blueprint.json` and `src/firebase.ts` verified owner isolation (`request.auth.uid`), field validation, immutable receipts/evidence/audits, and default-deny catch-all.
- **Required Action:** Execute Firebase Rules unit tests against the Firestore Emulator in a JVM-enabled CI runner before deploying updates to Firebase Hosting/Firestore.

---

## 4. Container Python Runtime Lacks `pytest` and `httpx` Packages
- **Observed Impact:** Running `pytest` on `tests/unit/*.py` and `tests/integration/*.py` could not execute directly because `pytest` and `httpx` are not installed in the system Python environment.
- **What Was Verified:** Every `.py` file across `src/cck/`, `packages/cck-python-sdk/`, `examples/`, and `tests/` compiled cleanly via `python3 -m py_compile` (`0` errors). `packages/cck-python-sdk` runtime behavior (`health`, `heartbeat`, `evaluate_action`, `get_receipt`, `share_token`) was verified live against staging `127.0.0.1:3199` using an in-memory `urllib.request` transport shim.
- **Required Action:** Install `.[dev]` in a Python virtual environment (`pip install -e ".[dev]" -e packages/cck-python-sdk && pytest`) in CI.

---

## 5. Missing `.git` Directory & Google OAuth Manual Browser Consent
- **Observed Impact:** No `.git` metadata exists inside `/app/applet` (snapshot workspace), preventing local `git diff`/`git log` inspection, and headless Chromium cannot complete interactive Google Sign-In OAuth consent without live Google credentials (UI popup cancellation/error paths are handled gracefully in `src/firebase.ts`).

---

## 6. Vite Main Bundle Chunk Size Advisory (`1,815.02 kB` JS / `433.51 kB` gzip)
- **Severity:** Low / Non-blocking performance optimization.
- **Recommendation:** Split secondary views (`unicorn/*`, `intelligence/*`, `assurance/*`, `governance/*`) with `React.lazy()` + `<Suspense>` in a future release to drop initial JS chunk below Vite's `500 kB` threshold.
