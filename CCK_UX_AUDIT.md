# CCK User-Experience Audit

**Assessment date:** 2026-12-01  
**Status:** PARTIAL — the landing, sandbox, session restoration, and all 36 navigation sections were exercised in Chromium at the requested desktop and mobile sizes. External identity/Firestore flows and several detailed form journeys remain untested.

## Real-browser coverage

The [navigation.test.ts](./tests/browser/navigation.test.ts) test launches an isolated local CCK process with a temporary synthetic JSON file, serves the built application, and blocks every browser request outside loopback.

| Area | Status | Actual evidence |
|---|---|---|
| Desktop viewport | PASS | Chromium at 1440×900 visited all 36 navigation sections; no horizontal overflow. |
| Mobile viewport | PASS | Chromium at 360×800 visited all 36 sections; the drawer closed after selection and the page remained within the viewport. |
| Keyboard navigation | PASS | Focused the mobile menu control and opened it with Enter before selecting a section. |
| Anonymous session and privacy boundary | PASS | Anonymous `/api/v1/auth/session` returned 200/false; `/api/v1/auth/me` remained 401 without adding a browser console error. |
| Sandbox session restoration | PASS | Launched isolated sandbox, reloaded, and confirmed the local cookie restored an authenticated sandbox session. |
| Same-origin requests and runtime exceptions | PASS | No failed local responses, failed local requests, or uncaught page errors in the passing sweep. |
| External identity/data services | BLOCKED | Four non-loopback requests were intercepted and aborted; attempted hosts included `firestore.googleapis.com` and `www.google.com`. No external endpoint was contacted by the browser test. |

**Command/result:** `npm run test:browser` — **1 passed, 0 failed**. The test only treats the known Firebase offline/network console messages as expected when non-loopback requests are intentionally blocked; unexpected console errors and CSP violations still fail the test.

## Reproducible UX defects fixed

1. **Mobile drawer could not reach all navigation entries.** The navigation list exceeded the viewport without an independently scrollable region. Added `min-h-0 overflow-y-auto` to the sidebar nav in [App.tsx](./src/App.tsx#L2699).
2. **Developer Ecosystem controls forced horizontal overflow.** Search input, type selector, and button were laid out as an unwrappable row. They now stack on narrow viewports in [DeveloperEcosystemView.tsx](./src/components/intelligence/DeveloperEcosystemView.tsx#L542); the registry table remains in its horizontal-scroll container.
3. **Policy Studio action controls exceeded mobile width.** The agent selector and CI action now stack and use available width in [PolicyStudioCiView.tsx](./src/components/unicorn/PolicyStudioCiView.tsx#L391).
4. **Trust Passport badge pushed the mobile card beyond the viewport.** The card now stacks on small screens, constrains the badge, and wraps the hash in [TrustVerifierView.tsx](./src/components/unicorn/TrustVerifierView.tsx#L246).
5. **Webhook URL text overflowed its card.** The URL wraps and the copy control moves below it on narrow screens in [App.tsx](./src/App.tsx#L4429).
6. **Firebase worker CSP violation.** Chromium reproduced a blocked blob worker under the prior CSP. Added the narrow `worker-src 'self' blob:` directive in [server.ts](./server.ts#L356); the passing browser sweep no longer reports a CSP violation.
7. **Anonymous session restoration used a private endpoint.** The frontend now restores through the anonymous-safe session endpoint while `/api/v1/auth/me` stays private in [App.tsx](./src/App.tsx#L1105).

## Remaining UX coverage gaps

- Google/Firebase sign-in, Firestore synchronization, and any flow requiring Google-hosted services were intentionally not exercised. External calls were blocked for safety.
- The browser sweep did not complete interactive registration/login, billing checkout, API-key management, approvals, or every dialog/form. Existing local API/integration tests cover many backend paths, but they are not browser UX evidence.
- The app still logs Firebase offline/network messages when its external endpoints are blocked. The browser test distinguishes those intentionally blocked external attempts from local application errors.
- The production bundle continues to emit Vite's existing warning for a JavaScript chunk larger than 500 kB.
- The final Chromium rerun passed the complete 360×800 sweep and all 36 navigation sections. No additional untested sections were found in that sweep; only external Firebase/Google journeys and interactive billing/registration flows remain outside scope.

Do not treat this partial UX pass as proof that all external or customer-facing journeys are ready for release.
