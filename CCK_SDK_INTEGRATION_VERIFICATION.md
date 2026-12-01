# CCK — SDK Integration Verification Report

**Packages Verified:**
- TypeScript SDK: `packages/cck-ts-sdk` (`v0.2.0`, compiles cleanly via `tsc -p packages/cck-ts-sdk/tsconfig.json`)
- Python SDK: `packages/cck-python-sdk` (`v0.2.0`, zero external dependencies, stdlib `urllib.request`)

**Verification Status:** **VERIFIED END-TO-END (TS SDK + Python SDK + Connect Hub UI + OpenAPI)**

---

## 1. TypeScript SDK Verification (`packages/cck-ts-sdk`)

### Executed Flow (`npx tsx examples/sdk_consumer_example.ts`)
Verified against live `http://127.0.0.1:3000`:
1. Registered isolated tenant workspace and minted a scoped API key (`*`).
2. Seeded verified fact (`status: "paid"`) and dependency binding, then wrapped downstream external target mutation (`target.execute`) with `withCCKGuard(client, opts, fn)`.
3. **ALLOW Path:** CCK evaluated valid precondition -> `ALLOW` -> wrapped target mutation executed **exactly once** (`total_target_executions: 1`).
4. **BLOCK Path:** Fact invalidated (`refunded`) -> `withCCKGuard` threw `CCKBlockedError` (`blocked_caught: true`) -> downstream mutation did **not** execute.
5. **REVALIDATE / Stale Path:** Stale TTL fact -> `withCCKGuard` threw `CCKRevalidationRequiredError` (`stale_caught: true`) -> downstream mutation did **not** execute.
6. **REQUIRE_APPROVAL Path:** High-risk destructive command -> `withCCKGuard` threw `CCKApprovalRequiredError` (`approval_caught: true`) -> downstream mutation did **not** execute.

**Executed Output Summary:** `status: "PASSED"`, `total_target_executions: 1`, `blocked_caught: true`, `stale_caught: true`, `approval_caught: true`.

---

## 2. Python SDK Verification (`packages/cck-python-sdk`)

### Executed Flow (Python 3 live HTTP execution against `http://127.0.0.1:3000`)
Verified `CCKClient` and `with_cck_guard`:
1. **ALLOW Path:** Wrapped Python handler executed **once** (`exec_count: 1`) when precondition was `VALID`.
2. **BLOCK Path:** Invalidated precondition caused `with_cck_guard` to raise `CCKBlockedError` (`blocked_caught: True`), preserving `exec_count == 1` (0 unguarded side effects).
3. **Heartbeat & Receipt Retrieval:** Confirmed `heartbeat()` and `get_receipt()` enforce `agent:heartbeat` and `receipts:read` scopes cleanly.

---

## 3. Console Discovery, Documentation & Honest Packaging Notes

- **Connect Your Agent -> SDK Integration:** Displays workspace install commands (`./node_modules/.bin/tsc -p packages/cck-ts-sdk/tsconfig.json` and `pip install -e ./packages/cck-python-sdk`), fail-closed wrapper code snippets, honest **Enforcement Boundary** disclosure, and a live **Run Live SDK Check** probe (verified `Connected` in Playwright).
- **Connect Your Agent -> API Docs & Schemas & `/api-docs`:** Full OpenAPI `3.0.3` specification (`GET /api/v1/openapi.json`) and standalone documentation portal (`GET /api-docs`) verified at HTTP `200`.
- **Distribution Note:** Both SDKs are currently distributed as local workspace packages inside this monorepo (`packages/cck-ts-sdk`, `packages/cck-python-sdk`), not yet published to public npm/PyPI registries.
