# CCK — Database & Firestore Verification Report

---

## 1. Control Plane Persistence (`data/cck_storage.json` / `CCK_DATA_FILE`)

- **Architecture Verified:** The active Node.js control plane (`server.ts`) uses atomic, durable file-backed JSON storage (`persistDatabase()`, configurable via `CCK_DATA_FILE`).
- **UI Honesty Fix Applied:** Previously, UI headers and diagnostics cards mislabeled this backend as `"SQLite WAL"` / `"cck.db active"`. Updated `src/App.tsx` to display `"Live Engine (JSON Store)"`, `"Durable JSON Store"`, and `"cck_storage.json active"` (while retaining accurate reference to SQLite WAL / PostgreSQL runtime adapters for the Python control plane).
- **Backup & Hygiene:** Original `data/cck_storage.json` (`21 KB`) was backed up to `/tmp/cck_storage_backup.json` before QA, staging used an isolated `CCK_DATA_FILE=/tmp/cck_staging_data.json`, and `data/cck_storage.json` was restored cleanly after final `npm test` execution.
- **Per-Tenant Receipt Retention Fix (`server.ts`):**
  - Replaced the global 200-receipt cap (which allowed one noisy tenant or internal capability probe to silently evict other tenants' receipts) with a **per-tenant** ceiling (`200` receipts per `tenant_id`).
  - Added `ephemeral?: boolean` and skipped persistence in `mintDecisionReceipt()` for internal `cap_eval_*` capability evaluation probes.
  - Verified by `qa_stabilization_regression.test.ts` test #3 (`200` probe evaluations did not evict existing customer receipt; cross-tenant read returned `403`).

---

## 2. Firebase Auth & Firestore Security Verification (`src/firebase.ts`, `firebase-blueprint.json`, `firestore.rules`)

- **Constraints Honored:** `firestore.rules` was **NOT** modified and `deploy_firebase` was **NOT** invoked.
- **Rule & Schema Alignment Audit (`firestore.rules` lines 1–217 & `firebase-blueprint.json`):**
  - `/system/connection_probe`: Read-only `allow get: if true; allow list, write: if false;` matches non-sensitive client connectivity check.
  - `/users/{userId}`: Strict `isOwner(userId)` + `email_verified == true` on create, immutable `role`/`id`/`uid`/`created_at` on update, `allow list: if false; allow delete: if false;`.
  - `/workspaces/{workspaceId}`: Owner (`owner_uid == request.auth.uid`) and listed members (`members.hasAny([request.auth.uid])`) read access; owner-only mutations with `members.size() <= 100`.
  - `/projects/{projectId}` & `/agents/{agentId}` & `/facts/{factId}`: Strict `owner_uid == request.auth.uid` read/write scoping with bounded field validation and `isDocSizeValid` limits.
  - `/evidence/{evidenceId}`, `/receipts/{receiptId}`, `/audit_events/{eventId}`: Append-only immutable guarantees (`allow update, delete: if false;`) scoped strictly to `owner_uid == request.auth.uid`.
  - Default deny catch-all: `match /{document=**} { allow read, write: if false; }`.
- **Client Integration Fix (`src/firebase.ts`):**
  - Translated remaining Arabic strings inside `formatFirebaseAuthError()` into clear English operational guidance (`auth/popup-blocked`, `auth/popup-closed-by-user`, `auth/unauthorized-domain`, `auth/internal-error`, `auth/network-request-failed`).
- **Live Emulator Status:** Local Firestore emulator execution could not be run because OpenJDK/Java is unavailable in the container runtime (documented in `REMAINING_BLOCKERS.md`).

---

## 3. Python Storage Layer (`src/cck/storage/`)

- Checked `base.py`, `schema.py`, `sqlite.py`, and `postgres.py` via `python3 -m py_compile` -> **0 syntax errors**.
