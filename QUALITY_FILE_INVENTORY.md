# CCK — Quality File Inventory

Complete inventory of non-generated source, configuration, package, documentation, scenario, and test files inspected in `/app/applet` (excluding `node_modules`, `dist`, `dev-dist`, `.venv`, and `__pycache__`).

**Total Clean Repository Files Audited:** `253` files (including `qa_stabilization_regression.test.ts` added during this QA stabilization pass).

---

## 1. Root Configuration, Containers & Documentation (16 files)
- `bun.lock`
- `.env.example`
- `CHANGELOG.md`
- `docker-compose.yml`
- `docker-compose.cloud.yml` *(Modified: fixed Node 22 port-3000 dashboard service definition)*
- `Dockerfile`
- `firebase-applet-config.json`
- `firebase-blueprint.json` *(Verified read-only against security schema)*
- `firestore.rules` *(Verified read-only; untouched per strict security constraint)*
- `index.html`
- `LICENSE`
- `metadata.json`
- `package.json`
- `pyproject.toml`
- `README.md`
- `SECURITY.md`
- `tsconfig.json`
- `vite.config.ts`
- `walkthrough.md`

## 2. Backend Control Plane & Persistence (3 files)
- `server.ts` *(11,433 lines — REST gateway, Auth/RBAC/CSRF, Fail-Closed Action Gate, Pre-Flight Simulator, Kill Switch, Trust Verifier, Whop Billing, Receipts, Audits)*
- `data/cck_storage.json` *(Backed up before QA and restored cleanly after test runs)*
- `data/.gitkeep`

## 3. Frontend UI Application (`src/` — 33 files)
- `src/main.tsx`
- `src/index.css`
- `src/App.tsx` *(6,221 lines — Primary console UI, auth modal, 35 navigation views, responsive header, global Escape handler)*
- `src/firebase.ts` *(Firebase Auth/Firestore adapter + English error formatting)*
- `src/hooks/usePWAInstall.ts`
- `src/components/PWAInstallButton.tsx`
- `src/components/AgentPlaygroundModal.tsx`
- `src/components/BillingPricingView.tsx`
- `src/components/unicorn/TrustVerifierView.tsx`
- `src/components/unicorn/PolicyStudioCiView.tsx`
- `src/components/unicorn/PreflightSimulatorView.tsx`
- `src/components/unicorn/KillSwitchBreakerView.tsx`
- `src/components/intelligence/DeveloperEcosystemView.tsx`
- `src/components/intelligence/FactRadarIntelligenceView.tsx`
- `src/components/intelligence/SecureRuntimeProtectionView.tsx`
- `src/components/intelligence/ToolMcpRuntimeView.tsx`
- `src/components/assurance/ConflictsView.tsx`
- `src/components/assurance/ContractsView.tsx`
- `src/components/assurance/EvaluationsView.tsx`
- `src/components/assurance/IncidentsView.tsx`
- `src/components/assurance/MandatesView.tsx`
- `src/components/assurance/SkillsRegistryView.tsx`
- `src/components/governance/BudgetGuardView.tsx`
- `src/components/governance/CapabilityEvidenceView.tsx`
- `src/components/governance/DelegationsView.tsx`
- `src/components/governance/McpGovernanceView.tsx`
- `public/icon.svg`
- `public/manifest.json`
- `public/assets/aistudio/*` (5 prompt artifact assets)

## 4. TypeScript Core Engines, Billing, CLI, MCP & SDK (`src/` — 29 files)
- `src/billing/whop_service.ts`
- `src/cli/cck.ts`
- `src/mcp/stdio_server.ts`
- `src/sdk/client.ts`
- `src/assurance/assurance_engine.ts`
- `src/assurance/unicorn_engine.ts`
- `src/assurance/types.ts`
- `src/governance/governance_engine.ts`
- `src/governance/types.ts`
- `src/intelligence/` (19 modules: `adoption_analytics.ts`, `behavior_replay.ts`, `change_radar.ts`, `conflict_resolver.ts`, `connector_sdk.ts`, `data_flow_guard.ts`, `dependency_cascade.ts`, `freshness_engine.ts`, `invocation_isolation.ts`, `mcp_gateway.ts`, `network_egress.ts`, `permission_graph.ts`, `pr_guardian.ts`, `scanner.ts`, `secret_broker.ts`, `semantic_diff.ts`, `smart_revalidation.ts`, `source_health.ts`, `tool_intelligence.ts`, `trust_registry.ts`, `types.ts`)

## 5. Standalone SDK Packages (`packages/` — 24 files including TS build artifacts)
- `packages/cck-ts-sdk/` (`package.json`, `tsconfig.json`, `README.md`, `src/client.ts`, `src/errors.ts`, `src/guard.ts`, `src/index.ts`, `src/types.ts`, + 10 compiled files in `dist/`)
- `packages/cck-python-sdk/` (`pyproject.toml`, `README.md`, `cck_sdk/__init__.py`, `cck_sdk/client.py`, `cck_sdk/exceptions.py`, `cck_sdk/guard.py`, `cck_sdk/langgraph.py`, `cck_sdk/models.py`, `cck_sdk/openai.py`)

## 6. Python Runtime & Control Plane (`src/cck/` — 50 files)
- `src/cck/__init__.py`, `api/app.py`, `audit/service.py`, `cli/main.py`, `mcp/server.py`, `policies/engine.py`, `runtime/engine.py`, `sdk/client.py`, `webhooks/dispatcher.py`
- `src/cck/connectors/` (13 files across adapters, implementations, capabilities, compensation, errors, health, idempotency, interface, security, target_validator)
- `src/cck/contracts/` (10 files: `action`, `audit`, `contract_def`, `dependency`, `entity`, `evidence`, `fact`, `journal`, `policy`, `verdict`)
- `src/cck/control/` (`approvals.py`, `policy_manager.py`, `reservations.py`)
- `src/cck/core/` (`config.py`, `exceptions.py`, `logging.py`, `types.py`)
- `src/cck/enterprise/` (`export.py`, `keys.py`, `limits.py`, `projects.py`, `tenancy.py`)
- `src/cck/recovery/` (`impact.py`, `orchestrator.py`, `planner.py`, `reevaluator.py`)
- `src/cck/reliability/` (9 files: `action_gate`, `contract_registry`, `dependency_graph`, `entity_registry`, `evidence_registry`, `fact_registry`, `freshness_engine`, `journal`, `replay_engine`)
- `src/cck/storage/` (`base.py`, `postgres.py`, `schema.py`, `sqlite.py`)
- `src/cck/testing/` (`runner.py`, `schema.py`)

## 7. Automated Test Suites, Scenarios, Examples & Docs (`tests/`, `scenarios/`, `examples/`, `docs/`)
- `tests/ts_tests/` (18 files: 17 `.test.ts` suites + `_test_auth.ts`)
- `tests/unit/` (19 Python unit test files)
- `tests/integration/` (4 Python integration test files + `tests/conftest.py`)
- `scenarios/` (10 JSON scenario fixtures)
- `examples/` (4 sample integrations: `langgraph_integration.py`, `mcp_client.ts`, `openai_agent_guard.py`, `stripe_webhook_handler.ts`)
- `docs/` (20 architecture, security, audit, and operational markdown docs)
