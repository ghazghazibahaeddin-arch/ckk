# CCK — Causal Continuity Kernel
### Decision Integrity Infrastructure for AI Agents

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-emerald)](package.json)
[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](pyproject.toml)
[![Fail-Closed Gate](https://img.shields.io/badge/Action%20Gate-Fail--Closed-success)](server.ts)

---

## 📌 Overview: What is CCK?

**CCK (Causal Continuity Kernel)** is **Decision Integrity Infrastructure** for autonomous AI agents. It verifies that the facts, evidence, permissions, policies, contracts, and tool conditions used by an AI agent remain valid before any protected action routed through CCK executes, returning deterministic outcomes (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, or `REVALIDATE`) backed by tamper-evident SHA-256 receipts and audit logs.

### The Core Problem: Fact Drift & Hallucinated Mutations
Autonomous LLM agents maintain decisions inside volatile context windows. When an agent reads an external record (e.g., *Order #1099 is paid and ready for shipment*), external reality often shifts before or during execution (e.g., *the customer initiates a chargeback or refund*). Because the LLM context remains unaware of this drift, the agent erroneously dispatches courier parcels or mutates production records.

**CCK solves this by enforcing causal continuity between:**
1. **Entities & Real-World Resources**: Identifiable domain models tracked across systems.
2. **Grounded Facts & Evidence**: Facts verified by cryptographic SHA-256 evidence tokens with TTL timestamps.
3. **Dependency Preconditions**: Deterministic rules binding protected action capabilities to required fact states.
4. **Zero-Bypass Action Gate**: Enforced policy gate returning explicit verdicts (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `REVALIDATE`).
5. **Cryptographic Audit Ledger**: Immutable SHA-256 Merkle-linked hash chain recording every decision and execution outcome.

---

## 🏛️ The 7 CCK Architecture Layers

```
                               ┌──────────────────────────────────────────────┐
                               │       Autonomous Agent / LLM Client          │
                               └──────────────────────┬───────────────────────┘
                                                      │
                       ┌──────────────────────────────▼──────────────────────────────┐
                       │                   CCK Control Plane Gateway                 │
                       │             (FastAPI / Express Gateway / MCP Server)        │
                       └──────────────────────────────┬──────────────────────────────┘
                                                      │
         ┌────────────────────────────────────────────┼────────────────────────────────────────────┐
         │                                            │                                            │
┌────────▼──────────────┐             ┌───────────────▼───────────────┐            ┌───────────────▼───────────────┐
│  Layer 1: Reliability │             │   Layer 3: Control & Policy   │            │   Layer 4: Audit & Recovery   │
│  - Entity Registry    │             │   - POL-SEC Rules Engine      │            │   - SHA-256 Hash Ledger       │
│  - Grounded Facts     │             │   - Blast Radius Rate Limits  │            │   - Decision Replay Engine    │
│  - Evidence Minting   │             │   - Human Approval Workflows  │            │   - Compensation Rollback     │
│  - Action Gate (Eval) │             │   - Multi-Tenant RBAC         │            │   - Observability & Tracing   │
└────────┬──────────────┘             └───────────────┬───────────────┘            └───────────────┬───────────────┘
         │                                            │                                            │
         └────────────────────────────────────────────┼────────────────────────────────────────────┘
                                                      │
                                      ┌───────────────▼───────────────┐
                                      │  Layer 2: Execution Adapters  │
                                      │  - Zero-Bypass Connector Gate │
                                      │  - CAS (Conditional Writes)   │
                                      │  - Idempotency Deduplication  │
                                      └───────────────┬───────────────┘
                                                      │
                               ┌──────────────────────▼───────────────────────┐
                               │           External Real-World Target         │
                               │   (Databases, Stripe, FedEx, Cloud Infra)   │
                               └──────────────────────────────────────────────┘
```

1. **Layer 1: Core Reliability Engine** — Entity and Fact registries, Evidence token hashing, Freshness tracking, and Action Gate precondition checks.
2. **Layer 2: Execution Adapters & Connectors** — Isolating agents from raw APIs. Supports Conditional Writes (Compare-And-Swap), Compensation rollbacks, and secret sanitation.
3. **Layer 3: Control Plane & Governance** — Active security policies (`POL-SEC`), blast-radius limits, human supervisor review queues, and multi-tenant project isolation.
4. **Layer 4: Audit, Observability & Recovery** — Cryptographically chained SHA-256 event ledger, automated decision replay, and impact analysis.
5. **Layer 5: Testing & Fault Injection Lab** — CLI tooling (`npx tsx src/cli/cck.ts scan|pr-guard|connector-test|mcp`), automated acceptance scenarios (`POST /api/v1/scenarios/run`), network timeout simulation, and non-destructive replay.
6. **Layer 6: Integrations & Developer Platform** — Model Context Protocol (MCP) server, native Python and TypeScript SDKs, and REST API endpoints.
7. **Layer 7: Multi-Tenancy & Enterprise Cloud** — Tenant workspace boundaries, durable file-backed atomic persistence (`CCK_DATA_FILE`), and PostgreSQL persistence (`SUPABASE_DB_URL` / `migrations/`).

---

## 🚀 Quickstart & Local Installation

### Prerequisites
- **Node.js**: v18.0.0 or higher
- **Python**: v3.10, v3.11, or v3.12 (optional for standalone CLI)
- **Git**

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/ghazghazibahaeddin-arch/cck.git
cd cck

# 2. Install dependencies
npm install

# 3. Start the Full-Stack Developer Console & API Gateway
npm run dev
```

The web console and API server will be available at:
- **Web SaaS Console**: [http://localhost:3000](http://localhost:3000)
- **API Health Check**: [http://localhost:3000/health](http://localhost:3000/health)
- **System Metrics & Audit Status**: [http://localhost:3000/api/v1/system/status](http://localhost:3000/api/v1/system/status)

---

## 🔌 Model Context Protocol (MCP) Integration

CCK implements the **Model Context Protocol (MCP)** (`2025-03-26` Streamable HTTP and `2024-11-05` backwards-compatible JSON-RPC) over:
- **Hosted Streamable HTTP Endpoint URL (JSON — SSE not required)**:
  `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp`
  *(Path `/mcp` is canonical; `/api/v1/mcp` alias is also supported. Authenticated via `Authorization: Bearer <cck_live_api_key_or_session_token>` or `x-api-key`.)*
- **Fail-Closed Stdio Bridge**: `npx tsx src/cli/cck.ts mcp` (or `npx tsx src/mcp/stdio_server.ts`), forwarding calls to the live CCK Control Plane and returning fail-closed `BLOCK` if unreachable.

> **Enforcement Boundary:** CCK governs actions evaluated through `cck_evaluate_action`, `cck_gateway_call`, registered tenant MCP upstream tools, or the CCK SDK guards. It does not intercept unrelated external tool calls that bypass CCK's enforcement boundary.

### Configure Remote Streamable HTTP (Claude Code / Cursor / VS Code / Higress / LobeHub)
```json
{
  "mcpServers": {
    "cck": {
      "type": "http",
      "url": "https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp",
      "headers": {
        "Authorization": "Bearer cck_live_YOUR_AGENT_KEY"
      }
    }
  }
}
```

### Configure Local Stdio Bridge
```json
{
  "mcpServers": {
    "cck": {
      "command": "npx",
      "args": ["tsx", "src/cli/cck.ts", "mcp"],
      "env": {
        "CCK_BASE_URL": "http://127.0.0.1:3000",
        "CCK_API_KEY": "cck_live_YOUR_AGENT_KEY"
      }
    }
  }
}
```

### Exposed MCP Tools
- `cck_evaluate_action`: Evaluates a planned agent action against CCK policies, fact freshness, and dependency preconditions (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `REVALIDATE`).
- `cck_gateway_call`: Invokes a registered downstream MCP upstream tool through the CCK Runtime Enforcement Gateway (dispatches downstream ONLY on `ALLOW`).
- `cck_record_evidence`: Records a verified external observation or state change to update tenant facts and cryptographic evidence.
- `cck_verify_heartbeat`: Verifies authenticated agent connectivity and updates `last_seen_at`.
- `cck_get_receipt`: Retrieves an immutable, tenant-scoped Decision Receipt (`shareable_token` redacted).

---

## 💻 Developer SDKs

### Python SDK (Workspace package `packages/cck-python-sdk`)

```bash
pip install -e ./packages/cck-python-sdk
```

```python
from cck_sdk import CCKClient, AgentAction, AgentIdentity, ActionSeverity

client = CCKClient(base_url="http://localhost:3000", api_key="cck_live_...")

# Pre-execution check
verdict = client.evaluate_action(
    AgentAction(
        agent=AgentIdentity(agent_id="agent-fulfillment", name="Fulfillment Agent"),
        session_id="sess-order-1099",
        capability="logistics.ship",
        target="courier.fedex",
        command="dispatch_parcel(order_id='1099')",
        severity=ActionSeverity.MUTATION,
    )
)

if verdict.is_allowed:
    execute_shipment()
else:
    print(f"Action Blocked by CCK: {verdict.reason}")
```

### TypeScript SDK (Workspace package `packages/cck-ts-sdk` / `@cck/sdk`)

```bash
npm --prefix packages/cck-ts-sdk install && npm --prefix packages/cck-ts-sdk run build
```

```typescript
import { CCKClient } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({ baseUrl: 'http://localhost:3000', apiKey: 'cck_live_...' });

const verdict = await cck.evaluateAction({
  agent: { agent_id: 'agent-fulfillment', name: 'Fulfillment Agent' },
  session_id: 'sess-order-1099',
  capability: 'logistics.ship',
  target: 'courier.fedex',
  command: 'dispatch_parcel(order_id="1099")',
  severity: 'MUTATION',
});

if (verdict.decision === 'ALLOW') {
  await courier.dispatch();
} else {
  console.warn(`Blocked: ${verdict.reason}`);
}
```

---

## 🔒 Security & Cryptographic Audit Ledger

Every action evaluated by CCK appends an entry to a tamper-evident **SHA-256 Merkle-linked hash chain**:

$$\text{ActionHash}_n = \text{SHA256}(\text{ActionHash}_{n-1} \parallel \text{AuditID}_n \parallel \text{ActionID}_n \parallel \text{Decision}_n \parallel \text{Timestamp}_n)$$

### Verifying Integrity via API:
```bash
curl -X GET http://localhost:3000/api/v1/audits/verify-chain \
  -H "Authorization: Bearer <your_session_or_api_key>"
```
**Response:**
```json
{
  "verified": true,
  "total_records": 12,
  "algorithm": "SHA-256",
  "latest_hash": "a1b2c3d4...",
  "tamper_detected": false
}
```

---

## 🧪 Scenarios Testing Lab & CLI

Run the automated acceptance scenarios suite or static CLI analyzers:

```bash
# Run acceptance scenarios via authenticated API
curl -X POST http://localhost:3000/api/v1/scenarios/run \
  -H "Authorization: Bearer <your_session_token>"

# Or run the CCK CLI analyzers & MCP stdio bridge
npx tsx src/cli/cck.ts scan . --format summary
npx tsx src/cli/cck.ts pr-guard --diff-file <diff.patch>
npx tsx src/cli/cck.ts connector-test --manifest <manifest.json>
npx tsx src/cli/cck.ts mcp
```

### Verified Test Suite:
1. `scen_stale_fact_01.json` — Order Status Drift (`paid` $\to$ `refunded` $\to$ `BLOCK`).
2. `scen_timeout_fault_injection.json` — Network Timeout Fault Injection & Idempotency.
3. `scen_destructive_blocked.json` — Destructive Root Shell Command (`rm -rf /`) Blocked.
4. `scen_system_mutation_approval.json` — System Mutation Demands Human Approval (`systemctl stop`).
5. `scen_disconnect_fault.json` — Post-Dispatch Network Disconnection Recovery.
6. `scen_safe_read_and_execute.json` — Safe Read & Inventory Inspection (`ALLOW`).

---

## ⚙️ Environment Variables

Copy `.env.example` to `.env`:

```env
PORT=3000
NODE_ENV=production
SUPABASE_DB_URL=postgresql://...
CCK_DATA_FILE=/app/data/cck-state.json
ENABLE_TAMPER_EVIDENT_CHAIN=true
DEFAULT_TENANT_ID=tenant-corp-acme
```

---

## 📄 License

CCK is distributed under the **Apache License 2.0**. See [LICENSE](LICENSE) for details.
