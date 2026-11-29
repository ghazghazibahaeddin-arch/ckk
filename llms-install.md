# Installing CCK MCP Server (`llms-install.md`)

Follow these exact steps to install and configure the **CCK (Causal Continuity Kernel)** MCP server for an AI coding assistant or autonomous agent runtime.

## 1. Prerequisites

- Either:
  - Access to a running CCK Control Plane URL (`http://localhost:3000` locally or the Cloud Run deployment once updated to `v0.2.0+`), **or**
  - Node.js 22+ to run CCK locally via `npm install && npm run dev`.
- A valid tenant-scoped credential (`CCK_API_KEY` starting with `cck_live_...`, minted in **Connected AI Agents** inside the CCK dashboard). Never omit credentials; CCK fails closed (`401 Unauthorized`).

## 2. Option A — Connect Directly Over Streamable HTTP (`2025-03-26`)

Use URL:
- Local: `http://localhost:3000/mcp`
- Production (once deployed with `v0.2.0`): `https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp`

Required Header:
- `Authorization: Bearer <CCK_API_KEY>`

Client config snippet:
```json
{
  "mcpServers": {
    "cck": {
      "type": "http",
      "url": "http://localhost:3000/mcp",
      "headers": {
        "Authorization": "Bearer ${CCK_API_KEY}"
      }
    }
  }
}
```

## 3. Option B — Connect via Local StdIO Bridge (`cck mcp`)

```bash
git clone https://github.com/ghazghazibahaeddin-arch/cck.git
cd cck
npm install
```

Add to the user's MCP settings JSON (e.g., Cline, Claude Desktop, Cursor):
```json
{
  "mcpServers": {
    "cck": {
      "command": "npx",
      "args": ["tsx", "src/cli/cck.ts", "mcp"],
      "cwd": "/absolute/path/to/cck",
      "env": {
        "CCK_BASE_URL": "http://localhost:3000",
        "CCK_API_KEY": "cck_live_your_key_here"
      }
    }
  }
}
```

## 4. Available Tools

- `cck_evaluate_action(capability, target, entity_id?, command?, parameters?, session_id?, agent_id?)`
- `cck_gateway_call(tool_name, target, entity_id?, required_fact_field?, arguments?)`
- `cck_record_evidence(entity_id, field_name, value)`
- `cck_verify_heartbeat(agent_id)`
- `cck_get_receipt(receipt_id)`
