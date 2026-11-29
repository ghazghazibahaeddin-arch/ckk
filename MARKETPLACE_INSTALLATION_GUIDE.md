# CCK MCP Installation & Client Configuration Guide

CCK supports both **Hosted Streamable HTTP (`2025-03-26`)** and **Local StdIO Bridge** transport.

> **Important Production Note:** Before pointing external clients to the Cloud Run remote URL (`.../mcp`), ensure the Cloud Run service is redeployed with the Streamable HTTP build (`server.ts` >= `0.2.0`).

---

## Option 1: Hosted Streamable HTTP (Claude Code, Cursor, VS Code, Glama)

**Endpoint URL:**
```text
https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp
```
*(Alias `/api/v1/mcp` is also supported; `/mcp` is canonical.)*

### Claude Code / Cursor (`mcp.json` / `.mcp.json`)

```json
{
  "mcpServers": {
    "cck": {
      "type": "http",
      "url": "https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp",
      "headers": {
        "Authorization": "Bearer ${CCK_API_KEY}"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "inputs": [
    {
      "id": "cck_api_key",
      "type": "promptString",
      "description": "CCK Agent API Key (cck_live_...)",
      "password": true
    }
  ],
  "servers": {
    "cck": {
      "type": "http",
      "url": "https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app/mcp",
      "headers": {
        "Authorization": "Bearer ${input:cck_api_key}"
      }
    }
  }
}
```

---

## Option 2: Local Self-Hosted StdIO Bridge (Claude Desktop, Cline, Local Dev)

1. Clone and install dependencies:
```bash
git clone https://github.com/ghazghazibahaeddin-arch/cck.git
cd cck
npm install
```

2. Run the local CCK Control Plane (`http://localhost:3000`) or target a remote CCK instance:
```bash
npm run dev
```

3. Obtain a `cck_live_...` Agent API key in **Connected AI Agents** or a Bearer session token, then configure your MCP client:

```json
{
  "mcpServers": {
    "cck": {
      "command": "npx",
      "args": ["tsx", "src/cli/cck.ts", "mcp"],
      "cwd": "/path/to/cck",
      "env": {
        "CCK_BASE_URL": "http://localhost:3000",
        "CCK_API_KEY": "cck_live_replace_with_real_agent_key"
      }
    }
  }
}
```

---

## Quick Verification with `curl`

1. **Unauthenticated check (must fail closed with `401`):**
```bash
curl -i -X POST http://127.0.0.1:3000/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
```

2. **Authenticated initialize + `tools/list`:**
```bash
curl -i -X POST http://127.0.0.1:3000/mcp \
  -H "Authorization: Bearer $CCK_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
```
