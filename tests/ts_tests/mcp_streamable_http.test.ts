import { describe, test, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createTenantSession, type TenantTestSession } from './_test_auth.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://127.0.0.1:3000';

describe('CCK MCP Streamable HTTP (2025-03-26) & Legal Endpoints Verification', () => {
  let tenantA: TenantTestSession;
  let tenantB: TenantTestSession;

  before(async () => {
    tenantA = await createTenantSession(BASE_URL, 'mcp_stream_a');
    tenantB = await createTenantSession(BASE_URL, 'mcp_stream_b');
  });

  test('1. Unauthenticated /mcp and /api/v1/mcp requests fail closed with 401 + WWW-Authenticate', async () => {
    const postRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }),
    });
    assert.equal(postRes.status, 401);
    assert.ok(postRes.headers.get('www-authenticate')?.includes('Bearer'));

    const getRes = await fetch(`${BASE_URL}/mcp`, { headers: { Accept: 'text/event-stream' } });
    assert.equal(getRes.status, 401);

    const delRes = await fetch(`${BASE_URL}/api/v1/mcp`, { method: 'DELETE' });
    assert.equal(delRes.status, 401);
  });

  test('2. Full Streamable HTTP lifecycle on /mcp: initialize -> Mcp-Session-Id -> notifications/initialized (202) -> tools/list (5 tools) -> GET SSE -> DELETE (204)', async () => {
    // Initialize with 2025-03-26
    const initRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        ...tenantA.headers,
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-streamable-test', version: '1.0.0' },
        },
      }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get('mcp-session-id');
    assert.ok(sessionId && sessionId.length >= 16, 'initialize must return Mcp-Session-Id header');
    assert.ok(initRes.headers.get('access-control-expose-headers')?.includes('Mcp-Session-Id'));
    const initJson = await initRes.json();
    assert.equal(initJson.result.protocolVersion, '2025-03-26');
    assert.equal(initJson.result.serverInfo.name, 'cck-mcp-server');

    // notifications/initialized MUST return 202 Accepted with empty body
    const notifRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        ...tenantA.headers,
        'Mcp-Session-Id': sessionId,
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notifRes.status, 202);
    assert.equal(await notifRes.text(), '');

    // tools/list returns all 5 built-in tools
    const listRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        ...tenantA.headers,
        'Mcp-Session-Id': sessionId,
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    const names = listJson.result.tools.map((t: { name: string }) => t.name);
    for (const expected of [
      'cck_evaluate_action',
      'cck_gateway_call',
      'cck_record_evidence',
      'cck_verify_heartbeat',
      'cck_get_receipt',
    ]) {
      assert.ok(names.includes(expected), `tools/list must include ${expected}`);
    }

    // Cross-tenant Mcp-Session-Id hijack MUST fail with 403
    const hijackRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        ...tenantB.headers,
        'Mcp-Session-Id': sessionId,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
    });
    assert.equal(hijackRes.status, 403);

    // GET /mcp without SSE Accept returns 406
    const badGet = await fetch(`${BASE_URL}/mcp`, {
      headers: {
        Authorization: tenantA.headers.Authorization,
        'Mcp-Session-Id': sessionId,
        Accept: 'application/json',
      },
    });
    assert.equal(badGet.status, 406);

    // GET /mcp with Accept: text/event-stream opens SSE stream
    const ac = new AbortController();
    const sseRes = await fetch(`${BASE_URL}/mcp`, {
      headers: {
        Authorization: tenantA.headers.Authorization,
        'Mcp-Session-Id': sessionId,
        Accept: 'text/event-stream',
      },
      signal: ac.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.ok(sseRes.headers.get('content-type')?.includes('text/event-stream'));
    const reader = sseRes.body?.getReader();
    assert.ok(reader);
    const firstChunk = await reader.read();
    const decoded = new TextDecoder().decode(firstChunk.value);
    assert.ok(decoded.includes('cck-mcp-stream-ready'));
    ac.abort();

    // DELETE /mcp terminates session (204)
    const delRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'DELETE',
      headers: {
        Authorization: tenantA.headers.Authorization,
        'Mcp-Session-Id': sessionId,
      },
    });
    assert.equal(delRes.status, 204);
  });

  test('3. End-to-end MCP tool calls: record_evidence -> evaluate_action ALLOW -> drift BLOCK -> cck_get_receipt & cross-tenant 403 + RBAC', async () => {
    const ts = Date.now();
    const entityId = `order:mcp_${ts}`;

    // Create dependency requiring order status == paid
    const depRes = await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        project_id: tenantA.projectId,
        action_capability: `orders.ship_mcp_${ts}`,
        required_fact_entity: entityId,
        required_fact_field: 'status',
        max_age_seconds: 300,
      }),
    });
    assert.equal(depRes.status, 200);

    // Record paid evidence via MCP tool
    const evRes = await fetch(`${BASE_URL}/api/v1/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'cck_record_evidence',
          arguments: { entity_id: entityId, field_name: 'status', value: 'paid' },
        },
      }),
    });
    assert.equal(evRes.status, 200);
    const evJson = await evRes.json();
    assert.ok(!evJson.result?.isError);

    // Evaluate action -> ALLOW
    const allowRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'cck_evaluate_action',
          arguments: { capability: `orders.ship_mcp_${ts}`, target: 'courier.fedex', entity_id: entityId },
        },
      }),
    });
    assert.equal(allowRes.status, 200);
    const allowJson = await allowRes.json();
    assert.equal(allowJson.result.isError, false);
    const allowData = JSON.parse(allowJson.result.content[0].text);
    assert.equal(allowData.decision, 'ALLOW');
    assert.ok(allowData.receipt_id);

    // cck_gateway_call fails closed on unregistered upstream tool without bypassing gate
    const gwRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 110,
        method: 'tools/call',
        params: {
          name: 'cck_gateway_call',
          arguments: {
            tool_name: `unregistered_mcp_tool_${ts}`,
            target: 'courier.fedex',
            entity_id: entityId,
            required_fact_field: 'status',
          },
        },
      }),
    });
    assert.equal(gwRes.status, 200);
    const gwJson = await gwRes.json();
    assert.equal(gwJson.result.isError, true);
    const gwData = JSON.parse(gwJson.result.content[0].text);
    assert.equal(gwData.allowed, false);

    // Retrieve receipt via cck_get_receipt (redacts shareable_token)
    const rcptRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'cck_get_receipt',
          arguments: { receipt_id: allowData.receipt_id },
        },
      }),
    });
    assert.equal(rcptRes.status, 200);
    const rcptJson = await rcptRes.json();
    const rcptBody = JSON.parse(rcptJson.result.content[0].text);
    assert.equal(rcptBody.receipt_id, allowData.receipt_id);
    assert.equal(rcptBody.shareable_token, '***REDACTED***');

    // Cross-tenant cck_get_receipt -> 403
    const crossRcptRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 13,
        method: 'tools/call',
        params: {
          name: 'cck_get_receipt',
          arguments: { receipt_id: allowData.receipt_id },
        },
      }),
    });
    assert.equal(crossRcptRes.status, 403);

    // Drift order status to refunded via MCP -> next evaluation BLOCKs
    await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 14,
        method: 'tools/call',
        params: {
          name: 'cck_record_evidence',
          arguments: { entity_id: entityId, field_name: 'status', value: 'refunded' },
        },
      }),
    });

    const blockRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 15,
        method: 'tools/call',
        params: {
          name: 'cck_evaluate_action',
          arguments: { capability: `orders.ship_mcp_${ts}`, target: 'courier.fedex', entity_id: entityId },
        },
      }),
    });
    assert.equal(blockRes.status, 200);
    const blockJson = await blockRes.json();
    assert.equal(blockJson.result.isError, true);
    const blockData = JSON.parse(blockJson.result.content[0].text);
    assert.equal(blockData.decision, 'BLOCK');

    // Invalid params -> JSON-RPC -32602
    const invalidRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 16,
        method: 'tools/call',
        params: { name: 'cck_evaluate_action', arguments: {} },
      }),
    });
    const invalidJson = await invalidRes.json();
    assert.equal(invalidJson.error.code, -32602);

    // Viewer role in Tenant A: allowed cck_get_receipt, blocked (403) on cck_evaluate_action
    const mkViewer = await fetch(`${BASE_URL}/api/v1/auth/members`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        username: `mcp_viewer_${ts}`,
        email: `mcp_viewer_${ts}@example.com`,
        password: 'ViewerPassword!123',
        role: 'viewer',
      }),
    });
    assert.equal(mkViewer.status, 201);
    const viewerData = await mkViewer.json();
    const viewerHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerData.token}` };

    const viewerRead = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: viewerHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 17,
        method: 'tools/call',
        params: { name: 'cck_get_receipt', arguments: { receipt_id: allowData.receipt_id } },
      }),
    });
    assert.equal(viewerRead.status, 200);

    const viewerWrite = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: viewerHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 18,
        method: 'tools/call',
        params: { name: 'cck_evaluate_action', arguments: { capability: 'telemetry.log', target: 'metrics.test' } },
      }),
    });
    assert.equal(viewerWrite.status, 403);
  });

  test('4. CLI `cck mcp` stdio bridge handles initialize, notifications/initialized silence, and tools/list', async () => {
    const child = spawn('npx', ['tsx', 'src/cli/cck.ts', 'mcp'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        CCK_BASE_URL: BASE_URL,
        CCK_SESSION_TOKEN: tenantA.token,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const lines: string[] = [];
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error('CLI cck mcp stdio bridge timed out'));
      }, 15000);

      let buf = '';
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        const parts = buf.split('\n');
        buf = parts.pop() || '';
        for (const p of parts) {
          if (p.trim()) lines.push(p.trim());
        }
        if (lines.length >= 2) {
          clearTimeout(timer);
          child.kill();
          resolve();
        }
      });

      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });

      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
      child.stdin.end();
    });

    assert.equal(lines.length, 2, 'notifications/initialized must not produce a stdout response line');
    const resp1 = JSON.parse(lines[0]);
    const resp2 = JSON.parse(lines[1]);
    assert.equal(resp1.id, 1);
    assert.equal(resp1.result.protocolVersion, '2025-03-26');
    assert.equal(resp2.id, 2);
    assert.ok(resp2.result.tools.some((t: { name: string }) => t.name === 'cck_get_receipt'));
  });

  test('5. Public /privacy and /terms HTML pages return 200 OK', async () => {
    const priv = await fetch(`${BASE_URL}/privacy`);
    assert.equal(priv.status, 200);
    assert.ok(priv.headers.get('content-type')?.includes('text/html'));
    const privHtml = await priv.text();
    assert.ok(privHtml.includes('CCK — Privacy Policy'));

    const terms = await fetch(`${BASE_URL}/terms`);
    assert.equal(terms.status, 200);
    assert.ok((await terms.text()).includes('CCK — Terms of Service'));
  });

  test('6. Register STREAMABLE_HTTP upstream (SSRF-guarded) & verify non-SSE pure JSON POST /mcp', async () => {
    // Reject SSRF metadata URL on STREAMABLE_HTTP
    const ssrfRes = await fetch(`${BASE_URL}/api/v1/mcp/gateway/upstreams`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        tool_name: 'bad_ssrf_streamable',
        capability: 'repo.read',
        transport: 'STREAMABLE_HTTP',
        endpoint_url: 'http://169.254.169.254/latest/meta-data',
      }),
    });
    assert.equal(ssrfRes.status, 400);

    // Accept valid HTTPS Streamable HTTP URL (e.g. Higress style)
    const okRes = await fetch(`${BASE_URL}/api/v1/mcp/gateway/upstreams`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        tool_name: 'higress_github_streamable',
        capability: 'repo.read',
        transport: 'STREAMABLE_HTTP',
        endpoint_url: 'https://mcp.higress.ai/mcp-github/verify123',
      }),
    });
    assert.equal(okRes.status, 201);
    const created = await okRes.json();
    assert.equal(created.transport, 'STREAMABLE_HTTP');
    assert.equal(created.endpoint_url, 'https://mcp.higress.ai/mcp-github/verify123');

    // Non-SSE client (Accept: application/json only) receives pure application/json on POST /mcp
    const pureJsonInit = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        ...tenantA.headers,
        Accept: 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 99,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'non-sse-client', version: '1.0' } },
      }),
    });
    assert.equal(pureJsonInit.status, 200);
    assert.ok(pureJsonInit.headers.get('content-type')?.includes('application/json'));
    const body = await pureJsonInit.json();
    assert.equal(body.result.protocolVersion, '2025-03-26');
  });
});

