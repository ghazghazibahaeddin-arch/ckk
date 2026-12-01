import { describe, test, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import {
  authHeaders,
  createMemberSession,
  createTenantSession,
  type TenantTestSession,
} from './_test_auth.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://127.0.0.1:3000';

async function mintScopedProjectKey(
  sessionToken: string,
  projectId: string,
  name: string,
  scopes: string[]
): Promise<{ key_id: string; token: string; key_prefix: string; scopes: string[] }> {
  const res = await fetch(`${BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/keys`, {
    method: 'POST',
    headers: authHeaders(sessionToken),
    body: JSON.stringify({ name, scopes }),
  });
  const data = await res.json();
  assert.equal(res.status, 200, `Expected 200 minting scoped key ${name}, got ${res.status}: ${JSON.stringify(data)}`);
  assert.ok(typeof data.token === 'string' && data.token.startsWith('cck_live_'));
  return data;
}

async function callMcpTool(
  apiKey: string,
  toolName: string,
  toolArgs: Record<string, unknown>
): Promise<{ status: number; body: Record<string, any> }> {
  const initRes = await fetch(`${BASE_URL}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'cck-acceptance-suite', version: '1.0.0' },
      },
    }),
  });
  if (!initRes.ok) {
    return { status: initRes.status, body: await initRes.json().catch(() => ({})) };
  }
  const sessionId = initRes.headers.get('mcp-session-id') || '';
  const mcpHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    Authorization: `Bearer ${apiKey}`,
    ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
  };

  await fetch(`${BASE_URL}/mcp`, {
    method: 'POST',
    headers: mcpHeaders,
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  });

  const callRes = await fetch(`${BASE_URL}/mcp`, {
    method: 'POST',
    headers: mcpHeaders,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: toolName, arguments: toolArgs },
    }),
  });
  const body = (await callRes.json().catch(() => ({}))) as Record<string, any>;
  await fetch(`${BASE_URL}/mcp`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${apiKey}`, ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}) },
  }).catch(() => {});

  return { status: callRes.status, body };
}

async function runStdioMcpSequence(
  apiKey: string,
  messages: Array<Record<string, unknown>>
): Promise<Array<Record<string, any>>> {
  return await new Promise((resolve, reject) => {
    const child = spawn('npx', ['tsx', 'src/cli/cck.ts', 'mcp'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        CCK_BASE_URL: BASE_URL,
        CCK_API_KEY: apiKey,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const lines: Array<Record<string, any>> = [];
    let buffer = '';
    let settled = false;
    let pendingResolver: ((msg: Record<string, any>) => void) | null = null;

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.kill();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const timer = setTimeout(() => {
      fail(new Error(`Stdio MCP timeout (got ${lines.length} responses)`));
    }, 15000);

    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const parts = buffer.split('\n');
      buffer = parts.pop() || '';
      for (const part of parts) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as Record<string, any>;
          lines.push(parsed);
          if (pendingResolver) {
            const resolveNext = pendingResolver;
            pendingResolver = null;
            resolveNext(parsed);
          }
        } catch (err) {
          fail(err);
        }
      }
    });

    child.on('error', fail);

    (async () => {
      try {
        for (const msg of messages) {
          const hasId = msg.id !== undefined && msg.id !== null;
          if (hasId) {
            const waitNext = new Promise<Record<string, any>>((res) => {
              pendingResolver = res;
            });
            child.stdin.write(JSON.stringify(msg) + '\n');
            await waitNext;
          } else {
            child.stdin.write(JSON.stringify(msg) + '\n');
            await new Promise((r) => setTimeout(r, 80));
          }
        }
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          child.kill();
          resolve(lines);
        }
      } catch (err) {
        fail(err);
      }
    })();
  });
}

describe('CCK Connect Your Agent — Final Acceptance & Regression Suite', () => {
  let tenantA: TenantTestSession;
  let tenantB: TenantTestSession;
  let tenantAViewer: { token: string; headers: Record<string, string> };
  let agentAId = '';
  let sampleReceiptId = '';

  before(async () => {
    tenantA = await createTenantSession(BASE_URL, 'acc_a');
    tenantB = await createTenantSession(BASE_URL, 'acc_b');
    tenantAViewer = await createMemberSession(BASE_URL, tenantA.token, 'viewer', 'acc_a_view');

    const regAgentRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        project_id: tenantA.projectId,
        name: 'AcceptanceRunnerAgent',
        framework: 'mcp',
        target_capability: 'inventory.read',
        target_resource: 'catalog.items',
        freshness_ttl_seconds: 300,
      }),
    });
    assert.equal(regAgentRes.status, 201);
    const agData = await regAgentRes.json();
    agentAId = agData.agent_id;
    assert.equal(agData.status, 'DISCONNECTED');
  });

  test('1 & 2. Create API key, connect new Agent via heartbeat, and authenticate valid key', async () => {
    const minted = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Acceptance Wildcard Key', ['*']);

    // Heartbeat connects agent
    const hbRes = await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/heartbeat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${minted.token}`,
      },
    });
    assert.equal(hbRes.status, 200);
    const hbData = await hbRes.json();
    assert.equal(hbData.status, 'CONNECTED');
    assert.equal(hbData.heartbeat_acknowledged, true);

    // Valid key evaluates action and produces a receipt
    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${minted.token}`,
      },
      body: JSON.stringify({
        session_id: `sess-acc-${Date.now()}`,
        agent: { agent_id: agentAId, name: 'AcceptanceRunnerAgent' },
        capability: 'inventory.read',
        target: 'catalog.items',
        command: 'read_items()',
        severity: 'INFORMATIONAL',
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalData = await evalRes.json();
    assert.equal(evalData.decision, 'ALLOW');
    assert.ok(typeof evalData.receipt_id === 'string' && evalData.receipt_id.startsWith('rcpt-'));
    sampleReceiptId = evalData.receipt_id;

    // Key last_used_at must be populated
    const listRes = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys`, {
      headers: tenantA.headers,
    });
    assert.equal(listRes.status, 200);
    const keys = (await listRes.json()) as Array<Record<string, any>>;
    const found = keys.find((k) => k.key_id === minted.key_id);
    assert.ok(found);
    assert.ok(found.last_used_at, 'last_used_at should be recorded after authenticated usage');
  });

  test('3. Reject invalid, forged, or revoked API keys across REST, Heartbeat, and MCP', async () => {
    const forgedKey = 'cck_live_forged_00000000000000000000000000000000';

    const forgedEval = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${forgedKey}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
    });
    assert.equal(forgedEval.status, 401);

    const forgedMcp = await callMcpTool(forgedKey, 'cck_evaluate_action', {
      capability: 'inventory.read',
      target: 'catalog.items',
    });
    assert.equal(forgedMcp.status, 401);

    const keyToRevoke = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Revoke Target Key', ['*']);
    const delRes = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys/${keyToRevoke.key_id}`, {
      method: 'DELETE',
      headers: tenantA.headers,
    });
    assert.equal(delRes.status, 200);
    const delData = await delRes.json();
    assert.equal(delData.status, 'revoked');

    const revokedEval = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${keyToRevoke.token}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
    });
    assert.equal(revokedEval.status, 403);

    const revokedHb = await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/heartbeat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${keyToRevoke.token}` },
    });
    assert.equal(revokedHb.status, 401);

    const revokedMcp = await callMcpTool(keyToRevoke.token, 'cck_evaluate_action', {
      capability: 'inventory.read',
      target: 'catalog.items',
    });
    assert.equal(revokedMcp.status, 403);
  });

  test('4. Every API Key Scope enforces positive permissions and rejects non-granted routes (403)', async () => {
    // Reject unknown scopes
    const badScopeRes = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ name: 'Bad Scope', scopes: ['admin:root'] }),
    });
    assert.equal(badScopeRes.status, 400);

    // A) gate:evaluate ONLY
    const gateKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Scope Gate Only', ['gate:evaluate']);
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${gateKey.token}` },
          body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items', severity: 'INFORMATIONAL' }),
        })
      ).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/test-gate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${gateKey.token}` },
          body: JSON.stringify({ action_command: 'read()' }),
        })
      ).status,
      200
    );
    // Denied scopes for gate-only key
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/evidence`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${gateKey.token}` },
          body: JSON.stringify({ entity_id: 'order:1', field_name: 'status', raw_payload: { status: 'paid' } }),
        })
      ).status,
      403
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/receipts`, {
          headers: { Authorization: `Bearer ${gateKey.token}` },
        })
      ).status,
      403
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/heartbeat`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${gateKey.token}` },
        })
      ).status,
      403
    );
    assert.equal(
      (await callMcpTool(gateKey.token, 'cck_gateway_call', { tool_name: 'none', target: 'x' })).status,
      403
    );

    // B) evidence:write ONLY
    const evKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Scope Evidence Only', ['evidence:write']);
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/evidence`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${evKey.token}` },
          body: JSON.stringify({ entity_id: `order:ev_${Date.now()}`, field_name: 'status', raw_payload: { status: 'paid' } }),
        })
      ).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${evKey.token}` },
          body: JSON.stringify({ entity_id: `order:wh_${Date.now()}`, field_name: 'status', value: 'paid' }),
        })
      ).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${evKey.token}` },
          body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
        })
      ).status,
      403
    );
    assert.equal(
      (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: { Authorization: `Bearer ${evKey.token}` } })).status,
      403
    );

    // C) receipts:read ONLY
    const rcptKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Scope Receipts Only', ['receipts:read']);
    assert.equal(
      (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: { Authorization: `Bearer ${rcptKey.token}` } })).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/receipts/${sampleReceiptId}`, {
          headers: { Authorization: `Bearer ${rcptKey.token}` },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/evidence`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rcptKey.token}` },
          body: JSON.stringify({ entity_id: 'order:forbidden', field_name: 'status', raw_payload: {} }),
        })
      ).status,
      403
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/test-gate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rcptKey.token}` },
          body: JSON.stringify({}),
        })
      ).status,
      403
    );
    assert.equal(
      (await callMcpTool(rcptKey.token, 'cck_evaluate_action', { capability: 'inventory.read', target: 'catalog.items' }))
        .status,
      403
    );
    assert.equal((await callMcpTool(rcptKey.token, 'cck_get_receipt', { receipt_id: sampleReceiptId })).status, 200);

    // D) agent:heartbeat ONLY
    const hbKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Scope Heartbeat Only', ['agent:heartbeat']);
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/heartbeat`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${hbKey.token}` },
        })
      ).status,
      200
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hbKey.token}` },
          body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
        })
      ).status,
      403
    );
    assert.equal((await callMcpTool(hbKey.token, 'cck_verify_heartbeat', { agent_id: agentAId })).status, 200);
    assert.equal((await callMcpTool(hbKey.token, 'cck_get_receipt', { receipt_id: sampleReceiptId })).status, 403);

    // E) mcp:invoke ONLY
    const mcpKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Scope MCP Only', ['mcp:invoke']);
    const mcpEval = await callMcpTool(mcpKey.token, 'cck_evaluate_action', {
      capability: 'inventory.read',
      target: 'catalog.items',
    });
    assert.equal(mcpEval.status, 200);
    assert.ok(mcpEval.body.result);

    // Denied on direct REST endpoints not granted to mcp:invoke-only key
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mcpKey.token}` },
          body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
        })
      ).status,
      403
    );
    assert.equal(
      (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: { Authorization: `Bearer ${mcpKey.token}` } })).status,
      403
    );
    assert.equal(
      (
        await fetch(`${BASE_URL}/api/v1/agents/${agentAId}/heartbeat`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${mcpKey.token}` },
        })
      ).status,
      403
    );
  });

  test('5. Key rotation revokes old key immediately, issues replacement, and blocks rotating revoked keys', async () => {
    const initial = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Rotatable Key', ['gate:evaluate', 'mcp:invoke']);

    const rotRes = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys/${initial.key_id}/rotate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({}),
    });
    assert.equal(rotRes.status, 201);
    const rotData = await rotRes.json();
    assert.equal(rotData.rotated_from_key_id, initial.key_id);
    assert.equal(rotData.revoked_key_id, initial.key_id);
    assert.ok(rotData.token.startsWith('cck_live_'));
    assert.notEqual(rotData.token, initial.token);
    assert.deepEqual(rotData.scopes, ['gate:evaluate', 'mcp:invoke']);

    // Old key is immediately rejected
    const oldCheck = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${initial.token}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
    });
    assert.equal(oldCheck.status, 403);

    // Rotating an already-revoked key must fail (409)
    const doubleRotate = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys/${initial.key_id}/rotate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({}),
    });
    assert.equal(doubleRotate.status, 409);

    // Rotated key works immediately
    const newCheck = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotData.token}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items', severity: 'INFORMATIONAL' }),
    });
    assert.equal(newCheck.status, 200);

    // Revoke the new key too and confirm block
    const revokeNew = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys/${rotData.key_id}`, {
      method: 'DELETE',
      headers: tenantA.headers,
    });
    assert.equal(revokeNew.status, 200);

    const postRevoke = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rotData.token}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items' }),
    });
    assert.equal(postRevoke.status, 403);
  });

  test('6. MCP Streamable HTTP & CLI stdio with separate accounts (Tenant A vs Tenant B) & RBAC/scopes', async () => {
    // Viewer role in Tenant A cannot mint or rotate keys
    const viewerMint = await fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys`, {
      method: 'POST',
      headers: tenantAViewer.headers,
      body: JSON.stringify({ name: 'Viewer Forbidden Key', scopes: ['*'] }),
    });
    assert.equal(viewerMint.status, 403);

    const keyAMcp = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Stdio A MCP', ['mcp:invoke']);
    const keyAReadOnly = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Stdio A Receipts', ['receipts:read']);
    const keyBMcp = await mintScopedProjectKey(tenantB.token, tenantB.projectId, 'Stdio B MCP', ['mcp:invoke']);

    // CLI stdio with Tenant A mcp:invoke key -> succeeds on initialize + cck_evaluate_action
    const stdioA = await runStdioMcpSequence(keyAMcp.token, [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'stdio-a', version: '1.0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'cck_evaluate_action', arguments: { capability: 'inventory.read', target: 'catalog.items' } } },
    ]);
    assert.equal(stdioA[0].result.protocolVersion, '2025-03-26');
    const parsedEval = JSON.parse(stdioA[1].result.content[0].text);
    assert.equal(parsedEval.decision, 'ALLOW');

    // CLI stdio with Tenant A receipts:read-only key -> cck_evaluate_action DENIED, cck_get_receipt ALLOWED
    const stdioARestricted = await runStdioMcpSequence(keyAReadOnly.token, [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'stdio-a-ro', version: '1.0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'cck_evaluate_action', arguments: { capability: 'inventory.read', target: 'catalog.items' } } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'cck_get_receipt', arguments: { receipt_id: sampleReceiptId } } },
    ]);
    assert.equal(stdioARestricted[1].error.code, -32003);
    assert.match(stdioARestricted[1].error.message, /INSUFFICIENT_KEY_SCOPE/);
    assert.ok(stdioARestricted[2].result.content[0].text.includes(sampleReceiptId));

    // CLI stdio with Tenant B key -> cross-tenant receipt read DENIED
    const stdioB = await runStdioMcpSequence(keyBMcp.token, [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'stdio-b', version: '1.0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'cck_get_receipt', arguments: { receipt_id: sampleReceiptId } } },
    ]);
    assert.equal(stdioB[1].error.code, -32003);
    assert.match(stdioB[1].error.message, /Cross-tenant/);
  });

  test('7. Zero API key or hash leakage across API responses and audit logs', async () => {
    const secretKey = await mintScopedProjectKey(tenantA.token, tenantA.projectId, 'Leak Check Key', ['*']);
    const secretToken = secretKey.token;

    // Exercise key
    await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secretToken}` },
      body: JSON.stringify({ capability: 'inventory.read', target: 'catalog.items', severity: 'INFORMATIONAL' }),
    });

    const [keysRes, agentsRes, auditsRes, receiptsRes] = await Promise.all([
      fetch(`${BASE_URL}/api/v1/projects/${tenantA.projectId}/keys`, { headers: tenantA.headers }),
      fetch(`${BASE_URL}/api/v1/agents`, { headers: tenantA.headers }),
      fetch(`${BASE_URL}/api/v1/audits`, { headers: tenantA.headers }),
      fetch(`${BASE_URL}/api/v1/receipts`, { headers: tenantA.headers }),
    ]);

    const serializedResponses = [
      await keysRes.text(),
      await agentsRes.text(),
      await auditsRes.text(),
      await receiptsRes.text(),
    ].join('\n');

    assert.ok(!serializedResponses.includes(secretToken), 'Plaintext API token must NEVER appear in subsequent API responses');
    assert.ok(!serializedResponses.includes('key_hash'), 'key_hash must NEVER be exposed in API responses');
  });
});
