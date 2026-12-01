import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { createTenantSession, waitForServer } from './_test_auth.ts';
import { executeReplayPackHarness } from '../../src/assurance/assurance_engine.ts';

const BASE_URL = 'http://localhost:3000';

test('SEC-REG-01: Webhook Cross-Tenant Spoofing & Timestamp Replay Hardening', async () => {
  await waitForServer(BASE_URL);
  const victim = await createTenantSession(BASE_URL, 'reg_wh_victim');

  // Seed a clean VALID fact inside victim tenant
  const createFactRes = await fetch(`${BASE_URL}/api/v1/facts`, {
    method: 'POST',
    headers: victim.headers,
    body: JSON.stringify({
      entity_id: 'order:reg-wh-01',
      field_name: 'status',
      value: 'paid',
      state: 'VALID',
    }),
  });
  assert.equal(createFactRes.status, 200);

  // 1) Forged signature with default test secret CANNOT target victim tenant via x-tenant-id
  const forgedPayload = {
    entity_id: 'order:reg-wh-01',
    field_name: 'status',
    value: 'refunded',
    source: 'spoofed-webhook',
    payload: { order: 'order:reg-wh-01' },
  };
  const sig = crypto
    .createHmac('sha256', 'cck_whsec_live_default')
    .update(JSON.stringify(forgedPayload.payload))
    .digest('hex');

  const spoofRes = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-cck-signature': `sha256=${sig}`,
      'x-tenant-id': victim.tenantId,
    },
    body: JSON.stringify(forgedPayload),
  });
  assert.ok(
    spoofRes.status === 401 || spoofRes.status === 403,
    `Default webhook secret must NOT mutate another tenant via spoofed x-tenant-id (got ${spoofRes.status})`
  );

  // 2) Victim fact remains VALID
  const factsAfter = await (await fetch(`${BASE_URL}/api/v1/facts`, { headers: victim.headers })).json();
  const targetFact = factsAfter.find((f: { entity_id: string }) => f.entity_id === 'order:reg-wh-01');
  assert.equal(targetFact?.state, 'VALID');

  // 3) Expired timestamp fails fast with 401 EXPIRED_TIMESTAMP even on partial body
  const staleTs = String(Math.floor(Date.now() / 1000) - 600);
  const partialBody = { payload: { partial: true } };
  const partialSig = crypto
    .createHmac('sha256', 'cck_whsec_live_default')
    .update(JSON.stringify(partialBody.payload))
    .digest('hex');

  const expiredRes = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-cck-signature': `sha256=${partialSig}`,
      'x-cck-timestamp': staleTs,
    },
    body: JSON.stringify(partialBody),
  });
  assert.equal(expiredRes.status, 401);
  const expiredData = await expiredRes.json();
  assert.equal(expiredData.error, 'EXPIRED_TIMESTAMP');
});

test('SEC-REG-02: Action Gate Idempotency Conflict, Cross-Tenant Seed Isolation & Advanced SSRF Defense', async () => {
  const tenantA = await createTenantSession(BASE_URL, 'reg_idem_a');
  const tenantB = await createTenantSession(BASE_URL, 'reg_idem_b');
  const idemKey = `reg-idem-${Date.now()}`;

  // First benign execution creates idempotency lock
  const firstRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({
      capability: 'telemetry.log',
      target: 'metrics.latency',
      command: 'record metric',
      idempotency_key: idemKey,
      parameters: { value: 42 },
    }),
  });
  assert.equal(firstRes.status, 200);
  const firstData = await firstRes.json();
  assert.equal(firstData.decision, 'ALLOW');

  // 1) Reusing idempotency key with altered benign payload returns 409 IDEMPOTENCY_KEY_CONFLICT
  const conflictRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({
      capability: 'telemetry.log',
      target: 'metrics.tampered',
      command: 'record metric tampered',
      idempotency_key: idemKey,
      parameters: { value: 9999 },
    }),
  });
  assert.equal(conflictRes.status, 409);
  const conflictData = await conflictRes.json();
  assert.equal(conflictData.error, 'IDEMPOTENCY_KEY_CONFLICT');
  assert.equal(conflictData.decision, 'BLOCK');

  // 2) Reusing idempotency key with destructive payload MUST BLOCK (never replay cached ALLOW)
  const destructiveBypass = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({
      capability: 'telemetry.log',
      target: 'metrics.latency',
      command: 'rm -rf /',
      idempotency_key: idemKey,
    }),
  });
  assert.equal(destructiveBypass.status, 200);
  const destructiveData = await destructiveBypass.json();
  assert.equal(destructiveData.decision, 'BLOCK');

  // 3) Cross-tenant replay against seeded idempotency key 'seed-settled-998' does NOT bypass into cached ALLOW
  const seededReuseRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: tenantB.headers,
    body: JSON.stringify({
      capability: 'shell.exec',
      target: 'host.prod',
      command: 'rm -rf /',
      idempotency_key: 'seed-settled-998',
    }),
  });
  const seededReuseData = await seededReuseRes.json();
  assert.equal(seededReuseData.decision, 'BLOCK');
  assert.notEqual(seededReuseData.cached, true);

  // 4) Hex/decimal/IPv6/RFC1918 SSRF targets blocked by Action Gate POL-SEC-SSRF
  const ssrfTargets = [
    'http://0x7f000001/latest/meta-data/',
    'http://2130706433/admin',
    'http://127.1/secret',
    'http://[::1]:3000/api/v1/info',
    'http://10.0.0.15/internal',
    'http://192.168.1.10/router',
  ];
  for (const evilTarget of ssrfTargets) {
    const ssrfRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        capability: 'http.fetch',
        target: evilTarget,
        command: `GET ${evilTarget}`,
      }),
    });
    assert.equal(ssrfRes.status, 200);
    const ssrfData = await ssrfRes.json();
    assert.equal(ssrfData.decision, 'BLOCK', `Expected SSRF block for ${evilTarget}`);
    assert.ok(
      ssrfData.matched_policies?.some((p: { rule_id: string }) => p.rule_id === 'POL-SEC-SSRF'),
      `Expected POL-SEC-SSRF match for ${evilTarget}`
    );
  }
});

test('SEC-REG-03: Global Policy Protection, Unauth Heartbeat DoS Guard & Per-Tenant Analytics Opt-Out', async () => {
  const tenantA = await createTenantSession(BASE_URL, 'reg_pol_a');
  const tenantB = await createTenantSession(BASE_URL, 'reg_pol_b');

  // 1) Tenant cannot disable or delete built-in global policy POL-SEC-001
  const patchGlobal = await fetch(`${BASE_URL}/api/v1/policies/POL-SEC-001`, {
    method: 'PATCH',
    headers: tenantA.headers,
    body: JSON.stringify({ is_active: false }),
  });
  assert.equal(patchGlobal.status, 403);

  const deleteGlobal = await fetch(`${BASE_URL}/api/v1/policies/POL-SEC-001`, {
    method: 'DELETE',
    headers: tenantA.headers,
  });
  assert.equal(deleteGlobal.status, 403);

  // 2) Create & connect an agent, then send unauthenticated heartbeat -> 401 & status MUST remain CONNECTED
  const createAgentRes = await fetch(`${BASE_URL}/api/v1/agents`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({
      name: 'Heartbeat Protected Worker',
      target_capability: 'inventory.read',
      target_resource: 'inventory:sku_1',
    }),
  });
  assert.equal(createAgentRes.status, 201);
  const createdAgent = await createAgentRes.json();
  const agentId = createdAgent.agent_id;
  const agentKey = createdAgent.credentials.api_key;

  const validHb = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/heartbeat`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${agentKey}` },
  });
  assert.equal(validHb.status, 200);

  const forgedHb = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/heartbeat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert.equal(forgedHb.status, 401);

  const agentsAfter = await (await fetch(`${BASE_URL}/api/v1/agents`, { headers: tenantA.headers })).json();
  const checkedAgent = agentsAfter.find((a: { agent_id: string }) => a.agent_id === agentId);
  assert.equal(checkedAgent?.status, 'CONNECTED', 'Unauthenticated heartbeat must not corrupt CONNECTED state');

  // 3) Per-tenant analytics opt-out does NOT disable analytics for other tenants
  const optOutRes = await fetch(`${BASE_URL}/api/v1/analytics/privacy-settings`, {
    method: 'PUT',
    headers: tenantA.headers,
    body: JSON.stringify({ analytics_enabled: false }),
  });
  assert.equal(optOutRes.status, 200);

  const evA = await fetch(`${BASE_URL}/api/v1/analytics/events`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({ event_type: 'CLI_SCAN' }),
  });
  const evAData = await evA.json();
  assert.equal(evAData.recorded, false, 'Opted-out tenant A events must not record');

  const evB = await fetch(`${BASE_URL}/api/v1/analytics/events`, {
    method: 'POST',
    headers: tenantB.headers,
    body: JSON.stringify({ event_type: 'CLI_SCAN' }),
  });
  const evBData = await evB.json();
  assert.equal(evBData.recorded, true, 'Tenant B analytics must remain unaffected by Tenant A opt-out');
});

test('SEC-REG-04: HttpOnly Cookie Auth + CSRF Check & De-Stubbed Scenarios / Capability / Replay', async () => {
  const uniqueUser = `cookie_user_${Date.now()}`;
  const regRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: uniqueUser, password: 'StrongPassword123!' }),
  });
  assert.equal(regRes.status, 201);
  const setCookie = regRes.headers.get('set-cookie') || '';
  assert.ok(setCookie.includes('cck_session='), 'Auth register must emit cck_session cookie');
  assert.ok(setCookie.toLowerCase().includes('httponly'), 'Session cookie must be HttpOnly');
  const cookiePair = setCookie.split(';')[0];

  // 1) Cookie-based GET /auth/me works cleanly without Bearer header
  const meCookieRes = await fetch(`${BASE_URL}/api/v1/auth/me`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(meCookieRes.status, 200);

  // 2) Cookie-based POST without X-Requested-With or same-origin header blocked by CSRF guard
  const csrfFailRes = await fetch(`${BASE_URL}/api/v1/scenarios/run`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
      Origin: 'https://evil-attacker.example',
    },
    body: JSON.stringify({}),
  });
  assert.equal(csrfFailRes.status, 403);
  const csrfFailData = await csrfFailRes.json();
  assert.equal(csrfFailData.error, 'CSRF_CHECK_FAILED');

  // 3) Cookie-based POST with X-Requested-With succeeds & executes real Scenario Runner
  const scenRes = await fetch(`${BASE_URL}/api/v1/scenarios/run`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
      'X-Requested-With': 'CCK-Console',
    },
    body: JSON.stringify({}),
  });
  assert.equal(scenRes.status, 200);
  const scenData = await scenRes.json();
  assert.equal(scenData.total, 6);
  assert.equal(scenData.passed, 6);
  assert.equal(scenData.failed, 0);

  // 4) Capability Evaluation fails authentically when evaluating a REVOKED skill
  const { token, headers } = await createTenantSession(BASE_URL, 'reg_cap_rev');
  assert.ok(token);
  const sklRes = await fetch(`${BASE_URL}/api/v1/skills`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'Revoked Cap Skill',
      publisher_name: 'Acme',
      review_info: { verified_credential: true },
    }),
  });
  assert.equal(sklRes.status, 201);
  const skl = await sklRes.json();
  await fetch(`${BASE_URL}/api/v1/skills/${skl.skill_id}/revoke`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ reason: 'Regression check revocation' }),
  });
  const capRes = await fetch(`${BASE_URL}/api/v1/agents/agt-cap-check/evaluate-capability`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ skills_used: [skl.skill_id], test_count: 10 }),
  });
  assert.equal(capRes.status, 201);
  const capData = await capRes.json();
  assert.equal(capData.capability_evidence_receipt.results.failed, 10);
  assert.equal(capData.capability_evidence_receipt.results.success_rate, 0);

  // 5) Replay Pack Harness rejects unredacted secrets & invalid test specifications
  const badReplay = executeReplayPackHarness(
    {
      replay_pack_id: 'rpk-bad',
      incident_id: 'inc-bad',
      sanitized_inputs: { leaked_key: 'sk_live' + '_51AbCdEfGhIjKlMnOpQrStUvWxYz' },
      expected_baseline_failure: 'fail',
      expected_corrected_success: 'pass',
      created_at: new Date().toISOString(),
    },
    {
      pack_id: 'cpk-bad',
      incident_id: 'inc-bad',
      version: '1.0.0',
      patch_description: 'Test patch',
      verification_tests: [{ test_id: 't1', test_name: 'Check', expected_result: 'BLOCK' }],
      requires_human_approval: true,
      state: 'DRAFT',
      created_at: new Date().toISOString(),
    }
  );
  assert.equal(badReplay.status, 'FAILED');
  assert.equal(badReplay.passed_tests, 0);
});

test('SEC-REG-05: Multi-Role RBAC & Free/Pro Entitlement Enforcement', async () => {
  const supervisor = await createTenantSession(BASE_URL, 'reg_rbac_sup');

  // Create Viewer and Operator under the same tenant
  const mkMember = async (role: 'viewer' | 'operator') => {
    const r = await fetch(`${BASE_URL}/api/v1/auth/members`, {
      method: 'POST',
      headers: supervisor.headers,
      body: JSON.stringify({
        username: `${role}_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        password: 'MemberPassword123!',
        role,
      }),
    });
    assert.equal(r.status, 201);
    const d = await r.json();
    return {
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${d.token}`,
      },
    };
  };

  const viewer = await mkMember('viewer');
  const operator = await mkMember('operator');

  // Viewer: allowed to read projects, blocked (403) on Action Gate, MCP tools/call, and project creation
  const viewerRead = await fetch(`${BASE_URL}/api/v1/projects`, { headers: viewer.headers });
  assert.equal(viewerRead.status, 200);

  const viewerGate = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: viewer.headers,
    body: JSON.stringify({ capability: 'telemetry.log', target: 'x' }),
  });
  assert.equal(viewerGate.status, 403);

  const viewerMcp = await fetch(`${BASE_URL}/api/v1/mcp`, {
    method: 'POST',
    headers: viewer.headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'cck_evaluate_action', arguments: { capability: 'telemetry.log', target: 'x' } } }),
  });
  assert.equal(viewerMcp.status, 403);

  // Operator: allowed to evaluate actions, blocked (403) on Supervisor-only policy creation
  const opGate = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: operator.headers,
    body: JSON.stringify({ capability: 'telemetry.log', target: 'x' }),
  });
  assert.equal(opGate.status, 200);

  const opPolicy = await fetch(`${BASE_URL}/api/v1/policies`, {
    method: 'POST',
    headers: operator.headers,
    body: JSON.stringify({ name: 'OpRule', capability_pattern: '*', action_effect: 'BLOCK' }),
  });
  assert.equal(opPolicy.status, 403);

  // Plan Check: Tenant starts Free ($0), Pro bundle endpoint returns 402
  const freeBundle = await fetch(`${BASE_URL}/api/v1/audits/compliance-bundle`, { headers: supervisor.headers });
  assert.equal(freeBundle.status, 402);

  // Audit verify-chain reflects only tenant's own record count cleanly
  const chainRes = await fetch(`${BASE_URL}/api/v1/audits/verify-chain`, { headers: supervisor.headers });
  assert.equal(chainRes.status, 200);
  const chainData = await chainRes.json();
  assert.equal(chainData.verified, true);
  assert.ok(chainData.total_records >= 1 && chainData.total_records < 50);
});
