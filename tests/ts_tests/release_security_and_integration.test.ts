import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createTenantSession, type TenantTestSession } from './_test_auth.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

describe('Release Security Remediation & Product Completeness Regression Tests', () => {
  let tenantA: TenantTestSession;
  let tenantB: TenantTestSession;

  before(async () => {
    tenantA = await createTenantSession(BASE_URL, 'rel_sec_a');
    tenantB = await createTenantSession(BASE_URL, 'rel_sec_b');
  });

  test('1. Webhook ingestion NEVER uses fallback default secret when CCK_WEBHOOK_SECRET is unset', async () => {
    const payload = { entity_id: 'order:wh-sec-1', field_name: 'status', value: 'hacked', source: 'attacker' };
    const forgedSig = crypto.createHmac('sha256', 'cck_whsec_live_default').update(JSON.stringify(payload)).digest('hex');

    const res = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-cck-signature': `sha256=${forgedSig}`,
        'x-cck-timestamp': String(Math.floor(Date.now() / 1000)),
      },
      body: JSON.stringify(payload),
    });
    assert.ok(res.status === 401 || res.status === 503, `Expected 401 or 503 fail-closed, got ${res.status}`);
    const body = await res.json();
    assert.ok(body.error === 'INVALID_SIGNATURE' || body.error === 'WEBHOOK_SECRET_NOT_CONFIGURED');
  });

  test('2. Receipts endpoints ignore ?redact=false and always redact shareable_token & credentials', async () => {
    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        session_id: 'sess-redact-test',
        agent: { agent_id: 'agt-redact-1', name: 'RedactTester' },
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:redact-1',
        command: 'dispatch(api_key="sk_secret_12345")',
        severity: 'MUTATION',
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalBody = await evalRes.json();
    const rcptId = evalBody.receipt_id as string;
    assert.ok(rcptId);

    // List with ?redact=false must still be redacted
    const listRes = await fetch(`${BASE_URL}/api/v1/receipts?redact=false&limit=10`, {
      headers: tenantA.headers,
    });
    assert.equal(listRes.status, 200);
    assert.ok(Number(listRes.headers.get('x-total-count')) >= 1, 'X-Total-Count header must be set on /receipts');
    const list = (await listRes.json()) as Array<Record<string, any>>;
    const found = list.find((r) => r.receipt_id === rcptId);
    assert.ok(found);
    assert.equal(found.shareable_token, '***REDACTED***');

    // Single get with ?redact=false must still redact shareable_token
    const oneRes = await fetch(`${BASE_URL}/api/v1/receipts/${encodeURIComponent(rcptId)}?redact=false`, {
      headers: tenantA.headers,
    });
    assert.equal(oneRes.status, 200);
    const oneBody = await oneRes.json();
    assert.equal(oneBody.shareable_token, '***REDACTED***');

    // Export JSON with ?redact=false must still redact
    const expRes = await fetch(`${BASE_URL}/api/v1/receipts/${encodeURIComponent(rcptId)}/export?format=json&redact=false`, {
      headers: tenantA.headers,
    });
    assert.equal(expRes.status, 200);
    const expBody = await expRes.json();
    assert.equal(expBody.shareable_token, '***REDACTED***');

    // Explicit POST /api/v1/receipts/:id/share works for owner, blocked for Tenant B
    const shareBRes = await fetch(`${BASE_URL}/api/v1/receipts/${encodeURIComponent(rcptId)}/share`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({}),
    });
    assert.equal(shareBRes.status, 403);

    const shareARes = await fetch(`${BASE_URL}/api/v1/receipts/${encodeURIComponent(rcptId)}/share`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({}),
    });
    assert.equal(shareARes.status, 200);
    const shareAData = await shareARes.json();
    assert.ok(shareAData.shareable_token && shareAData.shareable_token !== '***REDACTED***');

    // Shared link access via share=true&share_token=... must STILL redact secrets in response
    const sharedViewRes = await fetch(`${BASE_URL}${shareAData.share_path}&redact=false`);
    assert.equal(sharedViewRes.status, 200);
    const sharedView = await sharedViewRes.json();
    assert.equal(sharedView.shareable_token, '***REDACTED***');
  });

  test('3. Audits pagination and X-Total-Count header work deterministically', async () => {
    const res = await fetch(`${BASE_URL}/api/v1/audits?limit=1&offset=0`, {
      headers: tenantA.headers,
    });
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('x-total-count') !== null);
    const page = (await res.json()) as unknown[];
    assert.ok(page.length <= 1);
  });

  test('4. GET /api/v1/analytics/adoption does not expose cross-tenant project counts unauthenticated', async () => {
    const unauthRes = await fetch(`${BASE_URL}/api/v1/analytics/adoption`);
    assert.equal(unauthRes.status, 200);
    const unauthData = await unauthRes.json();
    assert.equal(unauthData.active_projects_count, 0);

    const authRes = await fetch(`${BASE_URL}/api/v1/analytics/adoption`, { headers: tenantA.headers });
    assert.equal(authRes.status, 200);
    const authData = await authRes.json();
    assert.ok(authData.active_projects_count >= 1);
  });

  test('5. GET /api/v1/entities returns tenant-scoped entity aggregations', async () => {
    const entId = `order:ent-${Date.now()}`;
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ entity_id: entId, field_name: 'status', value: 'paid', source: 'stripe', ttl_seconds: 300 }),
    });

    const unauthRes = await fetch(`${BASE_URL}/api/v1/entities`);
    assert.equal(unauthRes.status, 401);

    const resA = await fetch(`${BASE_URL}/api/v1/entities`, { headers: tenantA.headers });
    assert.equal(resA.status, 200);
    const listA = (await resA.json()) as Array<{ entity_id: string; facts_count: number }>;
    assert.ok(listA.some((e) => e.entity_id === entId && e.facts_count >= 1));

    const resB = await fetch(`${BASE_URL}/api/v1/entities`, { headers: tenantB.headers });
    assert.equal(resB.status, 200);
    const listB = (await resB.json()) as Array<{ entity_id: string }>;
    assert.ok(!listB.some((e) => e.entity_id === entId), 'Tenant B must not see Tenant A entities');
  });

  test('6. OpenAPI JSON spec and /api-docs HTML endpoint are reachable and valid', async () => {
    const specRes = await fetch(`${BASE_URL}/api/v1/openapi.json`);
    assert.equal(specRes.status, 200);
    const spec = await specRes.json();
    assert.equal(spec.openapi, '3.0.3');
    assert.ok(spec.paths['/api/v1/actions/evaluate']);
    assert.ok(spec.paths['/mcp']);

    const docsRes = await fetch(`${BASE_URL}/api-docs`);
    assert.equal(docsRes.status, 200);
    const html = await docsRes.text();
    assert.ok(html.includes('CCK Control Plane'));
    assert.ok(html.includes('/api/v1/openapi.json'));
  });

  test('7. X-Correlation-Id header & sanitized security telemetry endpoints work without leaking secrets', async () => {
    const corrId = `corr-test-${Date.now()}`;
    const badAuthRes = await fetch(`${BASE_URL}/api/v1/projects`, {
      headers: {
        Authorization: 'Bearer cck_live_invalid_secret_do_not_leak_999999',
        'X-Correlation-Id': corrId,
      },
    });
    assert.equal(badAuthRes.status, 401);
    assert.equal(badAuthRes.headers.get('x-correlation-id'), corrId);

    // Unauthenticated access to /api/v1/security/events must fail closed
    const unauthSec = await fetch(`${BASE_URL}/api/v1/security/events`);
    assert.equal(unauthSec.status, 401);

    // Supervisor access returns sanitized events
    const secRes = await fetch(`${BASE_URL}/api/v1/security/events`, { headers: tenantA.headers });
    assert.equal(secRes.status, 200);
    const secBody = await secRes.json();
    const rawJson = JSON.stringify(secBody);
    assert.ok(!rawJson.includes('invalid_secret_do_not_leak_999999'), 'Raw secret tokens must never appear in security event logs');

    const alertsRes = await fetch(`${BASE_URL}/api/v1/security/alerts`, { headers: tenantA.headers });
    assert.equal(alertsRes.status, 200);
    const alertsBody = await alertsRes.json();
    assert.equal(typeof alertsBody.active_alerts_count, 'number');
  });

  test('8. Info endpoint exposes safe boolean readiness flags only (no secret values)', async () => {
    const res = await fetch(`${BASE_URL}/api/v1/info`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(typeof body.readiness?.signing_secret_configured, 'boolean');
    assert.equal(typeof body.readiness?.hmac_secret_configured, 'boolean');
    assert.equal(typeof body.readiness?.webhook_secret_configured, 'boolean');
    assert.equal(typeof body.readiness?.gemini_configured, 'boolean');
    assert.equal(typeof body.readiness?.postgres_configured, 'boolean');
  });
});
