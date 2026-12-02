import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createTenantSession, type TenantTestSession } from './_test_auth.ts';
import { CCKClient } from '../../packages/cck-ts-sdk/dist/index.js';

const execFileAsync = promisify(execFile);
const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

describe('QA Stabilization Regression Tests', () => {
  let session: TenantTestSession;

  before(async () => {
    session = await createTenantSession(BASE_URL, 'qareg');
  });

  test('1. Registration accepts camelCase displayName and GET /api/v1/auth/me preserves it', async () => {
    const rand = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const username = `camel_${rand}`.toLowerCase();
    const expectedDisplayName = `Camel User ${rand}`;

    const regRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        email: `${username}@example.com`,
        password: `CamelPass!${rand}`,
        displayName: expectedDisplayName,
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = await regRes.json();
    assert.equal(regData.user.display_name, expectedDisplayName);

    const meRes = await fetch(`${BASE_URL}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${regData.token}` },
    });
    assert.equal(meRes.status, 200);
    const meData = await meRes.json();
    assert.equal(meData.user.display_name, expectedDisplayName);
    assert.notEqual(meData.user.display_name, username);
  });

  test('1a. Anonymous session restoration is a success-shaped status while private auth/me stays protected', async () => {
    const sessionRes = await fetch(`${BASE_URL}/api/v1/auth/session`);
    assert.equal(sessionRes.status, 200);
    assert.equal(sessionRes.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await sessionRes.json(), { authenticated: false });

    const meRes = await fetch(`${BASE_URL}/api/v1/auth/me`);
    assert.equal(meRes.status, 401);
  });

  test('2. Missing-param fail-closed guard scopes receipt and audit log to authenticated tenant', async () => {
    const res = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ target: 'db.users' }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.decision, 'BLOCK');
    assert.ok(body.receipt_id?.startsWith('rcpt-'));

    const rcptRes = await fetch(`${BASE_URL}/api/v1/receipts/${body.receipt_id}`, {
      headers: session.headers,
    });
    assert.equal(rcptRes.status, 200);
    const rcpt = await rcptRes.json();
    assert.equal(rcpt.tenant_id, session.tenantId);

    const auditRes = await fetch(`${BASE_URL}/api/v1/audits?limit=15`, {
      headers: session.headers,
    });
    assert.equal(auditRes.status, 200);
    const audits = await auditRes.json();
    assert.ok(Array.isArray(audits));
    assert.ok(
      audits.some((a: any) => a.action_id === body.action_id && a.tenant_id === session.tenantId),
      'Fail-closed blocked action audit entry should belong to the authenticated tenant'
    );
  });

  test('3. Agent capability probe does not evict existing customer receipts (per-tenant retention)', async () => {
    // Mint a customer receipt first
    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'telemetry.log',
        target: 'metrics.retention_probe',
        command: 'record metric',
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalData = await evalRes.json();
    const anchorReceiptId = evalData.receipt_id;
    assert.ok(anchorReceiptId);

    // Run 200 internal probe iterations via evaluate-capability
    const capRes = await fetch(`${BASE_URL}/api/v1/agents/agt-probe-check/evaluate-capability`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        skills_used: ['skl-stripe-payments'],
        task_name: 'retention_regression',
        test_count: 200,
      }),
    });
    assert.equal(capRes.status, 201);
    const capData = await capRes.json();
    assert.equal(capData.capability_evidence_receipt.results.total_tests, 200);

    // Customer receipt must still be retrievable (neither evicted by cap_eval_ probes nor by global limit)
    const verifyRes = await fetch(`${BASE_URL}/api/v1/receipts/${anchorReceiptId}`, {
      headers: session.headers,
    });
    assert.equal(verifyRes.status, 200);
    const verified = await verifyRes.json();
    assert.equal(verified.receipt_id, anchorReceiptId);
    assert.equal(verified.tenant_id, session.tenantId);

    // Ensure another tenant's receipts also stay isolated
    const otherTenant = await createTenantSession(BASE_URL, 'qareg_other');
    const otherEval = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: otherTenant.headers,
      body: JSON.stringify({
        capability: 'telemetry.log',
        target: 'metrics.other_tenant',
      }),
    });
    assert.equal(otherEval.status, 200);

    const crossRead = await fetch(`${BASE_URL}/api/v1/receipts/${anchorReceiptId}`, {
      headers: otherTenant.headers,
    });
    assert.equal(crossRead.status, 403);
  });

  test('4. CCKClient (built dist) normalizes DecisionReceipt fields for both auth and shareToken', async () => {
    const client = new CCKClient({
      baseUrl: BASE_URL,
      sessionToken: session.token,
      tenantId: session.tenantId,
    });

    const health = await client.health();
    assert.equal(health.status, 'healthy');

    const verdict = await client.evaluateAction({
      agent: { agent_id: 'agt-sdk-check', name: 'SDK Check Agent' },
      session_id: `sess-${Date.now()}`,
      capability: 'telemetry.log',
      target: 'metrics.sdk_check',
      parameters: { command: 'emit sdk test' },
    });
    assert.equal(verdict.decision, 'ALLOW');
    assert.ok(verdict.receipt_id);

    const rcpt = await client.getReceipt(verdict.receipt_id!);
    assert.equal(rcpt.receipt_id, verdict.receipt_id);
    assert.equal(rcpt.decision, 'ALLOW');
    assert.equal(rcpt.capability, 'telemetry.log');
    assert.equal(rcpt.target_resource, 'metrics.sdk_check');
    assert.equal(typeof rcpt.risk_score, 'number');
    assert.ok(rcpt.receipt_hash.length >= 16);
    assert.equal(rcpt.verified_chain_status, true);
    assert.equal((rcpt as any).shareable_token, '***REDACTED***');

    const rawShareToken = (verdict as any).receipt?.shareable_token as string | undefined;
    assert.ok(rawShareToken && rawShareToken !== '***REDACTED***', 'evaluateAction should return unredacted shareable_token on creation');

    const unauthClient = new CCKClient({ baseUrl: BASE_URL });
    const sharedRcpt = await unauthClient.getReceipt(verdict.receipt_id!, rawShareToken);
    assert.equal(sharedRcpt.receipt_id, verdict.receipt_id);
    assert.equal(sharedRcpt.decision, 'ALLOW');
    assert.equal(sharedRcpt.capability, 'telemetry.log');
    assert.equal(sharedRcpt.verified_chain_status, true);
  });

  test('5. CLI scanner terminal summary includes unscanned_summary Coverage Notes', async () => {
    const { stdout } = await execFileAsync('npm', ['run', '--silent', 'cck', '--', 'scan', '.', '--format', 'summary'], {
      cwd: process.cwd(),
      maxBuffer: 1024 * 1024 * 4,
    });
    assert.match(stdout, /Files Scanned:/i);
    assert.match(stdout, /Coverage Note:/i);
  });

  test('6. Account profile and password change are tenant-scoped and revoke sessions', async () => {
    const rand = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const username = `account_${rand}`.toLowerCase();
    const currentPassword = `CurrentPass!${rand}`;
    const newPassword = `RotatedPass!${rand}secure`;

    const registerRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        password: currentPassword,
        display_name: 'Account Before Update',
        email: `${username}@example.com`,
      }),
    });
    assert.equal(registerRes.status, 201);
    const registered = await registerRes.json();
    const headers = { Authorization: `Bearer ${registered.token}` };

    const profileRes = await fetch(`${BASE_URL}/api/v1/account/profile`, {
      headers,
    });
    assert.equal(profileRes.status, 200);
    assert.equal((await profileRes.json()).user.tenant_id, registered.user.tenant_id);

    const updateRes = await fetch(`${BASE_URL}/api/v1/account/profile`, {
      method: 'PUT',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        display_name: 'Account After Update',
        email: `${username}@example.com`,
      }),
    });
    assert.equal(updateRes.status, 200);
    assert.equal((await updateRes.json()).user.display_name, 'Account After Update');

    const wrongPasswordRes = await fetch(`${BASE_URL}/api/v1/account/password/change`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: 'definitely-wrong',
        new_password: newPassword,
      }),
    });
    assert.equal(wrongPasswordRes.status, 401);

    const changeRes = await fetch(`${BASE_URL}/api/v1/account/password/change`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
    assert.equal(changeRes.status, 200);
    assert.equal((await changeRes.json()).sessions_revoked, true);

    const oldLoginRes = await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password: currentPassword }),
    });
    assert.equal(oldLoginRes.status, 401);

    const newLoginRes = await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password: newPassword }),
    });
    assert.equal(newLoginRes.status, 200);
  });

  test('7. Organization member list, role update, and removal are tenant-scoped', async () => {
    const rand = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const supervisorName = `org_supervisor_${rand}`.toLowerCase();
    const memberName = `org_member_${rand}`.toLowerCase();

    const supervisorRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: supervisorName,
        password: `OrgSupervisor!${rand}`,
        display_name: 'Organization Supervisor',
      }),
    });
    assert.equal(supervisorRes.status, 201);
    const supervisor = await supervisorRes.json();
    const supervisorHeaders = {
      Authorization: `Bearer ${supervisor.token}`,
      'Content-Type': 'application/json',
    };

    const memberRes = await fetch(`${BASE_URL}/api/v1/auth/members`, {
      method: 'POST',
      headers: supervisorHeaders,
      body: JSON.stringify({
        username: memberName,
        password: `OrgMember!${rand}`,
        display_name: 'Organization Member',
        role: 'operator',
      }),
    });
    assert.equal(memberRes.status, 201);
    const member = await memberRes.json();
    assert.equal(member.user.role, 'operator');

    const listRes = await fetch(`${BASE_URL}/api/v1/auth/members`, {
      headers: { Authorization: `Bearer ${supervisor.token}` },
    });
    assert.equal(listRes.status, 200);
    const list = await listRes.json();
    assert.ok(list.members.some((m: any) => m.user_id === member.user.user_id));

    const patchRes = await fetch(`${BASE_URL}/api/v1/auth/members/${encodeURIComponent(member.user.user_id)}`, {
      method: 'PATCH',
      headers: supervisorHeaders,
      body: JSON.stringify({ role: 'viewer' }),
    });
    assert.equal(patchRes.status, 200);
    assert.equal((await patchRes.json()).member.role, 'viewer');

    const selfPatchRes = await fetch(`${BASE_URL}/api/v1/auth/members/${encodeURIComponent(supervisor.user.user_id)}`, {
      method: 'PATCH',
      headers: supervisorHeaders,
      body: JSON.stringify({ role: 'viewer' }),
    });
    assert.equal(selfPatchRes.status, 400);

    const deleteRes = await fetch(`${BASE_URL}/api/v1/auth/members/${encodeURIComponent(member.user.user_id)}`, {
      method: 'DELETE',
      headers: supervisorHeaders,
    });
    assert.equal(deleteRes.status, 200);
    assert.equal((await deleteRes.json()).status, 'member_removed');
  });

  test('8. CLI scan upload failure returns a real process failure', async () => {
    await assert.rejects(
      () => execFileAsync(
        'npm',
        ['run', '--silent', 'cck', '--', 'scan', '.', '--format', 'summary', '--upload', '--base-url', 'http://127.0.0.1:59999'],
        { cwd: process.cwd(), maxBuffer: 1024 * 1024 * 4 }
      ),
      (error: any) => {
        assert.equal(error.code, 1);
        assert.match(String(error.stderr), /Failed to upload sanitized scan report/i);
        return true;
      }
    );
  });
});
