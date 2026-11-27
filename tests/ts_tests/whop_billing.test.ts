import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'http';
import crypto from 'crypto';
import { Webhook } from 'standardwebhooks';
import { createTenantSession, waitForServer, authHeaders } from './_test_auth.ts';
import {
  PLAN_CATALOG,
  type BillingStoreSlice,
  type WhopRuntimeConfig,
  getTenantEntitlements,
  checkTenantQuota,
  checkProFeatureAccess,
  createWhopCheckoutSession,
  cancelWhopSubscription,
  verifyAndProcessWhopWebhook,
} from '../../src/billing/whop_service.ts';

const LIVE_URL = 'http://localhost:3000';

function signWhopWebhookPayload(secret: string, msgId: string, timestampDate: Date, rawBody: string) {
  const b64Key = Buffer.from(secret, 'utf8').toString('base64');
  const signer = new Webhook(b64Key);
  const sigHeader = signer.sign(msgId, timestampDate, rawBody);
  const tsSeconds = String(Math.floor(timestampDate.getTime() / 1000));
  return {
    'webhook-id': msgId,
    'webhook-timestamp': tsSeconds,
    'webhook-signature': sigHeader,
  };
}

function createEmptyStore(): BillingStoreSlice {
  return {
    subscriptions: [],
    billingHistory: [],
    processedWebhooks: [],
    checkoutAttempts: [],
    projects: [],
    agents: [],
    policies: [],
    simulationRuns: [],
    vaultSecrets: [],
    alertWebhooks: [],
    users: [],
  };
}

test('Live CCK Server: Plan Catalog (Free $0, Pro Monthly $19, Pro Annual $190, NO Team Plan)', async () => {
  await waitForServer(LIVE_URL);
  const res = await fetch(`${LIVE_URL}/api/v1/billing/plans`);
  assert.equal(res.status, 200);
  const data = await res.json();

  assert.equal(Array.isArray(data.plans), true);
  assert.equal(data.plans.length, 3);
  const keys = data.plans.map((p: { plan_key: string }) => p.plan_key);
  assert.deepEqual(keys, ['free', 'pro_monthly', 'pro_annual']);
  assert.equal(keys.some((k: string) => k.includes('team')), false, 'Team plan must not exist');

  const free = data.plans.find((p: { plan_key: string }) => p.plan_key === 'free');
  const monthly = data.plans.find((p: { plan_key: string }) => p.plan_key === 'pro_monthly');
  const annual = data.plans.find((p: { plan_key: string }) => p.plan_key === 'pro_annual');

  assert.equal(free.price_usd, 0);
  assert.equal(monthly.price_usd, 19);
  assert.equal(monthly.billing_cycle, 'monthly');
  assert.equal(annual.price_usd, 190);
  assert.equal(annual.billing_cycle, 'annual');
  assert.equal(data.sandbox, true);
});

test('Live CCK Server: Free Tier Enforcement, Backend Pro Gating (402), Anti-Spoofing & Fail-Closed Action Gate', async () => {
  const tenantA = await createTenantSession(LIVE_URL, 'whop_free_a');
  const tenantB = await createTenantSession(LIVE_URL, 'whop_free_b');

  // Unauthenticated access rejected
  const unauthSub = await fetch(`${LIVE_URL}/api/v1/billing/subscription`);
  assert.equal(unauthSub.status, 401);

  // New tenant starts on Free ($0) with Action Gate fail-closed intact
  const subRes = await fetch(`${LIVE_URL}/api/v1/billing/subscription`, { headers: tenantA.headers });
  assert.equal(subRes.status, 200);
  const subData = await subRes.json();
  assert.equal(subData.entitlements.plan_key, 'free');
  assert.equal(subData.entitlements.is_pro, false);
  assert.equal(subData.entitlements.action_gate_fail_closed, true);

  // Cross-tenant subscription query blocked cleanly
  const crossRes = await fetch(`${LIVE_URL}/api/v1/billing/subscription?tenant_id=${tenantB.tenantId}`, {
    headers: tenantA.headers,
  });
  assert.equal(crossRes.status, 403);

  // Pro-exclusive endpoints fail closed with 402 PRO_PLAN_REQUIRED on Free
  const bundleRes = await fetch(`${LIVE_URL}/api/v1/audits/compliance-bundle`, { headers: tenantA.headers });
  assert.equal(bundleRes.status, 402);
  const bundleErr = await bundleRes.json();
  assert.equal(bundleErr.error, 'PRO_PLAN_REQUIRED');

  const batchSimRes = await fetch(`${LIVE_URL}/api/v1/simulator/batch`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({ scenarios: [{ name: 'Stress 1' }] }),
  });
  assert.equal(batchSimRes.status, 402);

  const batchPolRes = await fetch(`${LIVE_URL}/api/v1/policies/batch-validate`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({}),
  });
  assert.equal(batchPolRes.status, 402);

  // Client payload tampering cannot grant Pro
  const invalidPlanRes = await fetch(`${LIVE_URL}/api/v1/billing/checkout`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({ plan_key: 'team', is_pro: true, status: 'active' }),
  });
  assert.equal(invalidPlanRes.status, 400);

  // Syncing workspace with spoofed pro fields never upgrades plan
  await fetch(`${LIVE_URL}/api/v1/workspace/sync`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({ tenant_id: tenantA.tenantId, plan_tier: 'pro', is_pro: true }),
  });
  const afterSpoofRes = await fetch(`${LIVE_URL}/api/v1/billing/subscription`, { headers: tenantA.headers });
  const afterSpoof = await afterSpoofRes.json();
  assert.equal(afterSpoof.entitlements.is_pro, false);

  // Free project quota enforcement (max 3 projects: 1 starter + 2 created = 3, 4th blocked with 402)
  for (let i = 0; i < 2; i++) {
    const pRes = await fetch(`${LIVE_URL}/api/v1/projects`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ name: `Free Proj ${i + 2}`, description: 'Quota check' }),
    });
    assert.equal(pRes.status, 201);
  }
  const overQuotaRes = await fetch(`${LIVE_URL}/api/v1/projects`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({ name: 'Free Proj 4 Over Limit' }),
  });
  assert.equal(overQuotaRes.status, 402);
  const overQuota = await overQuotaRes.json();
  assert.equal(overQuota.error, 'PRO_PLAN_REQUIRED');
  assert.equal(overQuota.quota_metric, 'max_projects');

  // Action Gate must remain 100% Fail-Closed on Free tier
  const gateRes = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: tenantA.headers,
    body: JSON.stringify({
      agent_id: 'agt-free-test',
      capability: 'bash.execute',
      target: 'server.root',
      command: 'rm -rf /var/data',
      project_id: tenantA.projectId,
    }),
  });
  assert.equal(gateRes.status, 200);
  const gateVerdict = await gateRes.json();
  assert.equal(gateVerdict.verdict?.decision || gateVerdict.decision, 'BLOCK');

  // Live webhook endpoint rejects unsigned payload
  const badWh = await fetch(`${LIVE_URL}/api/v1/billing/whop/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: 'payment.succeeded', data: { metadata: { cck_tenant_id: tenantA.tenantId } } }),
  });
  assert.notEqual(badWh.status, 200);
  assert.ok(badWh.status === 401 || badWh.status === 503);
});

test('Whop Sandbox End-to-End: SDK Checkout ($19 & $190), Signature Verification, Activation, Failure, Cancel, Idempotency, Out-of-Order & Data Preservation', async () => {
  const store = createEmptyStore();
  const whopApiCalls: Array<{ url: string; auth: string | null; body: Record<string, unknown> }> = [];
  const webhookSecret = 'ws_test_sandbox_signing_secret_9876543210';

  const config: WhopRuntimeConfig = {
    companyApiKey: 'whop_sandbox_api_key_abc123',
    webhookSecret,
    proMonthlyPlanId: 'plan_sandbox_monthly_19',
    proAnnualPlanId: 'plan_sandbox_annual_190',
    sandbox: true,
    appUrl: 'http://localhost:3000',
  };

  // Custom fetch transport inspecting real @whop/sdk Sandbox HTTP requests & headers
  const sandboxFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const headersObj = new Headers(init?.headers || (input instanceof Request ? input.headers : undefined));
    const bodyText = typeof init?.body === 'string' ? init.body : '';
    const parsedBody = bodyText ? JSON.parse(bodyText) : {};

    whopApiCalls.push({
      url,
      auth: headersObj.get('authorization'),
      body: parsedBody,
    });

    if (url.endsWith('/checkout_configurations')) {
      assert.ok(url.startsWith('https://sandbox-api.whop.com/api/v1/'), `Expected Whop Sandbox API base URL, got ${url}`);
      const chkId = `ch_sandbox_${whopApiCalls.length}`;
      return new Response(
        JSON.stringify({
          id: chkId,
          account_id: 'biz_sandbox_cck',
          mode: parsedBody.mode || 'payment',
          purchase_url: `https://sandbox.whop.com/checkout/${chkId}`,
          metadata: parsedBody.metadata || {},
          redirect_url: parsedBody.redirect_url || null,
          variant_id: parsedBody.variant_id || null,
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (url.includes('/memberships/') && url.endsWith('/cancel')) {
      const memId = url.split('/memberships/')[1].split('/')[0];
      return new Response(
        JSON.stringify({
          id: memId,
          status: parsedBody.cancel_at_period_end ? 'active' : 'canceled',
          cancel_at_period_end: Boolean(parsedBody.cancel_at_period_end),
          current_period_end: new Date(Date.now() + 25 * 86_400_000).toISOString(),
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    return new Response(JSON.stringify({ error: 'Unexpected Whop Sandbox route' }), { status: 404 });
  };

  // Mount real Express test server capturing rawBody bytes identically to server.ts
  const testApp = express();
  testApp.use(
    express.json({
      verify: (req, _res, buf) => {
        (req as express.Request & { rawBody?: string }).rawBody = buf.toString('utf8');
      },
    }),
  );

  testApp.post('/api/v1/billing/whop/webhook', async (req, res) => {
    const rawBody = (req as express.Request & { rawBody?: string }).rawBody || '';
    const result = await verifyAndProcessWhopWebhook({
      rawBody,
      headers: req.headers,
      store,
      config,
    });
    res.status(result.httpStatus).json(result);
  });

  const server = http.createServer(testApp);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const webhookEndpoint = `http://127.0.0.1:${addr.port}/api/v1/billing/whop/webhook`;

  try {
    const tenantAlpha = 'tenant_sandbox_alpha';
    const tenantBeta = 'tenant_sandbox_beta';

    // Seed pre-existing workspace data for Tenant Alpha (projects, agents, secrets)
    store.projects.push(
      { tenant_id: tenantAlpha },
      { tenant_id: tenantAlpha },
      { tenant_id: tenantAlpha },
    );
    store.agents.push({ tenant_id: tenantAlpha });

    // Free quota reached (3/3 projects) BEFORE payment
    assert.equal(checkTenantQuota(store, tenantAlpha, 'max_projects').allowed, false);
    assert.equal(checkProFeatureAccess(store, tenantAlpha, 'compliance_bundle_export', 'Bundle').allowed, false);

    // 1. Create Pro Monthly ($19) Sandbox checkout via official @whop/sdk WhopClient
    const monthlyCheckout = await createWhopCheckoutSession({
      store,
      config,
      tenantId: tenantAlpha,
      userId: 'usr_alpha_1',
      userEmail: 'alpha@example.com',
      planKey: 'pro_monthly',
      originUrl: 'http://localhost:3000',
      customFetch: sandboxFetch,
    });

    assert.equal(monthlyCheckout.ok, true);
    if (!monthlyCheckout.ok) throw new Error('Expected checkout creation to succeed');
    assert.equal(monthlyCheckout.sandbox, true);
    assert.equal(monthlyCheckout.amount_usd, 19);
    assert.ok(monthlyCheckout.purchase_url.startsWith('https://sandbox.whop.com/checkout/'));
    assert.equal(whopApiCalls[0].auth, `Bearer ${config.companyApiKey}`);
    assert.equal(whopApiCalls[0].body.variant_id, config.proMonthlyPlanId);
    assert.equal((whopApiCalls[0].body.metadata as Record<string, string>).cck_tenant_id, tenantAlpha);

    // Checkout creation alone must NOT unlock Pro!
    assert.equal(getTenantEntitlements(store, tenantAlpha).is_pro, false);
    assert.equal(getTenantEntitlements(store, tenantAlpha).status, 'pending_checkout');

    // 2. Create Pro Annual ($190) Sandbox checkout for Tenant Beta
    const annualCheckout = await createWhopCheckoutSession({
      store,
      config,
      tenantId: tenantBeta,
      userId: 'usr_beta_1',
      planKey: 'pro_annual',
      originUrl: 'http://localhost:3000',
      customFetch: sandboxFetch,
    });
    assert.equal(annualCheckout.ok, true);
    if (!annualCheckout.ok) throw new Error('Expected annual checkout to succeed');
    assert.equal(annualCheckout.amount_usd, 190);
    assert.equal(whopApiCalls[1].body.variant_id, config.proAnnualPlanId);

    // 3. Invalid & Tampered Webhook Signatures must be rejected (401)
    const unsignedRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'evt_bad', type: 'payment.succeeded', data: { metadata: { cck_tenant_id: tenantAlpha } } }),
    });
    assert.equal(unsignedRes.status, 401);

    const t0 = new Date();
    const legitPayload = JSON.stringify({
      id: 'evt_tamper_1',
      type: 'payment.succeeded',
      timestamp: t0.toISOString(),
      data: {
        id: 'pay_tamper_1',
        total: 19,
        currency: 'usd',
        metadata: { cck_tenant_id: tenantAlpha, cck_plan_key: 'pro_monthly' },
      },
    });
    const legitSigHeaders = signWhopWebhookPayload(webhookSecret, 'msg_tamper_1', t0, legitPayload);
    // Alter 1 byte of signed payload -> must fail HMAC verification
    const tamperedBody = legitPayload.replace('"total":19', '"total":99');
    const tamperedRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...legitSigHeaders },
      body: tamperedBody,
    });
    assert.equal(tamperedRes.status, 401);
    assert.equal(getTenantEntitlements(store, tenantAlpha).is_pro, false);

    // 4. Verified payment.succeeded activates Pro Monthly for Tenant Alpha (Tenant Beta still Free)
    const tPay1 = new Date(Date.now() - 10_000);
    const paySucceededBody = JSON.stringify({
      id: 'evt_pay_alpha_1',
      type: 'payment.succeeded',
      timestamp: tPay1.toISOString(),
      data: {
        id: 'pay_alpha_1',
        membership_id: 'mem_alpha_1',
        plan_id: config.proMonthlyPlanId,
        checkout_configuration_id: monthlyCheckout.checkout_id,
        total: 19,
        currency: 'usd',
        metadata: { cck_tenant_id: tenantAlpha, cck_user_id: 'usr_alpha_1', cck_plan_key: 'pro_monthly' },
      },
    });
    const payHeaders = signWhopWebhookPayload(webhookSecret, 'msg_pay_alpha_1', tPay1, paySucceededBody);
    const payRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...payHeaders },
      body: paySucceededBody,
    });
    assert.equal(payRes.status, 200);
    const payOutcome = await payRes.json();
    assert.equal(payOutcome.outcome, 'applied');

    const alphaPro = getTenantEntitlements(store, tenantAlpha);
    assert.equal(alphaPro.is_pro, true);
    assert.equal(alphaPro.plan_key, 'pro_monthly');
    assert.equal(alphaPro.billing_cycle, 'monthly');
    assert.equal(alphaPro.status, 'active');
    assert.equal(checkTenantQuota(store, tenantAlpha, 'max_projects').allowed, true);
    assert.equal(checkProFeatureAccess(store, tenantAlpha, 'compliance_bundle_export', 'Bundle').allowed, true);

    // Tenant isolation check: Tenant Beta MUST still be Free
    assert.equal(getTenantEntitlements(store, tenantBeta).is_pro, false);

    // 5. Webhook Idempotency — duplicate delivery with same webhook-id is safely ignored
    const dupRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...payHeaders },
      body: paySucceededBody,
    });
    assert.equal(dupRes.status, 200);
    const dupOutcome = await dupRes.json();
    assert.equal(dupOutcome.outcome, 'ignored_duplicate');
    assert.equal(store.billingHistory.filter((h) => h.event_id === 'evt_pay_alpha_1').length, 1);

    // 6. Pro Annual activation for Tenant Beta
    const tBeta = new Date(Date.now() - 8_000);
    const betaBody = JSON.stringify({
      id: 'evt_beta_annual_1',
      type: 'membership.activated',
      timestamp: tBeta.toISOString(),
      data: {
        id: 'mem_beta_1',
        variant_id: config.proAnnualPlanId,
        status: 'active',
        current_period_start: tBeta.toISOString(),
        current_period_end: new Date(Date.now() + 365 * 86_400_000).toISOString(),
        metadata: { cck_tenant_id: tenantBeta, cck_user_id: 'usr_beta_1', cck_plan_key: 'pro_annual' },
      },
    });
    const betaRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...signWhopWebhookPayload(webhookSecret, 'msg_beta_1', tBeta, betaBody),
      },
      body: betaBody,
    });
    assert.equal(betaRes.status, 200);
    const betaEnt = getTenantEntitlements(store, tenantBeta);
    assert.equal(betaEnt.is_pro, true);
    assert.equal(betaEnt.plan_key, 'pro_annual');
    assert.equal(betaEnt.billing_cycle, 'annual');

    // 7. Failed Payment -> past_due pauses Pro access cleanly for Tenant Beta
    const tFail = new Date(Date.now() - 6_000);
    const failBody = JSON.stringify({
      id: 'evt_beta_fail_1',
      type: 'payment.failed',
      timestamp: tFail.toISOString(),
      data: {
        id: 'pay_beta_fail_1',
        membership_id: 'mem_beta_1',
        total: 190,
        currency: 'usd',
      },
    });
    const failRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...signWhopWebhookPayload(webhookSecret, 'msg_beta_fail_1', tFail, failBody),
      },
      body: failBody,
    });
    assert.equal(failRes.status, 200);
    const betaAfterFail = getTenantEntitlements(store, tenantBeta);
    assert.equal(betaAfterFail.is_pro, false);
    assert.equal(betaAfterFail.status, 'past_due');

    // 8. Cancel at Period End via @whop/sdk for Tenant Alpha keeps access until period end, then membership.deactivated revokes
    const cancelRes = await cancelWhopSubscription({
      store,
      config,
      tenantId: tenantAlpha,
      userId: 'usr_alpha_1',
      cancelAtPeriodEnd: true,
      customFetch: sandboxFetch,
    });
    assert.equal(cancelRes.ok, true);
    if (!cancelRes.ok) throw new Error('Expected cancel at period end to succeed');
    assert.equal(cancelRes.subscription.status, 'canceled_at_period_end');
    assert.equal(cancelRes.entitlements.is_pro, true); // Remains active until end of paid cycle

    // Now simulate period end / deactivation webhook at T_newer
    const tDeactivate = new Date(Date.now() - 2_000);
    const deactivateBody = JSON.stringify({
      id: 'evt_alpha_deactivate',
      type: 'membership.deactivated',
      timestamp: tDeactivate.toISOString(),
      data: {
        id: 'mem_alpha_1',
        status: 'expired',
        updated_at: tDeactivate.toISOString(),
      },
    });
    const deactRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...signWhopWebhookPayload(webhookSecret, 'msg_alpha_deact', tDeactivate, deactivateBody),
      },
      body: deactivateBody,
    });
    assert.equal(deactRes.status, 200);
    const alphaDowngraded = getTenantEntitlements(store, tenantAlpha);
    assert.equal(alphaDowngraded.is_pro, false);
    assert.equal(alphaDowngraded.plan_key, 'free');
    assert.equal(alphaDowngraded.status, 'expired');
    assert.equal(checkProFeatureAccess(store, tenantAlpha, 'compliance_bundle_export', 'Bundle').allowed, false);

    // 9. Out-of-order delayed activation webhook from T_older < T_newer MUST NOT re-grant Pro!
    const tStale = new Date(Date.now() - 20_000);
    const staleBody = JSON.stringify({
      id: 'evt_alpha_stale_activate',
      type: 'membership.activated',
      timestamp: tStale.toISOString(),
      data: {
        id: 'mem_alpha_1',
        status: 'active',
        updated_at: tStale.toISOString(),
        metadata: { cck_tenant_id: tenantAlpha, cck_plan_key: 'pro_monthly' },
      },
    });
    const staleRes = await fetch(webhookEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...signWhopWebhookPayload(webhookSecret, 'msg_alpha_stale', tStale, staleBody),
      },
      body: staleBody,
    });
    assert.equal(staleRes.status, 200);
    const staleOutcome = await staleRes.json();
    assert.equal(staleOutcome.outcome, 'ignored_stale_order');
    assert.equal(getTenantEntitlements(store, tenantAlpha).is_pro, false);
    assert.equal(getTenantEntitlements(store, tenantAlpha).status, 'expired');

    // 10. Data preservation & Action Gate integrity after downgrade
    assert.equal(store.projects.filter((p) => p.tenant_id === tenantAlpha).length, 3);
    assert.equal(store.agents.filter((a) => a.tenant_id === tenantAlpha).length, 1);
    assert.equal(alphaDowngraded.action_gate_fail_closed, true);
    assert.ok(store.billingHistory.some((h) => h.status === 'ignored_stale_order'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
