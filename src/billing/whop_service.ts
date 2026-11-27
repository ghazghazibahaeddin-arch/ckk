import crypto from 'crypto';
import { WhopClient, WhopEnvironment } from '@whop/sdk';
import { unwrapWebhook, WebhookVerificationError } from '@whop/sdk/helpers';

export type PlanKey = 'free' | 'pro_monthly' | 'pro_annual';
export type PlanTier = 'free' | 'pro';
export type BillingCycle = 'none' | 'monthly' | 'annual';

export type SubscriptionStatus =
  | 'free_active'
  | 'pending_checkout'
  | 'active'
  | 'trialing'
  | 'past_due'
  | 'canceled_at_period_end'
  | 'canceled'
  | 'expired';

export interface PlanQuotaLimits {
  max_projects: number; // -1 = unlimited
  max_agents: number;
  max_custom_policies: number;
  max_simulation_runs: number;
  max_vault_secrets: number;
  max_alert_webhooks: number;
  max_team_members: number;
}

export interface PlanDefinition {
  plan_key: PlanKey;
  plan_tier: PlanTier;
  name: string;
  tagline: string;
  price_usd: number;
  billing_cycle: BillingCycle;
  interval_label: string;
  savings_note?: string;
  limits: PlanQuotaLimits;
  highlights: string[];
  pro_features: {
    compliance_bundle_export: boolean;
    batch_simulations: boolean;
    policy_batch_validate: boolean;
    unlimited_quotas: boolean;
  };
}

export const PLAN_CATALOG: Record<PlanKey, PlanDefinition> = {
  free: {
    plan_key: 'free',
    plan_tier: 'free',
    name: 'Free',
    tagline: 'Core Fail-Closed Action Gate & Decision Integrity for solo builders',
    price_usd: 0,
    billing_cycle: 'none',
    interval_label: 'Forever free',
    limits: {
      max_projects: 3,
      max_agents: 4,
      max_custom_policies: 5,
      max_simulation_runs: 3,
      max_vault_secrets: 3,
      max_alert_webhooks: 2,
      max_team_members: 3,
    },
    highlights: [
      'Unlimited Fail-Closed Action Gate evaluations',
      'Fact Registry, Evidence & Dependency Graph',
      'Cryptographic SHA-256 Audit Ledger & Decision Receipts',
      'Up to 3 Projects, 4 Agents, 5 Custom Policies & 3 Team Members',
    ],
    pro_features: {
      compliance_bundle_export: false,
      batch_simulations: false,
      policy_batch_validate: false,
      unlimited_quotas: false,
    },
  },
  pro_monthly: {
    plan_key: 'pro_monthly',
    plan_tier: 'pro',
    name: 'Pro Monthly',
    tagline: 'Unlimited capacity, Compliance Bundles & Batch Verification for production agents',
    price_usd: 19,
    billing_cycle: 'monthly',
    interval_label: '$19 / month',
    limits: {
      max_projects: -1,
      max_agents: -1,
      max_custom_policies: -1,
      max_simulation_runs: -1,
      max_vault_secrets: -1,
      max_alert_webhooks: -1,
      max_team_members: -1,
    },
    highlights: [
      'Everything in Free + Unlimited Projects, Agents & Policies',
      'Unlimited Ephemeral Vault Secrets, Webhooks & Preflight Runs',
      'Signed Enterprise Compliance Export Bundle (SOC2 / ISO-ready)',
      'Batch Counterfactual Stress Matrix & Policy Rollout Dry-Run Validator',
    ],
    pro_features: {
      compliance_bundle_export: true,
      batch_simulations: true,
      policy_batch_validate: true,
      unlimited_quotas: true,
    },
  },
  pro_annual: {
    plan_key: 'pro_annual',
    plan_tier: 'pro',
    name: 'Pro Annual',
    tagline: 'Full Pro power billed annually with 2 months free ($38/year savings)',
    price_usd: 190,
    billing_cycle: 'annual',
    interval_label: '$190 / year',
    savings_note: 'Save $38/year vs monthly',
    limits: {
      max_projects: -1,
      max_agents: -1,
      max_custom_policies: -1,
      max_simulation_runs: -1,
      max_vault_secrets: -1,
      max_alert_webhooks: -1,
      max_team_members: -1,
    },
    highlights: [
      'Everything in Pro Monthly ($15.83/mo effective rate)',
      'Unlimited Projects, Agents, Custom Policies & Team Members',
      'Signed Enterprise Compliance Export Bundle (SOC2 / ISO-ready)',
      'Batch Counterfactual Stress Matrix & Policy Rollout Dry-Run Validator',
    ],
    pro_features: {
      compliance_bundle_export: true,
      batch_simulations: true,
      policy_batch_validate: true,
      unlimited_quotas: true,
    },
  },
};

export interface TenantSubscriptionRecord {
  subscription_id: string;
  tenant_id: string;
  user_id: string;
  plan_key: PlanKey;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  status: SubscriptionStatus;
  whop_membership_id?: string;
  whop_payment_id?: string;
  whop_plan_id?: string;
  whop_checkout_id?: string;
  manage_url?: string | null;
  current_period_start?: string | null;
  current_period_end?: string | null;
  cancel_at_period_end: boolean;
  last_event_timestamp_ms: number;
  last_event_id?: string;
  updated_at: string;
  created_at: string;
}

export interface BillingHistoryRecord {
  history_id: string;
  event_id: string;
  webhook_id?: string;
  event_type: string;
  tenant_id: string;
  user_id?: string;
  plan_id?: string;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  amount_usd?: number;
  currency: string;
  status: string;
  membership_id?: string;
  payment_id?: string;
  checkout_id?: string;
  occurred_at: string;
  processed_at: string;
  summary: string;
}

export interface ProcessedWebhookRecord {
  dedup_key: string;
  webhook_id: string;
  event_id: string;
  event_type: string;
  tenant_id?: string;
  occurred_at_ms: number;
  processed_at: string;
  outcome: 'applied' | 'ignored_duplicate' | 'ignored_stale_order' | 'unmatched_tenant';
}

export interface CheckoutAttemptRecord {
  checkout_id: string;
  tenant_id: string;
  user_id: string;
  plan_key: 'pro_monthly' | 'pro_annual';
  whop_plan_id: string;
  purchase_url: string;
  status: 'created' | 'completed' | 'abandoned';
  sandbox: boolean;
  created_at: string;
  completed_at?: string;
}

export interface WhopRuntimeConfig {
  companyApiKey: string;
  webhookSecret: string;
  proMonthlyPlanId: string;
  proAnnualPlanId: string;
  sandbox: boolean;
  appUrl: string;
}

export interface BillingStoreSlice {
  subscriptions: TenantSubscriptionRecord[];
  billingHistory: BillingHistoryRecord[];
  processedWebhooks: ProcessedWebhookRecord[];
  checkoutAttempts: CheckoutAttemptRecord[];
  projects: Array<{ tenant_id: string }>;
  agents: Array<{ tenant_id: string }>;
  policies: Array<{ tenant_id?: string; is_custom?: boolean }>;
  simulationRuns: Array<{ tenant_id: string }>;
  vaultSecrets: Array<{ tenant_id: string }>;
  alertWebhooks: Array<{ tenant_id: string }>;
  users: Array<{ tenant_id: string }>;
}

export type QuotaMetric = keyof PlanQuotaLimits;

export interface TenantUsageSnapshot {
  projects: number;
  agents: number;
  custom_policies: number;
  simulation_runs: number;
  vault_secrets: number;
  alert_webhooks: number;
  team_members: number;
}

export interface TenantEntitlementsSummary {
  tenant_id: string;
  plan_key: PlanKey;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  status: SubscriptionStatus;
  is_pro: boolean;
  action_gate_fail_closed: true;
  limits: PlanQuotaLimits;
  usage: TenantUsageSnapshot;
  pro_features: PlanDefinition['pro_features'];
  cancel_at_period_end: boolean;
  current_period_start?: string | null;
  current_period_end?: string | null;
  whop_membership_id?: string;
  manage_url?: string | null;
}

export function getWhopRuntimeConfig(env: NodeJS.ProcessEnv = process.env): WhopRuntimeConfig {
  const isPlaceholder = (val?: string) => {
    const clean = (val || '').trim();
    if (!clean) return true;
    return (
      clean.startsWith('MY_WHOP_') ||
      clean.startsWith('plan_YOUR_') ||
      clean === 'changeme' ||
      clean === 'placeholder'
    );
  };

  const sandboxRaw = (env.WHOP_SANDBOX || 'true').trim().toLowerCase();
  const sandbox = sandboxRaw !== 'false' && sandboxRaw !== '0' && sandboxRaw !== 'no';

  return {
    companyApiKey: isPlaceholder(env.WHOP_COMPANY_API_KEY) ? '' : env.WHOP_COMPANY_API_KEY!.trim(),
    webhookSecret: isPlaceholder(env.WHOP_WEBHOOK_SECRET) ? '' : env.WHOP_WEBHOOK_SECRET!.trim(),
    proMonthlyPlanId: isPlaceholder(env.WHOP_PRO_MONTHLY_PLAN_ID) ? '' : env.WHOP_PRO_MONTHLY_PLAN_ID!.trim(),
    proAnnualPlanId: isPlaceholder(env.WHOP_PRO_ANNUAL_PLAN_ID) ? '' : env.WHOP_PRO_ANNUAL_PLAN_ID!.trim(),
    sandbox,
    appUrl: isPlaceholder(env.APP_URL) ? 'http://localhost:3000' : env.APP_URL!.trim().replace(/\/+$/, ''),
  };
}

export function getWhopConfigReadiness(config: WhopRuntimeConfig) {
  return {
    sandbox: config.sandbox,
    checkout_ready: Boolean(config.companyApiKey && config.proMonthlyPlanId && config.proAnnualPlanId),
    monthly_plan_configured: Boolean(config.proMonthlyPlanId),
    annual_plan_configured: Boolean(config.proAnnualPlanId),
    webhook_configured: Boolean(config.webhookSecret),
  };
}

export function createWhopSdkClient(config: WhopRuntimeConfig, customFetch?: typeof fetch): WhopClient {
  return new WhopClient({
    token: config.companyApiKey,
    environment: config.sandbox ? WhopEnvironment.Sandbox : WhopEnvironment.Production,
    ...(customFetch ? { fetch: customFetch } : {}),
  });
}

export function computeTenantUsage(store: BillingStoreSlice, tenantId: string): TenantUsageSnapshot {
  return {
    projects: store.projects.filter((p) => p.tenant_id === tenantId).length,
    agents: store.agents.filter((a) => a.tenant_id === tenantId).length,
    custom_policies: store.policies.filter((p) => p.tenant_id === tenantId && p.is_custom).length,
    simulation_runs: store.simulationRuns.filter((s) => s.tenant_id === tenantId).length,
    vault_secrets: store.vaultSecrets.filter((s) => s.tenant_id === tenantId).length,
    alert_webhooks: store.alertWebhooks.filter((w) => w.tenant_id === tenantId).length,
    team_members: Math.max(1, store.users.filter((u) => u.tenant_id === tenantId).length),
  };
}

export function isSubscriptionCurrentlyActive(sub: TenantSubscriptionRecord | undefined, nowMs = Date.now()): boolean {
  if (!sub || sub.plan_tier !== 'pro') return false;
  if (sub.status === 'active' || sub.status === 'trialing') {
    if (sub.current_period_end) {
      const endMs = Date.parse(sub.current_period_end);
      // Allow a brief buffer or exact active state when period hasn't lapsed; deactivated/expired webhooks still revoke immediately
      if (Number.isFinite(endMs) && endMs < nowMs - 86_400_000 * 3) {
        return false;
      }
    }
    return true;
  }
  if (sub.status === 'canceled_at_period_end') {
    if (!sub.current_period_end) return false;
    const endMs = Date.parse(sub.current_period_end);
    return Number.isFinite(endMs) && endMs > nowMs;
  }
  return false;
}

export function getTenantEntitlements(
  store: BillingStoreSlice,
  tenantId: string,
  nowMs = Date.now(),
): TenantEntitlementsSummary {
  const sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  const proActive = isSubscriptionCurrentlyActive(sub, nowMs);

  let effectivePlanKey: PlanKey = 'free';
  if (proActive && sub) {
    effectivePlanKey = sub.billing_cycle === 'annual' ? 'pro_annual' : 'pro_monthly';
  }
  const def = PLAN_CATALOG[effectivePlanKey];
  const usage = computeTenantUsage(store, tenantId);

  return {
    tenant_id: tenantId,
    plan_key: effectivePlanKey,
    plan_tier: def.plan_tier,
    billing_cycle: proActive && sub ? sub.billing_cycle : 'none',
    status: sub?.status || 'free_active',
    is_pro: proActive,
    action_gate_fail_closed: true,
    limits: def.limits,
    usage,
    pro_features: def.pro_features,
    cancel_at_period_end: Boolean(sub?.cancel_at_period_end),
    current_period_start: sub?.current_period_start ?? null,
    current_period_end: sub?.current_period_end ?? null,
    whop_membership_id: sub?.whop_membership_id,
    manage_url: sub?.manage_url ?? null,
  };
}

export function checkTenantQuota(
  store: BillingStoreSlice,
  tenantId: string,
  metric: QuotaMetric,
): { allowed: true } | { allowed: false; statusCode: 402; body: Record<string, unknown> } {
  const entitlements = getTenantEntitlements(store, tenantId);
  if (entitlements.is_pro) {
    return { allowed: true };
  }
  const limit = entitlements.limits[metric];
  if (limit < 0) return { allowed: true };

  const usageMap: Record<QuotaMetric, number> = {
    max_projects: entitlements.usage.projects,
    max_agents: entitlements.usage.agents,
    max_custom_policies: entitlements.usage.custom_policies,
    max_simulation_runs: entitlements.usage.simulation_runs,
    max_vault_secrets: entitlements.usage.vault_secrets,
    max_alert_webhooks: entitlements.usage.alert_webhooks,
    max_team_members: entitlements.usage.team_members,
  };

  const current = usageMap[metric];
  if (current >= limit) {
    return {
      allowed: false,
      statusCode: 402,
      body: {
        error: 'PRO_PLAN_REQUIRED',
        required_plan: 'pro',
        current_plan: entitlements.plan_key,
        quota_metric: metric,
        limit,
        current,
        upgrade_url: '/?section=billing',
        detail: `Free tier limit reached (${current}/${limit} for ${metric.replace('max_', '')}). Upgrade to CCK Pro ($19/month or $190/year) for unlimited capacity.`,
      },
    };
  }
  return { allowed: true };
}

export function checkProFeatureAccess(
  store: BillingStoreSlice,
  tenantId: string,
  featureKey: keyof PlanDefinition['pro_features'],
  featureLabel: string,
): { allowed: true } | { allowed: false; statusCode: 402; body: Record<string, unknown> } {
  const entitlements = getTenantEntitlements(store, tenantId);
  if (entitlements.is_pro && entitlements.pro_features[featureKey]) {
    return { allowed: true };
  }
  return {
    allowed: false,
    statusCode: 402,
    body: {
      error: 'PRO_PLAN_REQUIRED',
      required_plan: 'pro',
      current_plan: entitlements.plan_key,
      feature: featureKey,
      upgrade_url: '/?section=billing',
      detail: `${featureLabel} requires an active CCK Pro subscription ($19/month or $190/year).`,
    },
  };
}

export async function createWhopCheckoutSession(params: {
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  tenantId: string;
  userId: string;
  userEmail?: string;
  planKey: 'pro_monthly' | 'pro_annual';
  originUrl?: string;
  customFetch?: typeof fetch;
}): Promise<
  | {
      ok: true;
      checkout_id: string;
      purchase_url: string;
      plan_key: 'pro_monthly' | 'pro_annual';
      billing_cycle: 'monthly' | 'annual';
      amount_usd: number;
      sandbox: boolean;
    }
  | { ok: false; statusCode: number; error: string; detail: string }
> {
  const { store, config, tenantId, userId, userEmail, planKey, originUrl, customFetch } = params;

  if (!config.companyApiKey) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_NOT_CONFIGURED',
      detail: 'WHOP_COMPANY_API_KEY is not configured on the server.',
    };
  }

  const whopPlanId = planKey === 'pro_annual' ? config.proAnnualPlanId : config.proMonthlyPlanId;
  if (!whopPlanId) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_PLAN_NOT_CONFIGURED',
      detail: `${planKey === 'pro_annual' ? 'WHOP_PRO_ANNUAL_PLAN_ID' : 'WHOP_PRO_MONTHLY_PLAN_ID'} is not configured on the server.`,
    };
  }

  const fallbackOrigin = (config.appUrl || 'http://localhost:3000').replace(/\/+$/, '');
  let baseOrigin = fallbackOrigin;
  if (originUrl) {
    try {
      const parsedOrigin = new URL(originUrl);
      const configuredHost = (() => {
        try {
          return new URL(fallbackOrigin).hostname;
        } catch {
          return '';
        }
      })();
      if (
        (parsedOrigin.protocol === 'https:' || parsedOrigin.protocol === 'http:') &&
        (parsedOrigin.hostname === 'localhost' ||
          parsedOrigin.hostname === '127.0.0.1' ||
          (configuredHost && parsedOrigin.hostname === configuredHost))
      ) {
        baseOrigin = parsedOrigin.origin;
      }
    } catch {
      baseOrigin = fallbackOrigin;
    }
  }
  const redirectUrl = `${baseOrigin}/?section=billing&checkout=success&plan=${planKey}`;
  const billingCycle: 'monthly' | 'annual' = planKey === 'pro_annual' ? 'annual' : 'monthly';
  const planDef = PLAN_CATALOG[planKey];

  const client = createWhopSdkClient(config, customFetch);
  try {
    const checkout = await client.checkoutConfigurations.create({
      variant_id: whopPlanId,
      mode: 'payment',
      redirect_url: redirectUrl,
      metadata: {
        cck_tenant_id: tenantId,
        cck_user_id: userId,
        cck_user_email: userEmail || '',
        cck_plan_key: planKey,
        cck_billing_cycle: billingCycle,
        cck_environment: config.sandbox ? 'sandbox' : 'production',
      },
    });

    const purchaseUrl = typeof checkout.purchase_url === 'string' ? checkout.purchase_url : '';
    if (!purchaseUrl) {
      return {
        ok: false,
        statusCode: 502,
        error: 'WHOP_CHECKOUT_ERROR',
        detail: 'Whop did not return a hosted purchase_url for this checkout configuration.',
      };
    }

    const now = new Date().toISOString();
    const attempt: CheckoutAttemptRecord = {
      checkout_id: checkout.id,
      tenant_id: tenantId,
      user_id: userId,
      plan_key: planKey,
      whop_plan_id: whopPlanId,
      purchase_url: purchaseUrl,
      status: 'created',
      sandbox: config.sandbox,
      created_at: now,
    };
    store.checkoutAttempts.unshift(attempt);
    if (store.checkoutAttempts.length > 500) {
      store.checkoutAttempts = store.checkoutAttempts.slice(0, 500);
    }

    // Ensure subscription record tracks pending checkout WITHOUT elevating entitlements
    let sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
    if (!sub) {
      sub = {
        subscription_id: `sub-${crypto.randomUUID().slice(0, 10)}`,
        tenant_id: tenantId,
        user_id: userId,
        plan_key: 'free',
        plan_tier: 'free',
        billing_cycle: 'none',
        status: 'pending_checkout',
        whop_checkout_id: checkout.id,
        whop_plan_id: whopPlanId,
        cancel_at_period_end: false,
        last_event_timestamp_ms: 0,
        created_at: now,
        updated_at: now,
      };
      store.subscriptions.unshift(sub);
    } else if (sub.plan_tier === 'free') {
      sub.status = 'pending_checkout';
      sub.whop_checkout_id = checkout.id;
      sub.whop_plan_id = whopPlanId;
      sub.updated_at = now;
    }

    return {
      ok: true,
      checkout_id: checkout.id,
      purchase_url: purchaseUrl,
      plan_key: planKey,
      billing_cycle: billingCycle,
      amount_usd: planDef.price_usd,
      sandbox: config.sandbox,
    };
  } catch (err) {
    return {
      ok: false,
      statusCode: 502,
      error: 'WHOP_CHECKOUT_ERROR',
      detail: err instanceof Error ? err.message : 'Failed to create Whop checkout session.',
    };
  }
}

export async function cancelWhopSubscription(params: {
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  tenantId: string;
  userId: string;
  cancelAtPeriodEnd: boolean;
  reason?: string;
  customFetch?: typeof fetch;
}): Promise<
  | { ok: true; subscription: TenantSubscriptionRecord; entitlements: TenantEntitlementsSummary }
  | { ok: false; statusCode: number; error: string; detail: string }
> {
  const { store, config, tenantId, userId, cancelAtPeriodEnd, reason, customFetch } = params;
  const sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  if (!sub || !sub.whop_membership_id) {
    return {
      ok: false,
      statusCode: 404,
      error: 'NO_ACTIVE_WHOP_MEMBERSHIP',
      detail: 'No active Whop membership is linked to this tenant.',
    };
  }
  if (!config.companyApiKey) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_NOT_CONFIGURED',
      detail: 'WHOP_COMPANY_API_KEY is not configured on the server.',
    };
  }

  const client = createWhopSdkClient(config, customFetch);
  try {
    const updatedMembership = await client.memberships.cancel({
      id: sub.whop_membership_id,
      cancel_at_period_end: cancelAtPeriodEnd,
      reason: reason ? String(reason).slice(0, 240) : 'Canceled from CCK Billing Dashboard',
    });

    const now = new Date().toISOString();
    sub.updated_at = now;
    if (cancelAtPeriodEnd || updatedMembership?.cancel_at_period_end) {
      sub.cancel_at_period_end = true;
      sub.status = 'canceled_at_period_end';
      if (updatedMembership?.current_period_end) {
        sub.current_period_end = updatedMembership.current_period_end;
      }
    } else {
      sub.cancel_at_period_end = false;
      sub.status = 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
    }

    store.billingHistory.unshift({
      history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
      event_id: `local-cancel-${crypto.randomUUID().slice(0, 8)}`,
      event_type: cancelAtPeriodEnd ? 'subscription.cancel_scheduled' : 'subscription.canceled_immediately',
      tenant_id: tenantId,
      user_id: userId,
      plan_id: sub.whop_plan_id,
      plan_tier: sub.plan_tier,
      billing_cycle: sub.billing_cycle,
      currency: 'USD',
      status: sub.status,
      membership_id: sub.whop_membership_id,
      occurred_at: now,
      processed_at: now,
      summary: cancelAtPeriodEnd
        ? `Cancellation scheduled at period end (${sub.current_period_end || 'current cycle end'}) via Whop API.`
        : 'Subscription canceled immediately via Whop API; reverted to Free plan.',
    });

    return {
      ok: true,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
    };
  } catch (err) {
    return {
      ok: false,
      statusCode: 502,
      error: 'WHOP_CANCEL_ERROR',
      detail: err instanceof Error ? err.message : 'Failed to cancel Whop membership.',
    };
  }
}

function parseTimestampMs(raw: unknown): number {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw < 1e12 ? raw * 1000 : raw;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const asNum = Number(raw);
    if (Number.isFinite(asNum) && /^\d+(\.\d+)?$/.test(raw.trim())) {
      return asNum < 1e12 ? asNum * 1000 : asNum;
    }
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) return parsed;
  }
  return Date.now();
}

function resolvePlanKeyFromWebhook(
  data: Record<string, unknown>,
  config: WhopRuntimeConfig,
  existingSub?: TenantSubscriptionRecord,
): { planKey: 'pro_monthly' | 'pro_annual'; billingCycle: 'monthly' | 'annual'; whopPlanId?: string } {
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const membership = (data.membership as Record<string, unknown> | undefined) || {};
  const memberMeta = (membership.metadata as Record<string, unknown> | undefined) || {};
  const planObj = (data.plan as Record<string, unknown> | undefined) || {};

  const whopPlanId = String(
    data.plan_id ||
      planObj.id ||
      data.variant_id ||
      membership.variant_id ||
      existingSub?.whop_plan_id ||
      '',
  ).trim();

  if (whopPlanId && config.proAnnualPlanId && whopPlanId === config.proAnnualPlanId) {
    return { planKey: 'pro_annual', billingCycle: 'annual', whopPlanId };
  }
  if (whopPlanId && config.proMonthlyPlanId && whopPlanId === config.proMonthlyPlanId) {
    return { planKey: 'pro_monthly', billingCycle: 'monthly', whopPlanId };
  }

  const metaPlan = String(metadata.cck_plan_key || memberMeta.cck_plan_key || '').trim();
  if (metaPlan === 'pro_annual') {
    return { planKey: 'pro_annual', billingCycle: 'annual', whopPlanId: whopPlanId || undefined };
  }
  if (metaPlan === 'pro_monthly') {
    return { planKey: 'pro_monthly', billingCycle: 'monthly', whopPlanId: whopPlanId || undefined };
  }

  const billingPeriodDays = Number(data.billing_period_days || membership.billing_period_days || 0);
  if (billingPeriodDays >= 300) {
    return { planKey: 'pro_annual', billingCycle: 'annual', whopPlanId: whopPlanId || undefined };
  }

  const amountVal = Number(data.total || data.final_amount || data.subtotal || 0);
  if (amountVal >= 150) {
    return { planKey: 'pro_annual', billingCycle: 'annual', whopPlanId: whopPlanId || undefined };
  }

  if (existingSub?.billing_cycle === 'annual') {
    return { planKey: 'pro_annual', billingCycle: 'annual', whopPlanId: whopPlanId || undefined };
  }

  return { planKey: 'pro_monthly', billingCycle: 'monthly', whopPlanId: whopPlanId || undefined };
}

export async function verifyAndProcessWhopWebhook(params: {
  rawBody: string;
  headers: Record<string, string | string[] | undefined>;
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
}): Promise<{
  ok: boolean;
  httpStatus: number;
  outcome: ProcessedWebhookRecord['outcome'] | 'signature_rejected' | 'not_configured';
  event_id?: string;
  event_type?: string;
  tenant_id?: string;
  error?: string;
  detail?: string;
}> {
  const { rawBody, headers, store, config } = params;

  if (!config.webhookSecret) {
    return {
      ok: false,
      httpStatus: 503,
      outcome: 'not_configured',
      error: 'WHOP_WEBHOOK_NOT_CONFIGURED',
      detail: 'WHOP_WEBHOOK_SECRET is not configured on the server.',
    };
  }

  const normalizedHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (typeof v === 'string') {
      normalizedHeaders[k.toLowerCase()] = v;
    } else if (Array.isArray(v) && typeof v[0] === 'string') {
      normalizedHeaders[k.toLowerCase()] = v[0];
    }
  }

  let verifiedEvent: Record<string, unknown>;
  try {
    verifiedEvent = (await unwrapWebhook(rawBody, {
      headers: normalizedHeaders,
      key: config.webhookSecret,
    })) as unknown as Record<string, unknown>;
  } catch (err) {
    const isSigErr = err instanceof WebhookVerificationError;
    return {
      ok: false,
      httpStatus: 401,
      outcome: 'signature_rejected',
      error: 'INVALID_WEBHOOK_SIGNATURE',
      detail: isSigErr ? err.message : 'Whop webhook signature verification failed.',
    };
  }

  const webhookId = normalizedHeaders['webhook-id'] || '';
  const eventId = String(verifiedEvent.id || webhookId || `evt_${crypto.randomUUID().slice(0, 12)}`);
  const eventType = String(verifiedEvent.type || 'unknown').toLowerCase().replace(/_/g, '.');
  const data = ((verifiedEvent.data as Record<string, unknown> | undefined) || {}) as Record<string, unknown>;

  const occurredAtMs = parseTimestampMs(
    data.updated_at || verifiedEvent.timestamp || data.created_at || normalizedHeaders['webhook-timestamp'],
  );
  const occurredAtIso = new Date(occurredAtMs).toISOString();
  const processedAtIso = new Date().toISOString();

  // Deduplication / Idempotency key: prefer Standard Webhooks webhook-id, fallback to event id
  const dedupKey = webhookId ? `wh:${webhookId}:${eventType}` : `evt:${eventId}:${eventType}`;
  const alreadyProcessed = store.processedWebhooks.find(
    (w) => w.dedup_key === dedupKey || (webhookId && w.webhook_id === webhookId) || (eventId && w.event_id === eventId && w.event_type === eventType),
  );
  if (alreadyProcessed) {
    return {
      ok: true,
      httpStatus: 200,
      outcome: 'ignored_duplicate',
      event_id: eventId,
      event_type: eventType,
      tenant_id: alreadyProcessed.tenant_id,
    };
  }

  // Resolve tenant & user cleanly from metadata, checkout reference, or membership ID
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const membershipObj = (data.membership as Record<string, unknown> | undefined) || {};
  const memberMeta = (membershipObj.metadata as Record<string, unknown> | undefined) || {};

  const membershipId = String(
    (eventType.startsWith('membership.') ? data.id : data.membership_id || membershipObj.id) || '',
  ).trim();
  const paymentId = String(
    (eventType.startsWith('payment.') || eventType.startsWith('invoice.') ? data.id : data.payment_id) || '',
  ).trim();
  const checkoutId = String(
    data.checkout_configuration_id ||
      (data.checkout_configuration as Record<string, unknown> | undefined)?.id ||
      metadata.checkout_configuration_id ||
      '',
  ).trim();

  let tenantId = String(metadata.cck_tenant_id || memberMeta.cck_tenant_id || '').trim();
  let userId = String(metadata.cck_user_id || memberMeta.cck_user_id || '').trim();

  if (!tenantId && checkoutId) {
    const attempt = store.checkoutAttempts.find((c) => c.checkout_id === checkoutId);
    if (attempt) {
      tenantId = attempt.tenant_id;
      if (!userId) userId = attempt.user_id;
    }
  }
  if (!tenantId && membershipId) {
    const existingByMem = store.subscriptions.find((s) => s.whop_membership_id === membershipId);
    if (existingByMem) {
      tenantId = existingByMem.tenant_id;
      if (!userId) userId = existingByMem.user_id;
    }
  }

  const recordProcessed = (outcome: ProcessedWebhookRecord['outcome']) => {
    store.processedWebhooks.unshift({
      dedup_key: dedupKey,
      webhook_id: webhookId || eventId,
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId || undefined,
      occurred_at_ms: occurredAtMs,
      processed_at: processedAtIso,
      outcome,
    });
    if (store.processedWebhooks.length > 2000) {
      store.processedWebhooks = store.processedWebhooks.slice(0, 2000);
    }
  };

  if (!tenantId) {
    recordProcessed('unmatched_tenant');
    return {
      ok: true,
      httpStatus: 202,
      outcome: 'unmatched_tenant',
      event_id: eventId,
      event_type: eventType,
    };
  }

  let sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  if (!sub) {
    sub = {
      subscription_id: `sub-${crypto.randomUUID().slice(0, 10)}`,
      tenant_id: tenantId,
      user_id: userId || 'usr-whop',
      plan_key: 'free',
      plan_tier: 'free',
      billing_cycle: 'none',
      status: 'free_active',
      cancel_at_period_end: false,
      last_event_timestamp_ms: 0,
      created_at: processedAtIso,
      updated_at: processedAtIso,
    };
    store.subscriptions.unshift(sub);
  }

  // Out-of-order protection: never let a strictly older event overwrite a newer subscription state
  if (
    sub.last_event_timestamp_ms > 0 &&
    occurredAtMs < sub.last_event_timestamp_ms &&
    (!membershipId || !sub.whop_membership_id || membershipId === sub.whop_membership_id)
  ) {
    recordProcessed('ignored_stale_order');
    store.billingHistory.unshift({
      history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
      event_id: eventId,
      webhook_id: webhookId || undefined,
      event_type: eventType,
      tenant_id: tenantId,
      user_id: userId || sub.user_id,
      plan_tier: sub.plan_tier,
      billing_cycle: sub.billing_cycle,
      currency: String(data.currency || 'USD').toUpperCase(),
      status: 'ignored_stale_order',
      membership_id: membershipId || sub.whop_membership_id,
      payment_id: paymentId || undefined,
      checkout_id: checkoutId || undefined,
      occurred_at: occurredAtIso,
      processed_at: processedAtIso,
      summary: `Ignored stale out-of-order Whop webhook (${eventType} @ ${occurredAtIso} < latest ${new Date(sub.last_event_timestamp_ms).toISOString()}).`,
    });
    return {
      ok: true,
      httpStatus: 200,
      outcome: 'ignored_stale_order',
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId,
    };
  }

  const resolvedPlan = resolvePlanKeyFromWebhook(data, config, sub);
  const amountRaw = Number(data.total ?? data.final_amount ?? data.subtotal ?? PLAN_CATALOG[resolvedPlan.planKey].price_usd);
  const currency = String(data.currency || 'USD').toUpperCase();

  const periodStartRaw = (data.current_period_start || membershipObj.current_period_start || data.paid_at) as string | undefined;
  const periodEndRaw = (data.current_period_end || membershipObj.current_period_end || data.expires_at) as string | undefined;
  const defaultDurationMs = resolvedPlan.billingCycle === 'annual' ? 365 * 86_400_000 : 30 * 86_400_000;
  const manageUrl = (data.manage_url || membershipObj.manage_url || sub.manage_url || null) as string | null;

  let summary = `Processed Whop event ${eventType}`;

  if (eventType === 'payment.succeeded' || eventType === 'invoice.paid') {
    sub.plan_key = resolvedPlan.planKey;
    sub.plan_tier = 'pro';
    sub.billing_cycle = resolvedPlan.billingCycle;
    sub.status = 'active';
    sub.cancel_at_period_end = false;
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    if (resolvedPlan.whopPlanId) sub.whop_plan_id = resolvedPlan.whopPlanId;
    if (checkoutId) sub.whop_checkout_id = checkoutId;
    if (manageUrl) sub.manage_url = manageUrl;
    sub.current_period_start = periodStartRaw || sub.current_period_start || occurredAtIso;
    sub.current_period_end = periodEndRaw || sub.current_period_end || new Date(occurredAtMs + defaultDurationMs).toISOString();
    summary = `Payment succeeded ($${amountRaw} ${currency}) — CCK Pro (${resolvedPlan.billingCycle}) active.`;
  } else if (
    eventType === 'membership.activated' ||
    eventType === 'membership.went.valid' ||
    eventType === 'membership.created'
  ) {
    const rawStatus = String(data.status || 'active').toLowerCase();
    sub.plan_key = resolvedPlan.planKey;
    sub.plan_tier = 'pro';
    sub.billing_cycle = resolvedPlan.billingCycle;
    sub.status = rawStatus === 'trialing' ? 'trialing' : 'active';
    sub.cancel_at_period_end = Boolean(data.cancel_at_period_end);
    if (sub.cancel_at_period_end) {
      sub.status = 'canceled_at_period_end';
    }
    if (membershipId) sub.whop_membership_id = membershipId;
    if (resolvedPlan.whopPlanId) sub.whop_plan_id = resolvedPlan.whopPlanId;
    if (manageUrl) sub.manage_url = manageUrl;
    sub.current_period_start = periodStartRaw || sub.current_period_start || occurredAtIso;
    sub.current_period_end = periodEndRaw || sub.current_period_end || new Date(occurredAtMs + defaultDurationMs).toISOString();
    summary = `Membership activated (${sub.status}) on CCK Pro (${resolvedPlan.billingCycle}).`;
  } else if (eventType === 'membership.updated') {
    const rawStatus = String(data.status || '').toLowerCase();
    if (membershipId) sub.whop_membership_id = membershipId;
    if (resolvedPlan.whopPlanId) sub.whop_plan_id = resolvedPlan.whopPlanId;
    if (manageUrl) sub.manage_url = manageUrl;
    if (periodStartRaw) sub.current_period_start = periodStartRaw;
    if (periodEndRaw) sub.current_period_end = periodEndRaw;

    if (rawStatus === 'canceled' || rawStatus === 'expired' || rawStatus === 'unresolved') {
      sub.status = rawStatus === 'expired' ? 'expired' : 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = `Membership updated to ${sub.status}; downgraded to Free plan (all data preserved).`;
    } else if (rawStatus === 'past_due') {
      sub.status = 'past_due';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = 'Membership marked past_due; Pro entitlements paused until successful payment.';
    } else if (Boolean(data.cancel_at_period_end) || rawStatus === 'canceling') {
      sub.status = 'canceled_at_period_end';
      sub.plan_tier = 'pro';
      sub.plan_key = resolvedPlan.planKey;
      sub.billing_cycle = resolvedPlan.billingCycle;
      sub.cancel_at_period_end = true;
      summary = `Membership scheduled to cancel at period end (${sub.current_period_end || 'end of cycle'}).`;
    } else if (rawStatus === 'active' || rawStatus === 'trialing') {
      sub.status = rawStatus;
      sub.plan_tier = 'pro';
      sub.plan_key = resolvedPlan.planKey;
      sub.billing_cycle = resolvedPlan.billingCycle;
      sub.cancel_at_period_end = false;
      summary = `Membership updated to ${rawStatus} on CCK Pro (${resolvedPlan.billingCycle}).`;
    }
  } else if (eventType === 'payment.failed' || eventType === 'invoice.payment.failed') {
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    sub.status = 'past_due';
    sub.plan_tier = 'free';
    sub.plan_key = 'free';
    sub.billing_cycle = 'none';
    sub.cancel_at_period_end = false;
    summary = `Payment failed ($${amountRaw} ${currency}) — subscription marked past_due and Pro access paused.`;
  } else if (eventType === 'membership.canceled' || eventType === 'membership.cancel.at.period.end.changed') {
    const cancelAtEnd = Boolean(data.cancel_at_period_end);
    const periodEndMs = periodEndRaw ? Date.parse(periodEndRaw) : sub.current_period_end ? Date.parse(sub.current_period_end) : 0;
    if (cancelAtEnd && Number.isFinite(periodEndMs) && periodEndMs > Date.now() && String(data.status || '').toLowerCase() !== 'canceled') {
      sub.status = 'canceled_at_period_end';
      sub.plan_tier = 'pro';
      sub.plan_key = resolvedPlan.planKey;
      sub.billing_cycle = resolvedPlan.billingCycle;
      sub.cancel_at_period_end = true;
      if (periodEndRaw) sub.current_period_end = periodEndRaw;
      summary = `Subscription set to cancel at period end (${sub.current_period_end}). Pro access remains active until then.`;
    } else {
      sub.status = 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = 'Subscription canceled immediately; tenant reverted to Free tier (all workspace data preserved).';
    }
  } else if (
    eventType === 'membership.deactivated' ||
    eventType === 'membership.went.invalid' ||
    eventType === 'membership.expired' ||
    eventType === 'payment.refunded' ||
    eventType === 'refund.created'
  ) {
    sub.status = eventType.includes('refund') || eventType.includes('canceled') ? 'canceled' : 'expired';
    sub.plan_tier = 'free';
    sub.plan_key = 'free';
    sub.billing_cycle = 'none';
    sub.cancel_at_period_end = false;
    summary = `Whop ${eventType} received — Pro entitlements revoked and workspace reverted to Free tier (data & Fail-Closed Action Gate preserved).`;
  } else if (eventType === 'payment.pending') {
    if (sub.plan_tier === 'free') {
      sub.status = 'pending_checkout';
    }
    summary = 'Payment pending confirmation from Whop.';
  }

  if (checkoutId) {
    const attempt = store.checkoutAttempts.find((c) => c.checkout_id === checkoutId);
    if (attempt && (eventType === 'payment.succeeded' || eventType === 'membership.activated')) {
      attempt.status = 'completed';
      attempt.completed_at = processedAtIso;
    }
  }

  sub.last_event_timestamp_ms = Math.max(sub.last_event_timestamp_ms || 0, occurredAtMs);
  sub.last_event_id = eventId;
  sub.updated_at = processedAtIso;

  store.billingHistory.unshift({
    history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
    event_id: eventId,
    webhook_id: webhookId || undefined,
    event_type: eventType,
    tenant_id: tenantId,
    user_id: userId || sub.user_id,
    plan_id: resolvedPlan.whopPlanId || sub.whop_plan_id,
    plan_tier: sub.plan_tier,
    billing_cycle: sub.billing_cycle,
    amount_usd: Number.isFinite(amountRaw) ? amountRaw : undefined,
    currency,
    status: sub.status,
    membership_id: membershipId || sub.whop_membership_id,
    payment_id: paymentId || undefined,
    checkout_id: checkoutId || undefined,
    occurred_at: occurredAtIso,
    processed_at: processedAtIso,
    summary,
  });
  if (store.billingHistory.length > 1000) {
    store.billingHistory = store.billingHistory.slice(0, 1000);
  }

  recordProcessed('applied');

  return {
    ok: true,
    httpStatus: 200,
    outcome: 'applied',
    event_id: eventId,
    event_type: eventType,
    tenant_id: tenantId,
  };
}
