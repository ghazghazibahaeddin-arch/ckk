import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  CreditCard,
  Check,
  ShieldCheck,
  ExternalLink,
  RefreshCw,
  Copy,
  Download,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Lock,
  Sparkles,
  XCircle,
} from 'lucide-react';

export interface BillingPlanItem {
  plan_key: 'free' | 'pro_monthly' | 'pro_annual';
  plan_tier: 'free' | 'pro';
  name: string;
  tagline: string;
  price_usd: number;
  billing_cycle: 'none' | 'monthly' | 'annual';
  interval_label: string;
  savings_note?: string;
  limits: {
    max_projects: number;
    max_agents: number;
    max_custom_policies: number;
    max_simulation_runs: number;
    max_vault_secrets: number;
    max_alert_webhooks: number;
    max_team_members: number;
  };
  highlights: string[];
  pro_features: {
    compliance_bundle_export: boolean;
    batch_simulations: boolean;
    policy_batch_validate: boolean;
    unlimited_quotas: boolean;
  };
}

export interface EntitlementsPayload {
  tenant_id: string;
  plan_key: 'free' | 'pro_monthly' | 'pro_annual';
  plan_tier: 'free' | 'pro';
  billing_cycle: 'none' | 'monthly' | 'annual';
  status: string;
  is_pro: boolean;
  action_gate_fail_closed: boolean;
  limits: BillingPlanItem['limits'];
  usage: {
    projects: number;
    agents: number;
    custom_policies: number;
    simulation_runs: number;
    vault_secrets: number;
    alert_webhooks: number;
    team_members: number;
  };
  pro_features: BillingPlanItem['pro_features'];
  cancel_at_period_end: boolean;
  current_period_start?: string | null;
  current_period_end?: string | null;
  whop_membership_id?: string;
  manage_url?: string | null;
}

interface BillingHistoryItem {
  history_id: string;
  event_id: string;
  event_type: string;
  plan_tier: string;
  billing_cycle: string;
  amount_usd?: number;
  currency: string;
  status: string;
  occurred_at: string;
  processed_at: string;
  summary: string;
}

interface CheckoutAttemptItem {
  checkout_id: string;
  plan_key: 'pro_monthly' | 'pro_annual';
  purchase_url: string;
  status: string;
  sandbox: boolean;
  created_at: string;
}

interface BillingPricingViewProps {
  isDark: boolean;
  tenantId: string;
  userRole: string;
  apiFetch: (url: string, options?: RequestInit) => Promise<Response>;
  onNotification: (message: string, type?: 'success' | 'error' | 'info') => void;
  onEntitlementsUpdated?: (entitlements: EntitlementsPayload) => void;
  checkoutReturnNotice?: { status: string; plan?: string | null } | null;
  onDismissCheckoutNotice?: () => void;
}

export const BillingPricingView: React.FC<BillingPricingViewProps> = ({
  isDark,
  tenantId,
  userRole,
  apiFetch,
  onNotification,
  onEntitlementsUpdated,
  checkoutReturnNotice,
  onDismissCheckoutNotice,
}) => {
  const [billingCycle, setBillingCycle] = useState<'monthly' | 'annual'>('monthly');
  const [plans, setPlans] = useState<BillingPlanItem[]>([]);
  const [entitlements, setEntitlements] = useState<EntitlementsPayload | null>(null);
  const [history, setHistory] = useState<BillingHistoryItem[]>([]);
  const [checkouts, setCheckouts] = useState<CheckoutAttemptItem[]>([]);
  const [sandboxMode, setSandboxMode] = useState<boolean>(true);
  const [checkoutReady, setCheckoutReady] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [creatingCheckout, setCreatingCheckout] = useState<'pro_monthly' | 'pro_annual' | null>(null);
  const [activeCheckoutSession, setActiveCheckoutSession] = useState<{
    checkout_id: string;
    purchase_url: string;
    plan_key: 'pro_monthly' | 'pro_annual';
    amount_usd: number;
    sandbox: boolean;
  } | null>(null);
  const [copiedUrl, setCopiedUrl] = useState<boolean>(false);
  const [cancelConfirmOpen, setCancelConfirmOpen] = useState<boolean>(false);
  const [canceling, setCanceling] = useState<boolean>(false);
  const [downloadingBundle, setDownloadingBundle] = useState<boolean>(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const toSafeExternalHref = (rawUrl?: string | null): string | null => {
    if (!rawUrl || typeof rawUrl !== 'string') return null;
    try {
      const parsed = new URL(rawUrl, window.location.origin);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.toString();
      }
      return null;
    } catch {
      return null;
    }
  };

  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const bgSubtle = isDark ? 'bg-slate-800/60 border-slate-700/80' : 'bg-slate-50 border-slate-200';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-500';
  const borderSubtle = isDark ? 'border-slate-800' : 'border-slate-200';

  const canManageBilling = userRole === 'supervisor' || userRole === 'admin';

  const loadBillingState = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true);
      else setRefreshing(true);
      setErrorBanner(null);

      try {
        const [plansRes, subRes, histRes] = await Promise.all([
          apiFetch('/api/v1/billing/plans'),
          apiFetch('/api/v1/billing/subscription'),
          apiFetch('/api/v1/billing/history'),
        ]);

        if (plansRes.ok) {
          const pData = await plansRes.json().catch(() => ({}));
          if (Array.isArray(pData.plans)) setPlans(pData.plans);
          setSandboxMode(Boolean(pData.sandbox ?? true));
          setCheckoutReady(Boolean(pData.checkout_ready));
        }

        if (subRes.ok) {
          const sData = await subRes.json().catch(() => ({}));
          if (sData.entitlements) {
            setEntitlements(sData.entitlements);
            onEntitlementsUpdated?.(sData.entitlements);
          }
          setSandboxMode(Boolean(sData.sandbox ?? true));
          setCheckoutReady(Boolean(sData.checkout_ready));
        } else {
          setErrorBanner('Unable to load subscription entitlements from CCK server.');
        }

        if (histRes.ok) {
          const hData = await histRes.json().catch(() => ({}));
          if (Array.isArray(hData.history)) setHistory(hData.history);
          if (Array.isArray(hData.checkouts)) setCheckouts(hData.checkouts);
        }
      } catch {
        setErrorBanner('Network error while contacting CCK billing service.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [apiFetch, onEntitlementsUpdated],
  );

  useEffect(() => {
    loadBillingState(false);
  }, [loadBillingState, tenantId]);

  const handleStartCheckout = async (planKey: 'pro_monthly' | 'pro_annual') => {
    setErrorBanner(null);
    setCreatingCheckout(planKey);
    try {
      const res = await apiFetch('/api/v1/billing/checkout', {
        method: 'POST',
        body: JSON.stringify({ plan_key: planKey }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.detail || data.error || 'Checkout creation failed.';
        setErrorBanner(msg);
        onNotification(msg, 'error');
        return;
      }

      setActiveCheckoutSession({
        checkout_id: data.checkout_id,
        purchase_url: data.purchase_url,
        plan_key: data.plan_key,
        amount_usd: data.amount_usd,
        sandbox: Boolean(data.sandbox),
      });
      onNotification('Whop checkout session created. Complete payment in the Whop window to unlock Pro.', 'info');
      loadBillingState(true);
    } catch {
      const msg = 'Could not reach CCK checkout service.';
      setErrorBanner(msg);
      onNotification(msg, 'error');
    } finally {
      setCreatingCheckout(null);
    }
  };

  const handleCancelSubscription = async (cancelAtPeriodEnd: boolean) => {
    setCanceling(true);
    setErrorBanner(null);
    try {
      const res = await apiFetch('/api/v1/billing/cancel', {
        method: 'POST',
        body: JSON.stringify({
          cancel_at_period_end: cancelAtPeriodEnd,
          reason: cancelAtPeriodEnd ? 'User requested end-of-cycle cancellation' : 'Immediate cancellation from CCK console',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.detail || data.error || 'Failed to cancel subscription.';
        setErrorBanner(msg);
        onNotification(msg, 'error');
        return;
      }
      setCancelConfirmOpen(false);
      if (data.entitlements) {
        setEntitlements(data.entitlements);
        onEntitlementsUpdated?.(data.entitlements);
      }
      onNotification(
        cancelAtPeriodEnd
          ? 'Subscription scheduled to cancel at period end. All workspace data remains intact.'
          : 'Subscription canceled. Workspace reverted to Free with all data & Fail-Closed Action Gate preserved.',
        'info',
      );
      loadBillingState(true);
    } catch {
      onNotification('Network error while canceling subscription.', 'error');
    } finally {
      setCanceling(false);
    }
  };

  const handleDownloadComplianceBundle = async () => {
    setDownloadingBundle(true);
    try {
      const res = await apiFetch('/api/v1/audits/compliance-bundle');
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        onNotification(err.detail || err.error || 'Signed Compliance Bundle requires CCK Pro ($19/mo or $190/yr).', 'error');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `cck-pro-compliance-bundle-${tenantId}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      onNotification('Signed Pro Compliance Bundle exported successfully.', 'success');
    } catch {
      onNotification('Failed to export compliance bundle.', 'error');
    } finally {
      setDownloadingBundle(false);
    }
  };

  const handleCopyCheckoutUrl = (url: string) => {
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(url).then(() => {
        setCopiedUrl(true);
        if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
        copyTimerRef.current = setTimeout(() => setCopiedUrl(false), 2000);
      }).catch(() => {});
    }
  };

  const freePlan = plans.find((p) => p.plan_key === 'free');
  const selectedProKey: 'pro_monthly' | 'pro_annual' = billingCycle === 'annual' ? 'pro_annual' : 'pro_monthly';
  const selectedProPlan = plans.find((p) => p.plan_key === selectedProKey);

  const statusLabelMap: Record<string, { text: string; tone: string }> = {
    free_active: {
      text: 'FREE TIER ACTIVE',
      tone: isDark
        ? 'bg-slate-500/15 text-slate-300 border-slate-600/50'
        : 'bg-slate-100 text-slate-700 border-slate-300',
    },
    pending_checkout: {
      text: 'CHECKOUT PENDING WEBHOOK',
      tone: isDark
        ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
        : 'bg-amber-50 text-amber-800 border-amber-300',
    },
    active: {
      text: 'PRO ACTIVE',
      tone: isDark
        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
        : 'bg-emerald-50 text-emerald-800 border-emerald-300',
    },
    trialing: {
      text: 'PRO TRIALING',
      tone: isDark
        ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
        : 'bg-cyan-50 text-cyan-800 border-cyan-300',
    },
    canceled_at_period_end: {
      text: 'CANCELING AT PERIOD END',
      tone: isDark
        ? 'bg-amber-500/15 text-amber-300 border-amber-500/40'
        : 'bg-amber-50 text-amber-800 border-amber-300',
    },
    past_due: {
      text: 'PAST DUE (PAUSED)',
      tone: isDark
        ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
        : 'bg-rose-50 text-rose-800 border-rose-300',
    },
    canceled: {
      text: 'CANCELED (FREE)',
      tone: isDark
        ? 'bg-slate-500/15 text-slate-300 border-slate-600/50'
        : 'bg-slate-100 text-slate-700 border-slate-300',
    },
    expired: {
      text: 'EXPIRED (FREE)',
      tone: isDark
        ? 'bg-slate-500/15 text-slate-300 border-slate-600/50'
        : 'bg-slate-100 text-slate-700 border-slate-300',
    },
  };

  const currentStatusBadge = statusLabelMap[entitlements?.status || 'free_active'] || statusLabelMap.free_active;

  const quotaRows: Array<{ label: string; used: number; limit: number }> = entitlements
    ? [
        { label: 'Workspaces & Projects', used: entitlements.usage.projects, limit: entitlements.limits.max_projects },
        { label: 'Registered AI Agents', used: entitlements.usage.agents, limit: entitlements.limits.max_agents },
        { label: 'Custom Policy Rules', used: entitlements.usage.custom_policies, limit: entitlements.limits.max_custom_policies },
        { label: 'Pre-Flight Simulations', used: entitlements.usage.simulation_runs, limit: entitlements.limits.max_simulation_runs },
        { label: 'Ephemeral Vault Secrets', used: entitlements.usage.vault_secrets, limit: entitlements.limits.max_vault_secrets },
        { label: 'Signed Alert Webhooks', used: entitlements.usage.alert_webhooks, limit: entitlements.limits.max_alert_webhooks },
        { label: 'Workspace Team Members', used: entitlements.usage.team_members, limit: entitlements.limits.max_team_members },
      ]
    : [];

  if (loading && !entitlements) {
    return (
      <div className={`rounded-2xl border p-8 text-center text-xs font-mono ${bgCard}`}>
        <RefreshCw className="w-5 h-5 animate-spin text-cyan-400 mx-auto mb-2" />
        <p className={textMuted}>Loading CCK subscription &amp; entitlement state...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      {/* Header Row */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold flex items-center space-x-2">
            <CreditCard className="w-5 h-5 text-cyan-400" />
            <span>Plans, Whop Billing &amp; Entitlements</span>
          </h2>
          <p className={`text-xs ${textMuted}`}>
            Fail-Closed Action Gate safety is permanently enabled on every tier. Upgrades unlock unlimited capacity and compliance bundles.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span
            className={`px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold ${
              sandboxMode
                ? isDark
                  ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                  : 'bg-amber-50 text-amber-800 border-amber-300'
                : isDark
                  ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                  : 'bg-emerald-50 text-emerald-800 border-emerald-300'
            }`}
          >
            {sandboxMode ? 'WHOP SANDBOX MODE' : 'WHOP LIVE'}
          </span>
          <button
            type="button"
            onClick={() => loadBillingState(true)}
            disabled={refreshing}
            className={`px-3 py-1.5 rounded-lg border text-xs font-medium flex items-center space-x-1.5 transition-colors ${bgSubtle} hover:border-cyan-500/50`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Status</span>
          </button>
        </div>
      </div>

      {/* Return URL Banner — NEVER auto-grants Pro client-side */}
      {checkoutReturnNotice && (
        <div className={`rounded-xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
          entitlements?.is_pro
            ? isDark
              ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
              : 'border-emerald-300 bg-emerald-50 text-emerald-900'
            : isDark
              ? 'border-amber-500/40 bg-amber-950/30 text-amber-200'
              : 'border-amber-300 bg-amber-50 text-amber-900'
        }`}>
          <div className="flex items-start space-x-2.5 text-xs">
            {entitlements?.is_pro ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
            ) : (
              <Clock className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
            )}
            <div>
              <p className="font-bold">
                {entitlements?.is_pro
                  ? 'Whop payment confirmed via verified webhook — CCK Pro is active!'
                  : checkoutReturnNotice.status === 'cancelled'
                  ? 'Checkout canceled on Whop — no charge was applied.'
                  : 'Checkout return detected — awaiting server-side Whop webhook verification.'}
              </p>
              <p className="opacity-85 mt-0.5">
                CCK strictly activates paid entitlements only after cryptographically verifying Whop&apos;s server-to-server webhook signature. Click Refresh Status if your confirmation is still propagating.
              </p>
            </div>
          </div>
          <div className="flex items-center space-x-2 shrink-0">
            <button
              type="button"
              onClick={() => loadBillingState(true)}
              className={`px-3 py-1.5 rounded-lg border text-xs font-semibold hover:border-cyan-500 ${
                isDark ? 'bg-slate-900 border-slate-700 text-slate-200' : 'bg-white border-slate-300 text-slate-800'
              }`}
            >
              Verify Webhook State
            </button>
            {onDismissCheckoutNotice && (
              <button
                type="button"
                onClick={onDismissCheckoutNotice}
                className="px-2 py-1 text-xs opacity-75 hover:opacity-100"
              >
                Dismiss
              </button>
            )}
          </div>
        </div>
      )}

      {/* Error / Config Notice */}
      {errorBanner && (
        <div
          className={`rounded-xl border p-3.5 text-xs flex items-center space-x-2 ${
            isDark
              ? 'border-rose-500/40 bg-rose-950/30 text-rose-200'
              : 'border-rose-300 bg-rose-50 text-rose-800'
          }`}
        >
          <AlertTriangle className="w-4 h-4 text-rose-500 shrink-0" />
          <span>{errorBanner}</span>
        </div>
      )}

      {!checkoutReady && (
        <div className={`rounded-xl border p-3.5 text-xs flex items-start space-x-2.5 ${bgSubtle}`}>
          <Lock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Whop Sandbox Credentials Pending Server Configuration:</span>{' '}
            <span className={textMuted}>
              Set <code className="font-mono">WHOP_COMPANY_API_KEY</code>, <code className="font-mono">WHOP_WEBHOOK_SECRET</code>,{' '}
              <code className="font-mono">WHOP_PRO_MONTHLY_PLAN_ID</code>, and <code className="font-mono">WHOP_PRO_ANNUAL_PLAN_ID</code> in server environment variables to launch live Whop Sandbox checkout links. Fail-closed protection prevents unverified upgrades.
            </span>
          </div>
        </div>
      )}

      {/* Active Subscription Summary Bar */}
      <div className={`rounded-2xl border p-5 ${bgCard}`}>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-xs font-mono uppercase tracking-wider ${textMuted}`}>Current Workspace Plan</span>
              <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${currentStatusBadge.tone}`}>
                {currentStatusBadge.text}
              </span>
              <span
                className={`px-2 py-0.5 rounded border text-[10px] font-mono ${
                  isDark
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                    : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                }`}
              >
                ACTION GATE: FAIL-CLOSED
              </span>
            </div>
            <div className="flex items-baseline space-x-3">
              <span className="text-2xl font-bold font-mono tabular-nums">
                {entitlements?.plan_key === 'pro_annual'
                  ? 'Pro Annual'
                  : entitlements?.plan_key === 'pro_monthly'
                  ? 'Pro Monthly'
                  : 'Free'}
              </span>
              <span className={`text-sm font-mono tabular-nums ${textMuted}`}>
                {entitlements?.plan_key === 'pro_annual'
                  ? '$190 / year'
                  : entitlements?.plan_key === 'pro_monthly'
                  ? '$19 / month'
                  : '$0 forever'}
              </span>
            </div>
            <p className={`text-xs font-mono tabular-nums ${textMuted}`}>
              Tenant: {tenantId}
              {entitlements?.current_period_end
                ? ` • ${entitlements.cancel_at_period_end ? 'Access ends' : 'Renews'}: ${new Date(entitlements.current_period_end).toLocaleDateString()}`
                : ''}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleDownloadComplianceBundle}
              disabled={downloadingBundle}
              className={`px-3.5 py-2 rounded-xl border text-xs font-semibold flex items-center space-x-1.5 transition-colors ${
                entitlements?.is_pro
                  ? isDark
                    ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-300 hover:bg-cyan-500/20'
                    : 'border-cyan-300 bg-cyan-50 text-cyan-800 hover:bg-cyan-100'
                  : `${bgSubtle} ${textMuted} hover:border-slate-500`
              }`}
            >
              <Download className="w-3.5 h-3.5" />
              <span>{downloadingBundle ? 'Exporting...' : 'Signed Compliance Bundle (Pro)'}</span>
            </button>

            {toSafeExternalHref(entitlements?.manage_url) && (
              <a
                href={toSafeExternalHref(entitlements?.manage_url) || '#'}
                target="_blank"
                rel="noopener noreferrer"
                className={`px-3.5 py-2 rounded-xl border text-xs font-semibold flex items-center space-x-1.5 ${bgSubtle} hover:border-cyan-500`}
              >
                <ExternalLink className="w-3.5 h-3.5 text-cyan-500" />
                <span>Manage on Whop</span>
              </a>
            )}

            {entitlements?.is_pro && entitlements.whop_membership_id && !entitlements.cancel_at_period_end && canManageBilling && (
              <button
                type="button"
                onClick={() => setCancelConfirmOpen((v) => !v)}
                className={`px-3.5 py-2 rounded-xl border text-xs font-semibold ${
                  isDark
                    ? 'border-rose-500/40 bg-rose-950/20 text-rose-300 hover:bg-rose-950/40'
                    : 'border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100'
                }`}
              >
                Cancel Subscription
              </button>
            )}
          </div>
        </div>

        {/* Inline Cancellation Panel (Zero window.confirm) */}
        {cancelConfirmOpen && (
          <div className={`mt-4 pt-4 border-t ${borderSubtle} flex flex-col sm:flex-row sm:items-center justify-between gap-3`}>
            <div className="text-xs">
              <p className={`font-bold ${isDark ? 'text-rose-300' : 'text-rose-700'}`}>Confirm Cancellation</p>
              <p className={textMuted}>
                Downgrading never deletes your projects, agents, facts, evidence, receipts, or audit logs, and Action Gate stays strictly Fail-Closed.
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={canceling}
                onClick={() => handleCancelSubscription(true)}
                className={`px-3 py-1.5 rounded-lg border text-xs font-semibold ${
                  isDark
                    ? 'bg-amber-500/20 border-amber-500/40 text-amber-200 hover:bg-amber-500/30'
                    : 'bg-amber-50 border-amber-300 text-amber-800 hover:bg-amber-100'
                }`}
              >
                {canceling ? 'Processing...' : 'Cancel at Period End'}
              </button>
              <button
                type="button"
                disabled={canceling}
                onClick={() => handleCancelSubscription(false)}
                className="px-3 py-1.5 rounded-lg bg-rose-600 text-white text-xs font-semibold hover:bg-rose-500"
              >
                Cancel Immediately
              </button>
              <button
                type="button"
                onClick={() => setCancelConfirmOpen(false)}
                className={`px-2.5 py-1.5 rounded-lg text-xs ${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
              >
                Keep Pro
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Hosted Checkout Ready Panel (Uses standard <a> link — no window.open) */}
      {activeCheckoutSession && (
        <div
          className={`rounded-2xl border p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
            isDark
              ? 'border-cyan-500/50 bg-cyan-950/25'
              : 'border-cyan-300 bg-cyan-50'
          }`}
        >
          <div className="space-y-1 text-xs">
            <div className="flex items-center space-x-2">
              <Sparkles className="w-4 h-4 text-cyan-500" />
              <span className={`font-bold text-sm ${isDark ? 'text-cyan-200' : 'text-cyan-900'}`}>
                Whop {activeCheckoutSession.sandbox ? 'Sandbox ' : ''}Checkout Session Ready
              </span>
            </div>
            <p className={`${isDark ? 'text-slate-300' : 'text-slate-700'} font-mono tabular-nums`}>
              Plan: {activeCheckoutSession.plan_key === 'pro_annual' ? 'Pro Annual ($190/year)' : 'Pro Monthly ($19/month)'} • Session: {activeCheckoutSession.checkout_id}
            </p>
            <p className={textMuted}>
              Open the hosted Whop checkout page below to complete payment. Access unlocks automatically once Whop delivers the signed payment webhook.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {toSafeExternalHref(activeCheckoutSession.purchase_url) && (
              <a
                href={toSafeExternalHref(activeCheckoutSession.purchase_url) || '#'}
                target="_blank"
                rel="noopener noreferrer"
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-1.5"
              >
                <span>Complete Payment on Whop</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            )}
            <button
              type="button"
              onClick={() => handleCopyCheckoutUrl(activeCheckoutSession.purchase_url)}
              className={`px-3 py-2 rounded-xl border text-xs font-medium flex items-center space-x-1 hover:border-cyan-500 ${
                isDark
                  ? 'border-slate-700 bg-slate-900 text-slate-200'
                  : 'border-slate-300 bg-white text-slate-800'
              }`}
            >
              {copiedUrl ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedUrl ? 'Copied' : 'Copy Link'}</span>
            </button>
          </div>
        </div>
      )}

      {/* Billing Interval Selector & Plan Cards (Strictly Free + Pro Monthly/Annual — No Team Plan) */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-sm font-bold">Choose Your CCK Plan</h3>
          <div className={`inline-flex p-1 rounded-xl border ${bgSubtle}`}>
            <button
              type="button"
              onClick={() => setBillingCycle('monthly')}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                billingCycle === 'monthly'
                  ? 'bg-cyan-500 text-slate-950'
                  : `${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`
              }`}
            >
              Monthly ($19/mo)
            </button>
            <button
              type="button"
              onClick={() => setBillingCycle('annual')}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center space-x-1.5 ${
                billingCycle === 'annual'
                  ? 'bg-cyan-500 text-slate-950'
                  : `${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`
              }`}
            >
              <span>Annual ($190/yr)</span>
              <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                billingCycle === 'annual'
                  ? 'bg-slate-950/20 text-slate-950'
                  : isDark
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-emerald-100 text-emerald-800'
              }`}>
                Save $38
              </span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Free Tier Card */}
          <div className={`rounded-2xl border p-6 flex flex-col justify-between ${bgCard}`}>
            <div className="space-y-4">
              <div className="flex items-start justify-between">
                <div>
                  <h4 className="text-base font-bold">{freePlan?.name || 'Free'}</h4>
                  <p className={`text-xs mt-1 ${textMuted}`}>
                    {freePlan?.tagline || 'Core Fail-Closed Action Gate & Decision Integrity for solo builders'}
                  </p>
                </div>
                {!entitlements?.is_pro && (
                  <span
                    className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                      isDark
                        ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                        : 'border-cyan-300 bg-cyan-50 text-cyan-800'
                    }`}
                  >
                    CURRENT
                  </span>
                )}
              </div>

              <div className="flex items-baseline space-x-2">
                <span className="text-3xl font-bold font-mono tabular-nums">$0</span>
                <span className={`text-xs font-mono ${textMuted}`}>/ forever</span>
              </div>

              <ul className={`space-y-2.5 text-xs pt-2 border-t ${borderSubtle}`}>
                {(freePlan?.highlights || [
                  'Unlimited Fail-Closed Action Gate evaluations',
                  'Fact Registry, Evidence & Dependency Graph',
                  'Cryptographic SHA-256 Audit Ledger & Decision Receipts',
                  'Up to 3 Projects, 4 Agents, 5 Custom Policies & 3 Team Members',
                ]).map((item) => (
                  <li key={item} className="flex items-start space-x-2">
                    <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="pt-5">
              <button
                type="button"
                disabled
                className={`w-full py-2.5 rounded-xl border text-xs font-semibold font-mono cursor-default ${
                  !entitlements?.is_pro
                    ? isDark
                      ? 'border-slate-700 bg-slate-800/70 text-slate-300'
                      : 'border-slate-300 bg-slate-100 text-slate-700'
                    : isDark
                      ? 'border-slate-800 text-slate-500'
                      : 'border-slate-200 text-slate-500'
                }`}
              >
                {!entitlements?.is_pro ? 'Active Default Plan ($0)' : 'Included Core Baseline'}
              </button>
            </div>
          </div>

          {/* Pro Tier Card (Monthly or Annual based on toggle) */}
          <div className={`rounded-2xl border p-6 flex flex-col justify-between ${
            isDark ? 'bg-slate-900 border-cyan-500/50' : 'bg-white border-cyan-500 shadow-sm'
          }`}>
            <div className="space-y-4">
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center space-x-2">
                    <h4 className="text-base font-bold">
                      {billingCycle === 'annual' ? 'Pro Annual' : 'Pro Monthly'}
                    </h4>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                        isDark
                          ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                          : 'bg-cyan-50 text-cyan-800 border-cyan-300'
                      }`}
                    >
                      RECOMMENDED
                    </span>
                  </div>
                  <p className={`text-xs mt-1 ${textMuted}`}>
                    {selectedProPlan?.tagline ||
                      'Unlimited capacity, Compliance Bundles & Batch Verification for production agents'}
                  </p>
                </div>
                {entitlements?.is_pro && (
                  <span
                    className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${
                      isDark
                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                        : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                    }`}
                  >
                    ACTIVE
                  </span>
                )}
              </div>

              <div className="flex items-baseline space-x-2">
                <span className="text-3xl font-bold font-mono tabular-nums">
                  {billingCycle === 'annual' ? '$190' : '$19'}
                </span>
                <span className={`text-xs font-mono ${textMuted}`}>
                  {billingCycle === 'annual' ? '/ year ($15.83/mo effective)' : '/ month'}
                </span>
              </div>

              <ul className={`space-y-2.5 text-xs pt-2 border-t ${borderSubtle}`}>
                {(selectedProPlan?.highlights || [
                  'Everything in Free + Unlimited Projects, Agents & Policies',
                  'Unlimited Ephemeral Vault Secrets, Webhooks & Preflight Runs',
                  'Signed Enterprise Compliance Export Bundle (SOC2 / ISO-ready)',
                  'Batch Counterfactual Stress Matrix & Policy Rollout Dry-Run Validator',
                ]).map((item) => (
                  <li key={item} className="flex items-start space-x-2">
                    <ShieldCheck className="w-4 h-4 text-cyan-500 shrink-0 mt-0.5" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="pt-5 space-y-2">
              {!canManageBilling ? (
                <div className={`w-full py-2.5 px-3 rounded-xl border text-center text-xs ${bgSubtle} ${textMuted}`}>
                  Workspace supervisor/admin role required to manage billing.
                </div>
              ) : entitlements?.is_pro && entitlements.plan_key === selectedProKey ? (
                <button
                  type="button"
                  disabled
                  className={`w-full py-2.5 rounded-xl border text-xs font-bold font-mono cursor-default ${
                    isDark
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                  }`}
                >
                  Active Subscription ({billingCycle === 'annual' ? '$190/yr' : '$19/mo'})
                </button>
              ) : (
                <button
                  type="button"
                  disabled={creatingCheckout !== null}
                  onClick={() => handleStartCheckout(selectedProKey)}
                  className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-bold text-xs transition-colors flex items-center justify-center space-x-2"
                >
                  <span>
                    {creatingCheckout === selectedProKey
                      ? 'Creating Whop Checkout...'
                      : billingCycle === 'annual'
                      ? 'Upgrade to Pro Annual — $190/yr'
                      : 'Upgrade to Pro Monthly — $19/mo'}
                  </span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Live Usage Quotas & Plan Comparison Table */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`px-5 py-3.5 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="text-sm font-bold">Live Usage Quotas &amp; Tier Comparison</h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Enforced Server-Side (Fail-Closed)</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className={`border-b ${borderSubtle} ${bgSubtle} text-[11px] font-mono uppercase ${textMuted}`}>
              <tr>
                <th className="px-5 py-2.5">Capability / Resource</th>
                <th className="px-5 py-2.5">Your Usage</th>
                <th className="px-5 py-2.5">Free ($0)</th>
                <th className="px-5 py-2.5">Pro ($19/mo or $190/yr)</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${borderSubtle}`}>
              <tr className="font-mono">
                <td className="px-5 py-2.5 font-sans font-medium">Fail-Closed Action Gate</td>
                <td className="px-5 py-2.5 text-emerald-400">Active</td>
                <td className="px-5 py-2.5 text-emerald-400">Unlimited</td>
                <td className="px-5 py-2.5 text-emerald-400">Unlimited</td>
              </tr>
              {quotaRows.map((row) => {
                const limitLabel = row.limit < 0 ? 'Unlimited' : String(row.limit);
                const freeLimitVal = freePlan?.limits[
                  row.label === 'Workspaces & Projects'
                    ? 'max_projects'
                    : row.label === 'Registered AI Agents'
                    ? 'max_agents'
                    : row.label === 'Custom Policy Rules'
                    ? 'max_custom_policies'
                    : row.label === 'Pre-Flight Simulations'
                    ? 'max_simulation_runs'
                    : row.label === 'Ephemeral Vault Secrets'
                    ? 'max_vault_secrets'
                    : row.label === 'Signed Alert Webhooks'
                    ? 'max_alert_webhooks'
                    : 'max_team_members'
                ];
                const atCap = row.limit >= 0 && row.used >= row.limit;
                return (
                  <tr key={row.label} className="font-mono tabular-nums">
                    <td className="px-5 py-2.5 font-sans font-medium">{row.label}</td>
                    <td className={`px-5 py-2.5 font-semibold ${atCap ? 'text-amber-400' : ''}`}>
                      {row.used} / {limitLabel}
                    </td>
                    <td className={`px-5 py-2.5 ${textMuted}`}>{freeLimitVal ?? 'Limited'}</td>
                    <td className="px-5 py-2.5 text-cyan-400">Unlimited</td>
                  </tr>
                );
              })}
              <tr className="font-mono">
                <td className="px-5 py-2.5 font-sans font-medium">Signed Compliance Export Bundle</td>
                <td className="px-5 py-2.5">
                  {entitlements?.pro_features.compliance_bundle_export ? (
                    <span className="text-emerald-400">Unlocked</span>
                  ) : (
                    <span className={textMuted}>Locked</span>
                  )}
                </td>
                <td className={`px-5 py-2.5 ${textMuted}`}>—</td>
                <td className="px-5 py-2.5 text-cyan-400">Included</td>
              </tr>
              <tr className="font-mono">
                <td className="px-5 py-2.5 font-sans font-medium">Batch Counterfactual &amp; Policy Validation</td>
                <td className="px-5 py-2.5">
                  {entitlements?.pro_features.batch_simulations ? (
                    <span className="text-emerald-400">Unlocked</span>
                  ) : (
                    <span className={textMuted}>Locked</span>
                  )}
                </td>
                <td className={`px-5 py-2.5 ${textMuted}`}>—</td>
                <td className="px-5 py-2.5 text-cyan-400">Included</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      {/* Billing & Verified Webhook Ledger */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`px-5 py-3.5 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="text-sm font-bold">Billing &amp; Webhook Verification Ledger</h3>
          <span className={`text-[11px] font-mono tabular-nums ${textMuted}`}>
            {history.length} event(s) • {checkouts.length} checkout(s)
          </span>
        </div>

        {history.length === 0 && checkouts.length === 0 ? (
          <div className={`p-6 text-center text-xs ${textMuted}`}>
            <XCircle className="w-5 h-5 mx-auto mb-2 opacity-40" />
            <p>No billing transactions recorded for this workspace yet.</p>
          </div>
        ) : (
          <div className={`divide-y ${isDark ? 'divide-slate-800/70' : 'divide-slate-200'}`}>
            {history.map((item) => (
              <div key={item.history_id} className="px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center space-x-2 font-mono">
                    <span className={`font-bold ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{item.event_type}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded border text-[10px] ${
                        isDark
                          ? 'bg-slate-800 border-slate-700 text-slate-200'
                          : 'bg-slate-100 border-slate-300 text-slate-700'
                      }`}
                    >
                      {item.status}
                    </span>
                    {typeof item.amount_usd === 'number' && (
                      <span className="tabular-nums text-emerald-500 font-semibold">
                        ${item.amount_usd} {item.currency}
                      </span>
                    )}
                  </div>
                  <p className={textMuted}>{item.summary}</p>
                </div>
                <span className={`font-mono text-[11px] tabular-nums shrink-0 ${textMuted}`}>
                  {new Date(item.occurred_at).toLocaleString()}
                </span>
              </div>
            ))}
            {checkouts.slice(0, 5).map((chk) => (
              <div key={chk.checkout_id} className="px-5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs opacity-80">
                <div className="font-mono flex items-center space-x-2">
                  <span>checkout.{chk.status}</span>
                  <span className={textMuted}>({chk.plan_key})</span>
                  <span className={`text-[10px] px-1.5 py-0.5 rounded border ${borderSubtle}`}>
                    {chk.sandbox ? 'SANDBOX' : 'LIVE'}
                  </span>
                </div>
                <span className={`font-mono text-[11px] tabular-nums ${textMuted}`}>
                  {new Date(chk.created_at).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
