import React, { useState } from 'react';
import {
  Lock,
  ShieldCheck,
  Plus,
  RefreshCw,
  CheckCircle2,
  Globe,
  Key,
  Shield,
} from 'lucide-react';
import type { AgentMandateRecord, BusinessInvariantRule } from '../../assurance/types';

interface MandatesViewProps {
  mandates: AgentMandateRecord[];
  invariants: BusinessInvariantRule[];
  onRefresh: () => void;
  tenantId?: string;
  apiFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
}

export const MandatesView: React.FC<MandatesViewProps> = ({
  mandates,
  invariants,
  onRefresh,
  tenantId,
  apiFetch,
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
}) => {
  const [showNewModal, setShowNewModal] = useState(false);
  const [creating, setCreating] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [newForm, setNewForm] = useState({
    agent_id: 'agt-console',
    total_budget: 2000,
    single_action_limit: 300,
    currency: 'USD',
    allowed_domains: '*.stripe.com, *.fedex.com, *.acme.internal, courier.fedex',
    valid_until_days: 30,
  });

  const handleCreateMandate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creating) return;
    setCreating(true);
    setActionError(null);
    try {
      const totalBudget = Number.isFinite(Number(newForm.total_budget)) ? Math.max(0, Number(newForm.total_budget)) : 0;
      const singleLimit = Number.isFinite(Number(newForm.single_action_limit)) ? Math.max(0, Number(newForm.single_action_limit)) : 0;
      const validDays = Number.isFinite(Number(newForm.valid_until_days)) ? Math.max(1, Number(newForm.valid_until_days)) : 30;
      const fetcher = apiFetch || fetch;
      const res = await fetcher('/api/v1/mandates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agent_id: newForm.agent_id,
          tenant_id: tenantId,
          spending_limits: {
            total_budget: totalBudget,
            max_per_action: singleLimit,
            single_action_limit: singleLimit,
            currency: newForm.currency,
          },
          destination_restrictions: {
            allowed_domains: newForm.allowed_domains.split(',').map((s) => s.trim()).filter(Boolean),
          },
          time_limit: {
            valid_from: new Date().toISOString(),
            valid_until: new Date(Date.now() + 86400000 * validDays).toISOString(),
          },
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Failed to create mandate (${res.status})`);
      }
      setShowNewModal(false);
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to create mandate');
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className={`rounded-2xl border p-6 ${bgCard}`}>
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-bold uppercase tracking-wider text-cyan-400 font-mono mb-1">
              <Lock className="w-4 h-4" />
              <span>Assurance Module — Mandate OS + INVARIANT</span>
            </div>
            <h2 className="text-xl sm:text-2xl font-bold">Delegated Authority & Invariant Rules</h2>
            <p className={`text-xs mt-1 ${textMuted}`}>
              Cryptographically signed agent mandates with spending ceilings, egress domain restrictions, and inviolable business invariants.
            </p>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={onRefresh}
              className={`p-2 rounded-xl border text-xs font-medium transition-colors ${borderSubtle} ${isDark ? 'hover:bg-slate-800' : 'hover:bg-slate-100'}`}
              title="Refresh Mandates"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={() => setShowNewModal(true)}
              className="px-3.5 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold flex items-center space-x-1.5 transition-all shadow-xs"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Delegated Mandate</span>
            </button>
          </div>
        </div>
      </div>

      {actionError && (
        <div className="p-3.5 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-400 text-xs flex items-center justify-between">
          <span>{actionError}</span>
          <button onClick={() => setActionError(null)} className="underline ml-3">Dismiss</button>
        </div>
      )}

      {/* Mandates Cards */}
      <div className="space-y-4">
        <h3 className="font-bold text-sm flex items-center space-x-2">
          <Shield className="w-4 h-4 text-cyan-400" />
          <span>Active Agent Mandates ({mandates.length})</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {mandates.length === 0 ? (
            <div className={`col-span-2 p-8 text-center text-slate-400 text-xs font-sans rounded-2xl border ${bgCard}`}>
              No mandates created yet. Click &ldquo;New Delegated Mandate&rdquo; to establish bound authority.
            </div>
          ) : (
            mandates.map((m) => {
              const totalBudget = Number(m.spending_limits?.total_budget ?? 0);
              const currentSpent = Number(m.spending_limits?.current_spent ?? 0);
              const spentPct = totalBudget > 0 ? Math.min(100, Math.max(0, Math.round((currentSpent / totalBudget) * 100))) : 0;
              return (
                <div key={m.mandate_id} className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
                  <div className="flex items-center justify-between">
                    <div>
                      <span className="font-mono text-xs font-bold text-cyan-500">{m.mandate_id}</span>
                      <h4 className={`font-bold text-sm mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                        Agent: <span className={`font-mono ${isDark ? 'text-slate-100' : 'text-slate-900'}`}>{m.agent_id}</span>
                      </h4>
                    </div>
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-500 border border-emerald-500/30">
                      {m.status}
                    </span>
                  </div>

                  {/* Spending Progress */}
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className={textMuted}>Budget Consumed:</span>
                      <span className={`font-bold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                        ${currentSpent} / ${totalBudget} {m.spending_limits?.currency || 'USD'} ({spentPct}%)
                      </span>
                    </div>
                    <div className={`w-full rounded-full h-2 overflow-hidden ${isDark ? 'bg-slate-800' : 'bg-slate-200'}`}>
                      <div
                        className={`h-full transition-all duration-300 ${spentPct > 80 ? 'bg-amber-500' : 'bg-cyan-500'}`}
                        style={{ width: `${spentPct}%` }}
                      />
                    </div>
                    <div className={`flex items-center justify-between text-[11px] ${textMuted}`}>
                      <span>Single-Action Ceiling:</span>
                      <span className="font-mono font-semibold text-emerald-500">
                        ${m.spending_limits?.max_per_action ?? m.spending_limits?.single_action_limit ?? 0}
                      </span>
                    </div>
                  </div>

                  {/* Egress Restrictions */}
                  <div className={`pt-3 border-t ${borderSubtle} space-y-1.5`}>
                    <div className={`flex items-center space-x-1 text-[11px] font-mono ${textMuted}`}>
                      <Globe className="w-3.5 h-3.5" />
                      <span>Authorized Egress Destinations:</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {m.destination_restrictions?.allowed_domains?.map((d) => (
                        <span key={d} className={`px-2 py-0.5 rounded-lg text-[10px] font-mono border ${isDark ? 'bg-slate-800 text-slate-300 border-slate-700' : 'bg-slate-100 text-slate-700 border-slate-300'}`}>
                          {d}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Cryptographic Signature Footer */}
                  <div className={`pt-3 border-t ${borderSubtle} flex items-center justify-between text-[10px] font-mono ${textMuted}`}>
                    <div className="flex items-center space-x-1 text-emerald-500">
                      <Key className="w-3 h-3" />
                      <span>HMAC-SHA256 Signed</span>
                    </div>
                    <span className="truncate max-w-[140px]" title={m.signature}>
                      {m.signature ? `${m.signature.slice(0, 16)}...` : 'unsigned'}
                    </span>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Invariants Catalog */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="font-bold text-sm flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4 text-emerald-500" />
            <span>Business Invariant Rules Catalog ({invariants.length})</span>
          </h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Zero-Bypass Policy Enforcement</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className={`border-b ${borderSubtle} text-[10px] font-mono uppercase tracking-wider ${textMuted} ${bgSubtle}`}>
              <tr>
                <th className="py-2.5 px-4">Invariant ID</th>
                <th className="py-2.5 px-4">Invariant Rule Name</th>
                <th className="py-2.5 px-4">Description</th>
                <th className="py-2.5 px-4">Rule Type</th>
                <th className="py-2.5 px-4">Enforcement</th>
                <th className="py-2.5 px-4">Status</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${borderSubtle} font-mono text-[11px]`}>
              {invariants.map((inv) => (
                <tr key={inv.invariant_id} className={`${isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'} transition-colors`}>
                  <td className="py-3 px-4 font-bold text-cyan-500">{inv.invariant_id}</td>
                  <td className={`py-3 px-4 font-bold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{inv.name}</td>
                  <td className={`py-3 px-4 max-w-sm truncate ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>{inv.description}</td>
                  <td className="py-3 px-4">
                    <span className={`px-1.5 py-0.5 rounded text-[10px] ${isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-100 text-slate-700'}`}>
                      {inv.rule_type}
                    </span>
                  </td>
                  <td className="py-3 px-4">
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-500 border border-rose-500/30">
                      {inv.enforcement_effect}
                    </span>
                  </td>
                  <td className="py-3 px-4">
                    <span className="text-emerald-500 flex items-center space-x-1 font-sans text-xs">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Active</span>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* New Mandate Modal */}
      {showNewModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className={`max-w-md w-full rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            <h3 className="text-lg font-bold">Issue Delegated Agent Mandate</h3>
            <p className={`text-xs ${textMuted}`}>
              Issue cryptographically signed authority boundaries and financial limit ceilings for an agent.
            </p>

            <form onSubmit={handleCreateMandate} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Agent ID</label>
                <input
                  type="text"
                  value={newForm.agent_id}
                  onChange={(e) => setNewForm({ ...newForm, agent_id: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Total Budget ($)</label>
                  <input
                    type="number"
                    min={0}
                    value={newForm.total_budget}
                    onChange={(e) => {
                      const v = Number(e.target.value);
                      setNewForm({ ...newForm, total_budget: Number.isFinite(v) ? v : 0 });
                    }}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Single-Action Ceiling ($)</label>
                  <input
                    type="number"
                    min={0}
                    value={newForm.single_action_limit}
                    onChange={(e) => {
                      const v = Number(e.target.value);
                      setNewForm({ ...newForm, single_action_limit: Number.isFinite(v) ? v : 0 });
                    }}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-mono">Allowed Egress Domains (Comma-separated)</label>
                <input
                  type="text"
                  value={newForm.allowed_domains}
                  onChange={(e) => setNewForm({ ...newForm, allowed_domains: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-mono">Validity Window (Days)</label>
                <input
                  type="number"
                  min={1}
                  value={newForm.valid_until_days}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setNewForm({ ...newForm, valid_until_days: Number.isFinite(v) ? v : 1 });
                  }}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNewModal(false)}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle}`}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold disabled:opacity-50"
                >
                  {creating ? 'Issuing...' : 'Issue Mandate'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
