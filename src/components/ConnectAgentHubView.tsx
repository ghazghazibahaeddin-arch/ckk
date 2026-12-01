import React, { useMemo, useState } from 'react';
import {
  Plug,
  Terminal,
  Code,
  Key,
  Activity,
  Copy,
  Check,
  Play,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  RotateCw,
  Trash2,
  Plus,
  X,
  Bot,
  Info,
  BookOpen,
  ExternalLink,
} from 'lucide-react';

export interface HubApiKeyItem {
  key_id: string;
  project_id: string;
  name: string;
  key_prefix: string;
  scopes?: string[];
  created_at: string;
  last_used_at?: string | null;
  rotated_from_key_id?: string | null;
  revoked_at?: string | null;
  is_active: boolean;
  token?: string;
  note?: string;
}

export interface HubAgentItem {
  agent_id: string;
  project_id: string;
  tenant_id: string;
  name: string;
  framework: string;
  target_capability: string;
  target_resource: string;
  status: 'CONNECTED' | 'DISCONNECTED' | 'INVALID_CREDENTIALS' | 'REVOKED' | 'ERROR';
  last_seen_at?: string;
  total_evaluations: number;
  blocked_evaluations: number;
}

export interface HubAuditItem {
  audit_id: string;
  action_id: string;
  agent_id: string;
  verdict?: {
    decision?: string;
    reasoning?: string;
  };
  execution_status?: string;
  recorded_at: string;
}

export type IntegrationHealthState =
  | 'Not configured'
  | 'Configured but not tested'
  | 'Authentication failed'
  | 'Connection failed'
  | 'Connected'
  | 'Tool validation failed'
  | 'Requires attention';

export interface McpProbeState {
  status: IntegrationHealthState;
  testedAt?: string;
  latencyMs?: number;
  sessionId?: string;
  protocolVersion?: string;
  tools?: Array<{ name: string; description?: string }>;
  errorMessage?: string;
  httpStatus?: number;
}

export interface SdkProbeState {
  status: IntegrationHealthState;
  testedAt?: string;
  latencyMs?: number;
  healthStatus?: string;
  decision?: string;
  receiptId?: string;
  errorMessage?: string;
  httpStatus?: number;
}

interface ConnectAgentHubViewProps {
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
  activeProjectId: string;
  tenantId: string;
  liveOrigin: string;
  apiKeys: HubApiKeyItem[];
  agents: HubAgentItem[];
  audits: HubAuditItem[];
  newlyCreatedKey: HubApiKeyItem | null;
  onDismissNewKey: () => void;
  onCreateKey: (name: string, scopes: string[]) => Promise<HubApiKeyItem | null>;
  onRotateKey: (keyId: string) => Promise<HubApiKeyItem | null>;
  onRevokeKey: (keyId: string) => Promise<void>;
  onRefreshKeys: () => void;
  onOpenAgentWizard: () => void;
  mcpConfig: {
    protocol_version?: string;
    transport?: string;
    exposed_tools?: Array<{ name: string; description: string }>;
  } | null;
  mcpProbe: McpProbeState;
  onMcpProbeChange: (next: McpProbeState) => void;
  sdkProbe: SdkProbeState;
  onSdkProbeChange: (next: SdkProbeState) => void;
  authFetch: (url: string, init?: RequestInit) => Promise<Response>;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

const ALL_SCOPES = [
  { id: '*', label: 'Full Agent Access (*)', desc: 'All gate, MCP, evidence, receipt & heartbeat routes' },
  { id: 'gate:evaluate', label: 'gate:evaluate', desc: 'Evaluate Action Gate preconditions' },
  { id: 'mcp:invoke', label: 'mcp:invoke', desc: 'Invoke MCP tools & gateway' },
  { id: 'evidence:write', label: 'evidence:write', desc: 'Ingest webhook evidence & observations' },
  { id: 'receipts:read', label: 'receipts:read', desc: 'Inspect cryptographic decision receipts' },
  { id: 'agent:heartbeat', label: 'agent:heartbeat', desc: 'Send live agent heartbeats' },
];

export const ConnectAgentHubView: React.FC<ConnectAgentHubViewProps> = ({
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
  activeProjectId,
  tenantId,
  liveOrigin,
  apiKeys,
  agents,
  audits,
  newlyCreatedKey,
  onDismissNewKey,
  onCreateKey,
  onRotateKey,
  onRevokeKey,
  onRefreshKeys,
  onOpenAgentWizard,
  mcpConfig,
  mcpProbe,
  onMcpProbeChange,
  sdkProbe,
  onSdkProbeChange,
  authFetch,
  onNotification,
}) => {
  const [activeTab, setActiveTab] = useState<'mcp' | 'sdk' | 'keys' | 'api_docs' | 'status'>('mcp');
  const [mcpClientFormat, setMcpClientFormat] = useState<'claude_code' | 'cursor' | 'vscode' | 'stdio'>('claude_code');
  const [sdkLang, setSdkLang] = useState<'typescript' | 'python'>('typescript');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Ephemeral plaintext key held only in component memory for testing MCP / SDK live
  const [testApiKey, setTestApiKey] = useState<string>(newlyCreatedKey?.token || '');
  const [testingMcp, setTestingMcp] = useState(false);
  const [testingSdk, setTestingSdk] = useState(false);

  // Key Creation & Rotation state
  const [keyName, setKeyName] = useState('Production Agent Key');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['*']);
  const [creatingKey, setCreatingKey] = useState(false);
  const [rotatingKeyId, setRotatingKeyId] = useState<string | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);

  const activeKeys = useMemo(() => apiKeys.filter((k) => k.is_active), [apiKeys]);
  const keyAuditEvents = useMemo(
    () =>
      audits.filter(
        (a) =>
          a.action_id?.startsWith('key_') ||
          a.execution_status === 'KEY_CREATED' ||
          a.execution_status === 'KEY_ROTATED' ||
          a.execution_status === 'KEY_REVOKED'
      ),
    [audits]
  );

  const effectiveTokenPlaceholder = testApiKey.trim() || newlyCreatedKey?.token || 'cck_live_YOUR_AGENT_KEY';
  const mcpUrl = `${liveOrigin}/mcp`;

  const copyText = async (value: string, id: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(id);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      onNotification('Clipboard unavailable in this browser context', 'info');
    }
  };

  const toggleScope = (scopeId: string) => {
    if (scopeId === '*') {
      setSelectedScopes(['*']);
      return;
    }
    const withoutWildcard = selectedScopes.filter((s) => s !== '*');
    if (withoutWildcard.includes(scopeId)) {
      const next = withoutWildcard.filter((s) => s !== scopeId);
      setSelectedScopes(next.length > 0 ? next : ['*']);
    } else {
      setSelectedScopes([...withoutWildcard, scopeId]);
    }
  };

  const handleMintKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim() || creatingKey) return;
    setCreatingKey(true);
    try {
      const created = await onCreateKey(keyName.trim(), selectedScopes);
      if (created?.token) {
        setTestApiKey(created.token);
      }
    } finally {
      setCreatingKey(false);
    }
  };

  const handleQuickMintMcpKey = async () => {
    if (creatingKey) return;
    setCreatingKey(true);
    try {
      const created = await onCreateKey('MCP Client Connection Key', ['*']);
      if (created?.token) {
        setTestApiKey(created.token);
        onNotification('Minted scoped API key and loaded it into the live connection tester.', 'success');
      }
    } finally {
      setCreatingKey(false);
    }
  };

  const handleRotate = async (keyId: string) => {
    if (rotatingKeyId) return;
    setRotatingKeyId(keyId);
    try {
      const rotated = await onRotateKey(keyId);
      if (rotated?.token) {
        setTestApiKey(rotated.token);
      }
    } finally {
      setRotatingKeyId(null);
    }
  };

  const handleConfirmRevoke = async (keyId: string) => {
    setRevokingKeyId(keyId);
    try {
      await onRevokeKey(keyId);
    } finally {
      setRevokingKeyId(null);
      setConfirmRevokeId(null);
    }
  };

  const handleTestMcpConnection = async () => {
    const tokenToUse = testApiKey.trim() || newlyCreatedKey?.token || '';
    if (!tokenToUse) {
      onMcpProbeChange({
        status: activeKeys.length > 0 ? 'Configured but not tested' : 'Not configured',
        testedAt: new Date().toISOString(),
        errorMessage: 'Paste a plaintext cck_live_* API key (or click "Mint Key & Load" first) to authenticate the MCP probe.',
      });
      onNotification('Enter or mint a plaintext API key to run the authenticated MCP probe.', 'info');
      return;
    }

    setTestingMcp(true);
    const started = performance.now();
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${tokenToUse}`,
        'x-api-key': tokenToUse,
      };

      const initRes = await fetch(mcpUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'cck-console-mcp-probe', version: '1.0.0' },
          },
        }),
      });

      const initBody = await initRes.json().catch(() => ({}));
      if (!initRes.ok || initBody.error) {
        const msg = initBody?.error?.message || initBody?.detail || initBody?.error || `HTTP ${initRes.status}`;
        const nextStatus: IntegrationHealthState =
          initRes.status === 401 || initRes.status === 403 ? 'Authentication failed' : 'Connection failed';
        onMcpProbeChange({
          status: nextStatus,
          testedAt: new Date().toISOString(),
          latencyMs: Math.round(performance.now() - started),
          httpStatus: initRes.status,
          errorMessage: String(msg),
        });
        onNotification(`MCP connection test failed (${nextStatus}): ${msg}`, 'error');
        return;
      }

      const sessionId = initRes.headers.get('mcp-session-id') || initRes.headers.get('Mcp-Session-Id') || '';
      const sessionHeaders: Record<string, string> = {
        ...headers,
        ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
      };

      // Send notifications/initialized
      await fetch(mcpUrl, {
        method: 'POST',
        headers: sessionHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      });

      // Execute tools/list
      const toolsRes = await fetch(mcpUrl, {
        method: 'POST',
        headers: sessionHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      const toolsBody = await toolsRes.json().catch(() => ({}));
      const toolsList = toolsBody?.result?.tools;

      if (!toolsRes.ok || toolsBody.error || !Array.isArray(toolsList) || toolsList.length === 0) {
        const errMsg = toolsBody?.error?.message || `tools/list failed (HTTP ${toolsRes.status})`;
        onMcpProbeChange({
          status: 'Tool validation failed',
          testedAt: new Date().toISOString(),
          latencyMs: Math.round(performance.now() - started),
          sessionId,
          protocolVersion: initBody?.result?.protocolVersion,
          httpStatus: toolsRes.status,
          errorMessage: errMsg,
        });
        onNotification(`MCP tool validation failed: ${errMsg}`, 'error');
        return;
      }

      onMcpProbeChange({
        status: 'Connected',
        testedAt: new Date().toISOString(),
        latencyMs: Math.round(performance.now() - started),
        sessionId: sessionId || undefined,
        protocolVersion: initBody?.result?.protocolVersion || '2025-03-26',
        tools: toolsList.map((t: any) => ({ name: String(t.name), description: String(t.description || '') })),
        httpStatus: toolsRes.status,
      });
      onRefreshKeys();
      onNotification(`MCP connected & verified (${toolsList.length} tools discovered).`, 'success');
    } catch (err: any) {
      const msg = err?.message || 'Network request failed';
      onMcpProbeChange({
        status: 'Connection failed',
        testedAt: new Date().toISOString(),
        latencyMs: Math.round(performance.now() - started),
        errorMessage: msg,
      });
      onNotification(`MCP probe failed: ${msg}`, 'error');
    } finally {
      setTestingMcp(false);
    }
  };

  const handleTestSdkEndpoints = async () => {
    const tokenToUse = testApiKey.trim() || newlyCreatedKey?.token || '';
    setTestingSdk(true);
    const started = performance.now();
    try {
      const healthRes = await fetch(`${liveOrigin}/health`);
      const healthData = await healthRes.json().catch(() => ({}));
      if (!healthRes.ok) {
        throw new Error(`Health check returned HTTP ${healthRes.status}`);
      }

      const evalInit: RequestInit = {
        method: 'POST',
        headers: tokenToUse
          ? {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${tokenToUse}`,
              'x-api-key': tokenToUse,
            }
          : { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          session_id: `sdk-probe-${Date.now()}`,
          agent: { agent_id: 'sdk-connection-probe', name: 'SDK Connection Probe' },
          capability: 'inventory.read',
          target: 'catalog.items',
          command: 'read_status()',
          severity: 'INFORMATIONAL',
        }),
      };

      const evalRes = tokenToUse
        ? await fetch(`${liveOrigin}/api/v1/actions/evaluate`, evalInit)
        : await authFetch('/api/v1/actions/evaluate', evalInit);
      const evalData = await evalRes.json().catch(() => ({}));

      if (!evalRes.ok) {
        const msg = evalData?.detail || evalData?.error || `HTTP ${evalRes.status}`;
        const status: IntegrationHealthState =
          evalRes.status === 401 || evalRes.status === 403 ? 'Authentication failed' : 'Connection failed';
        onSdkProbeChange({
          status,
          testedAt: new Date().toISOString(),
          latencyMs: Math.round(performance.now() - started),
          healthStatus: String(healthData?.status || 'ok'),
          httpStatus: evalRes.status,
          errorMessage: String(msg),
        });
        onNotification(`SDK endpoint probe failed: ${msg}`, 'error');
        return;
      }

      onSdkProbeChange({
        status: 'Connected',
        testedAt: new Date().toISOString(),
        latencyMs: Math.round(performance.now() - started),
        healthStatus: String(healthData?.status || 'ok'),
        decision: String(evalData?.decision || 'ALLOW'),
        receiptId: evalData?.receipt_id ? String(evalData.receipt_id) : undefined,
        httpStatus: evalRes.status,
      });
      if (tokenToUse) onRefreshKeys();
      onNotification(`SDK endpoints verified live (${evalData?.decision || 'ALLOW'}).`, 'success');
    } catch (err: any) {
      const msg = err?.message || 'Network failure';
      onSdkProbeChange({
        status: 'Connection failed',
        testedAt: new Date().toISOString(),
        latencyMs: Math.round(performance.now() - started),
        errorMessage: msg,
      });
      onNotification(`SDK probe failed: ${msg}`, 'error');
    } finally {
      setTestingSdk(false);
    }
  };

  const mcpJsonConfig = useMemo(() => {
    if (mcpClientFormat === 'stdio') {
      return JSON.stringify(
        {
          mcpServers: {
            cck: {
              command: 'npx',
              args: ['tsx', 'src/cli/cck.ts', 'mcp'],
              env: {
                CCK_BASE_URL: liveOrigin,
                CCK_API_KEY: effectiveTokenPlaceholder,
              },
            },
          },
        },
        null,
        2
      );
    }
    if (mcpClientFormat === 'vscode') {
      return JSON.stringify(
        {
          servers: {
            cck: {
              type: 'http',
              url: mcpUrl,
              headers: {
                Authorization: `Bearer ${effectiveTokenPlaceholder}`,
              },
            },
          },
        },
        null,
        2
      );
    }
    return JSON.stringify(
      {
        mcpServers: {
          cck: {
            type: 'http',
            url: mcpUrl,
            headers: {
              Authorization: `Bearer ${effectiveTokenPlaceholder}`,
            },
          },
        },
      },
      null,
      2
    );
  }, [mcpClientFormat, liveOrigin, mcpUrl, effectiveTokenPlaceholder]);

  const tsSdkSnippet = `import { CCKClient, withCCKGuard, CCKActionBlockedError, CCKApprovalRequiredError } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({
  baseUrl: '${liveOrigin}',
  apiKey: process.env.CCK_API_KEY || '${effectiveTokenPlaceholder}',
});

await cck.heartbeat('agent-fulfillment-01');

try {
  const result = await withCCKGuard(
    {
      client: cck,
      action: {
        session_id: 'sess-order-1099',
        agent: { agent_id: 'agent-fulfillment-01', name: 'Fulfillment Agent' },
        capability: 'logistics.ship',
        target: 'courier.fedex',
        command: 'dispatch_parcel("1099")',
        entity_id: 'order:1099',
        severity: 'MUTATION',
      },
    },
    async () => executeExternalCourierDispatch('1099')
  );
  console.log('Executed safely:', result);
} catch (err) {
  if (err instanceof CCKApprovalRequiredError) {
    console.warn('Queued for human approval:', err.verdict.verdict_id);
  } else if (err instanceof CCKActionBlockedError) {
    console.error('Blocked by Action Gate:', err.verdict.reason, 'Receipt:', err.verdict.receipt_id);
  } else {
    throw err;
  }
}`;

  const pySdkSnippet = `import os
from cck_sdk import (
    CCKClient,
    AgentAction,
    AgentIdentity,
    ActionSeverity,
    with_cck_guard,
    CCKActionBlockedError,
    CCKApprovalRequiredError,
)

cck = CCKClient(
    base_url=os.getenv("CCK_BASE_URL", "${liveOrigin}"),
    api_key=os.getenv("CCK_API_KEY", "${effectiveTokenPlaceholder}"),
)

cck.heartbeat("agent-fulfillment-01")

action = AgentAction(
    agent=AgentIdentity(agent_id="agent-fulfillment-01", name="Fulfillment Agent"),
    session_id="sess-order-1099",
    capability="logistics.ship",
    target="courier.fedex",
    command="dispatch_parcel('1099')",
    entity_id="order:1099",
    severity=ActionSeverity.MUTATION,
)

try:
    result = with_cck_guard(cck, action, lambda: execute_external_courier_dispatch("1099"))
    print("Executed safely:", result)
except CCKApprovalRequiredError as err:
    print("Queued for human approval:", err.verdict.verdict_id)
except CCKActionBlockedError as err:
    print("Blocked by Action Gate:", err.verdict.reason, "Receipt:", err.verdict.receipt_id)`;

  const badgeForState = (state: IntegrationHealthState) => {
    switch (state) {
      case 'Connected':
        return 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30';
      case 'Authentication failed':
      case 'Connection failed':
      case 'Tool validation failed':
        return 'bg-rose-500/15 text-rose-500 border-rose-500/30';
      case 'Requires attention':
      case 'Configured but not tested':
        return 'bg-amber-500/15 text-amber-500 border-amber-500/30';
      default:
        return isDark
          ? 'bg-slate-800 text-slate-300 border-slate-700'
          : 'bg-slate-100 text-slate-700 border-slate-300';
    }
  };

  const overallIntegrationState: IntegrationHealthState = useMemo(() => {
    if (mcpProbe.status === 'Authentication failed' || sdkProbe.status === 'Authentication failed') {
      return 'Authentication failed';
    }
    if (mcpProbe.status === 'Connection failed' || sdkProbe.status === 'Connection failed') {
      return 'Connection failed';
    }
    if (mcpProbe.status === 'Tool validation failed') {
      return 'Tool validation failed';
    }
    if (mcpProbe.status === 'Connected' || sdkProbe.status === 'Connected' || agents.some((a) => a.status === 'CONNECTED')) {
      return 'Connected';
    }
    if (activeKeys.length > 0 || agents.length > 0) {
      return 'Configured but not tested';
    }
    return 'Not configured';
  }, [mcpProbe.status, sdkProbe.status, agents, activeKeys.length]);

  const inputClass = `px-3 py-2 rounded-lg border text-xs font-mono ${
    isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
  }`;

  const codeBlockClass = `p-3.5 rounded-xl border font-mono text-[11px] overflow-x-auto leading-relaxed ${
    isDark ? 'bg-slate-950 border-slate-800 text-slate-200' : 'bg-slate-900 border-slate-800 text-slate-100'
  }`;

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      {/* Header */}
      <div className={`rounded-2xl border p-5 sm:p-6 ${bgCard}`}>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <Plug className="w-5 h-5 text-cyan-400" />
              <h2 className="text-lg sm:text-xl font-bold tracking-tight">Connect Your Agent</h2>
              <span className={`px-2 py-0.5 rounded text-[11px] font-mono font-semibold border ${badgeForState(overallIntegrationState)}`}>
                {overallIntegrationState}
              </span>
            </div>
            <p className={`text-xs ${textMuted} max-w-2xl leading-relaxed`}>
              Configure MCP or SDK integration for workspace <span className="font-mono font-semibold">{activeProjectId || tenantId}</span>, mint scoped API keys, and run live authenticated connection tests.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onOpenAgentWizard}
              className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-xs"
            >
              <Plus className="w-4 h-4" />
              <span>Guided Agent Wizard</span>
            </button>
          </div>
        </div>

        {/* Sub-navigation Tabs */}
        <div className={`flex flex-wrap gap-2 mt-5 pt-4 border-t ${borderSubtle}`}>
          {[
            { id: 'mcp' as const, label: 'MCP Connector', icon: Terminal },
            { id: 'sdk' as const, label: 'SDK Integration', icon: Code },
            { id: 'keys' as const, label: `API Keys & Access (${activeKeys.length})`, icon: Key },
            { id: 'api_docs' as const, label: 'API Docs & Schemas', icon: BookOpen },
            { id: 'status' as const, label: 'Integration Status', icon: Activity },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3.5 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 border transition-colors ${
                  active
                    ? isDark
                      ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                      : 'bg-cyan-50 text-cyan-900 border-cyan-300'
                    : `${bgSubtle} ${borderSubtle} ${textMuted}`
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Show-once Newly Created / Rotated Token Banner */}
      {newlyCreatedKey && newlyCreatedKey.token && (
        <div className="p-4 rounded-xl border bg-emerald-950/80 border-emerald-600/60 text-emerald-100 text-xs space-y-2">
          <div className="flex items-center justify-between font-bold">
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>New Secret Token Issued ({newlyCreatedKey.name}) — Copy Now:</span>
            </span>
            <button type="button" onClick={onDismissNewKey} aria-label="Dismiss token banner" className="text-emerald-300 hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950 font-mono text-cyan-300 flex items-center justify-between border border-emerald-800 gap-2">
            <span className="truncate select-all">{newlyCreatedKey.token}</span>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => {
                  setTestApiKey(newlyCreatedKey.token || '');
                  onNotification('Loaded token into live MCP/SDK connection tester.', 'info');
                }}
                className="px-2 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-[11px] font-sans font-semibold"
              >
                Load into Tester
              </button>
              <button
                type="button"
                onClick={() => copyText(newlyCreatedKey.token || '', 'hub-new-token')}
                className="px-2 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-white text-[11px] flex items-center gap-1"
              >
                {copiedKey === 'hub-new-token' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>Copy</span>
              </button>
            </div>
          </div>
          <p className="text-[11px] text-emerald-200/80">
            Plaintext keys are shown once and stored exclusively as SHA-256 hashes.
            {newlyCreatedKey.scopes ? ` Scopes: ${newlyCreatedKey.scopes.join(', ')}` : ''}
          </p>
        </div>
      )}

      {/* TAB A: MCP CONNECTOR */}
      {activeTab === 'mcp' && (
        <div className="space-y-5">
          <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="font-bold text-sm flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span>Model Context Protocol (Streamable HTTP &amp; Stdio)</span>
                </h3>
                <p className={`text-xs ${textMuted} mt-0.5`}>
                  Protocol {mcpConfig?.protocol_version || '2025-03-26'} • Canonical path <code className="font-mono">/mcp</code> (alias <code className="font-mono">/api/v1/mcp</code>)
                </p>
              </div>
              <span className={`px-2.5 py-1 rounded text-[11px] font-mono font-semibold border ${badgeForState(mcpProbe.status)}`}>
                {mcpProbe.status}
              </span>
            </div>

            {/* Endpoints */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div>
                <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>Streamable HTTP Endpoint</label>
                <div className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 font-mono text-cyan-300 flex items-center justify-between gap-2">
                  <code className="truncate">{mcpUrl}</code>
                  <button type="button" onClick={() => copyText(mcpUrl, 'mcp-url')} className="text-slate-400 hover:text-white shrink-0">
                    {copiedKey === 'mcp-url' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className={`block text-[11px] font-mono mb-1 ${textMuted}`}>Local Stdio Bridge Command</label>
                <div className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 font-mono text-cyan-300 flex items-center justify-between gap-2">
                  <code className="truncate">npx tsx src/cli/cck.ts mcp</code>
                  <button type="button" onClick={() => copyText('npx tsx src/cli/cck.ts mcp', 'mcp-stdio-cmd')} className="text-slate-400 hover:text-white shrink-0">
                    {copiedKey === 'mcp-stdio-cmd' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
              </div>
            </div>

            {/* Client Config Generator */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { id: 'claude_code' as const, label: 'Claude Code' },
                    { id: 'cursor' as const, label: 'Cursor' },
                    { id: 'vscode' as const, label: 'VS Code' },
                    { id: 'stdio' as const, label: 'Local Stdio' },
                  ].map((fmt) => (
                    <button
                      key={fmt.id}
                      type="button"
                      onClick={() => setMcpClientFormat(fmt.id)}
                      className={`px-2.5 py-1 rounded-lg text-xs font-mono border transition-colors ${
                        mcpClientFormat === fmt.id
                          ? 'bg-cyan-500 text-slate-950 border-cyan-500 font-bold'
                          : `${bgSubtle} ${borderSubtle} ${textMuted}`
                      }`}
                    >
                      {fmt.label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => copyText(mcpJsonConfig, 'mcp-json')}
                  className={`px-3 py-1 rounded-lg border text-xs font-medium flex items-center gap-1.5 ${borderSubtle} ${bgSubtle}`}
                >
                  {copiedKey === 'mcp-json' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey === 'mcp-json' ? 'Copied Config' : 'Copy JSON Config'}</span>
                </button>
              </div>
              <pre className={codeBlockClass}>{mcpJsonConfig}</pre>
            </div>

            {/* Real Authenticated MCP Probe */}
            <div className={`p-4 rounded-xl border ${borderSubtle} ${bgSubtle} space-y-3`}>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <h4 className="text-xs font-bold">Live MCP Handshake &amp; Tool Discovery Test</h4>
                  <p className={`text-[11px] ${textMuted}`}>
                    Executes real <code className="font-mono">initialize</code> &rarr; <code className="font-mono">notifications/initialized</code> &rarr; <code className="font-mono">tools/list</code> against <code className="font-mono">/mcp</code>.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleQuickMintMcpKey}
                  disabled={creatingKey}
                  className={`px-3 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 shrink-0 ${borderSubtle} ${bgCard}`}
                >
                  <Key className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{creatingKey ? 'Minting...' : 'Mint Key & Load'}</span>
                </button>
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="password"
                  value={testApiKey}
                  onChange={(e) => setTestApiKey(e.target.value)}
                  placeholder="Paste plaintext cck_live_... API key to authenticate probe"
                  className={`flex-1 ${inputClass}`}
                />
                <button
                  type="button"
                  onClick={handleTestMcpConnection}
                  disabled={testingMcp}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 shrink-0 disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{testingMcp ? 'Testing MCP...' : 'Test MCP Connection'}</span>
                </button>
              </div>

              {mcpProbe.testedAt && (
                <div
                  className={`p-3 rounded-lg border text-xs space-y-2 ${
                    mcpProbe.status === 'Connected'
                      ? 'bg-emerald-500/10 border-emerald-500/30'
                      : 'bg-rose-500/10 border-rose-500/30'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span className="font-bold flex items-center gap-1.5">
                      {mcpProbe.status === 'Connected' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-rose-500" />
                      )}
                      <span>{mcpProbe.status}</span>
                    </span>
                    <span className={textMuted}>
                      {mcpProbe.latencyMs !== undefined ? `${mcpProbe.latencyMs}ms` : ''}{' '}
                      {mcpProbe.protocolVersion ? `• MCP ${mcpProbe.protocolVersion}` : ''}{' '}
                      {mcpProbe.sessionId ? `• Session ${mcpProbe.sessionId.slice(0, 12)}...` : ''}
                    </span>
                  </div>
                  {mcpProbe.errorMessage && (
                    <div className="text-rose-400 font-mono text-[11px]">{mcpProbe.errorMessage}</div>
                  )}
                  {mcpProbe.tools && mcpProbe.tools.length > 0 && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 pt-1">
                      {mcpProbe.tools.map((t) => (
                        <div key={t.name} className={`p-2 rounded border ${borderSubtle} ${bgCard} font-mono text-[11px]`}>
                          <div className="font-bold text-cyan-400">{t.name}</div>
                          {t.description && <div className={`font-sans text-[10px] ${textMuted}`}>{t.description}</div>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB B: SDK INTEGRATION */}
      {activeTab === 'sdk' && (
        <div className="space-y-5">
          <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="font-bold text-sm flex items-center gap-2">
                  <Code className="w-4 h-4 text-cyan-400" />
                  <span>Official TypeScript &amp; Python SDKs</span>
                </h3>
                <p className={`text-xs ${textMuted} mt-0.5`}>
                  Install directly from this repository&apos;s workspace packages (<code className="font-mono">packages/cck-ts-sdk</code> &amp; <code className="font-mono">packages/cck-python-sdk</code>).
                </p>
              </div>
              <div className="flex items-center gap-2">
                {(['typescript', 'python'] as const).map((lang) => (
                  <button
                    key={lang}
                    type="button"
                    onClick={() => setSdkLang(lang)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-mono border capitalize ${
                      sdkLang === lang
                        ? 'bg-cyan-500 text-slate-950 border-cyan-500 font-bold'
                        : `${bgSubtle} ${borderSubtle} ${textMuted}`
                    }`}
                  >
                    {lang}
                  </button>
                ))}
              </div>
            </div>

            <div className={`p-3 rounded-xl border ${borderSubtle} ${bgSubtle} text-xs flex items-start gap-2`}>
              <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <div className={textMuted}>
                <strong className={isDark ? 'text-slate-200' : 'text-slate-900'}>Enforcement Boundary:</strong> CCK enforces policies, fact freshness, budgets, and receipts for any tool or action invoked via <code className="font-mono">withCCKGuard</code> / <code className="font-mono">with_cck_guard</code>, <code className="font-mono">evaluateAction</code>, or the MCP Gateway. Direct tool calls outside CCK wrappers are not intercepted unless routed through CCK.
              </div>
            </div>

            {/* Honest Install Command */}
            <div className="space-y-1">
              <label className={`block text-[11px] font-mono ${textMuted}`}>
                Workspace Package Setup ({sdkLang === 'typescript' ? '@cck/sdk (local packages/cck-ts-sdk)' : 'cck-python-sdk (local packages/cck-python-sdk)'}):
              </label>
              <div className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 font-mono text-emerald-300 text-xs flex items-center justify-between gap-2">
                <code className="truncate">
                  {sdkLang === 'typescript'
                    ? './node_modules/.bin/tsc -p packages/cck-ts-sdk/tsconfig.json'
                    : 'pip install -e ./packages/cck-python-sdk'}
                </code>
                <button
                  type="button"
                  onClick={() =>
                    copyText(
                      sdkLang === 'typescript'
                        ? './node_modules/.bin/tsc -p packages/cck-ts-sdk/tsconfig.json'
                        : 'pip install -e ./packages/cck-python-sdk',
                      'sdk-install'
                    )
                  }
                  className="text-slate-400 hover:text-white shrink-0"
                >
                  {copiedKey === 'sdk-install' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {/* Runnable Code Example */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`text-[11px] font-mono ${textMuted}`}>Fail-Closed Guard &amp; Verdict Handling</span>
                <button
                  type="button"
                  onClick={() => copyText(sdkLang === 'typescript' ? tsSdkSnippet : pySdkSnippet, 'sdk-snippet')}
                  className={`px-3 py-1 rounded-lg border text-xs font-medium flex items-center gap-1.5 ${borderSubtle} ${bgSubtle}`}
                >
                  {copiedKey === 'sdk-snippet' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey === 'sdk-snippet' ? 'Copied' : 'Copy Snippet'}</span>
                </button>
              </div>
              <pre className={codeBlockClass}>{sdkLang === 'typescript' ? tsSdkSnippet : pySdkSnippet}</pre>
            </div>

            {/* Live SDK Endpoint Probe */}
            <div className={`p-4 rounded-xl border ${borderSubtle} ${bgSubtle} space-y-3`}>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <h4 className="text-xs font-bold">Verify SDK Control Plane Endpoints</h4>
                  <p className={`text-[11px] ${textMuted}`}>
                    Calls <code className="font-mono">GET /health</code> and <code className="font-mono">POST /api/v1/actions/evaluate</code> using your pasted API key (or active console session).
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleTestSdkEndpoints}
                  disabled={testingSdk}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 shrink-0 disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{testingSdk ? 'Verifying...' : 'Run Live SDK Check'}</span>
                </button>
              </div>

              {sdkProbe.testedAt && (
                <div
                  className={`p-3 rounded-lg border text-xs font-mono ${
                    sdkProbe.status === 'Connected'
                      ? 'bg-emerald-500/10 border-emerald-500/30'
                      : 'bg-rose-500/10 border-rose-500/30'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold">{sdkProbe.status}</span>
                    <span className={textMuted}>
                      {sdkProbe.latencyMs}ms • Health: {sdkProbe.healthStatus || 'n/a'}
                      {sdkProbe.decision ? ` • Verdict: ${sdkProbe.decision}` : ''}
                      {sdkProbe.receiptId ? ` • Receipt: ${sdkProbe.receiptId}` : ''}
                    </span>
                  </div>
                  {sdkProbe.errorMessage && <div className="text-rose-400 mt-1">{sdkProbe.errorMessage}</div>}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB C: API KEYS & ACCESS */}
      {activeTab === 'keys' && (
        <div className="space-y-5">
          {/* Issue Scoped Key */}
          <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div>
              <h3 className="font-bold text-sm">Mint Scoped API Key</h3>
              <p className={`text-xs ${textMuted} mt-0.5`}>
                Assign least-privilege scopes to agent tokens. Keys are hashed with SHA-256 and tracked for usage and rotation.
              </p>
            </div>
            <form onSubmit={handleMintKeySubmit} className="space-y-4">
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  required
                  value={keyName}
                  onChange={(e) => setKeyName(e.target.value)}
                  placeholder="e.g. Claude Code MCP Key"
                  className={`flex-1 ${inputClass}`}
                />
                <button
                  type="submit"
                  disabled={creatingKey || !activeProjectId}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 shrink-0 disabled:opacity-50"
                >
                  <Plus className="w-4 h-4" />
                  <span>{creatingKey ? 'Issuing...' : 'Issue API Key'}</span>
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {ALL_SCOPES.map((sc) => {
                  const checked = selectedScopes.includes(sc.id);
                  return (
                    <label
                      key={sc.id}
                      className={`p-2.5 rounded-xl border text-xs cursor-pointer flex items-start gap-2 transition-colors ${
                        checked
                          ? isDark
                            ? 'bg-cyan-500/10 border-cyan-500/40'
                            : 'bg-cyan-50 border-cyan-300'
                          : `${bgSubtle} ${borderSubtle}`
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleScope(sc.id)}
                        className="mt-0.5 rounded text-cyan-500"
                      />
                      <div>
                        <div className="font-mono font-semibold">{sc.label}</div>
                        <div className={`text-[10px] ${textMuted}`}>{sc.desc}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </form>
          </div>

          {/* Keys Table */}
          <div className={`rounded-2xl border p-5 ${bgCard}`}>
            <div className="flex items-center justify-between mb-3">
              <h3 className="font-bold text-sm">Workspace Keys ({apiKeys.length})</h3>
              <button
                type="button"
                onClick={onRefreshKeys}
                className={`p-1.5 rounded-lg border ${borderSubtle} ${bgSubtle}`}
                title="Refresh keys"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </button>
            </div>

            {apiKeys.length === 0 ? (
              <p className={`text-xs ${textMuted}`}>No API keys issued yet for workspace {activeProjectId}.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                      <th className="py-2 px-3">Name</th>
                      <th className="py-2 px-3">Prefix</th>
                      <th className="py-2 px-3">Scopes</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Last Used</th>
                      <th className="py-2 px-3">Created</th>
                      <th className="py-2 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? 'divide-slate-800' : 'divide-slate-200'} font-mono tabular-nums`}>
                    {apiKeys.map((k) => (
                      <tr key={k.key_id}>
                        <td className="py-2.5 px-3 font-sans font-medium">
                          <div>{k.name}</div>
                          {k.rotated_from_key_id && (
                            <div className={`text-[10px] font-mono ${textMuted}`}>Rotated from {k.rotated_from_key_id}</div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-cyan-500">{k.key_prefix}</td>
                        <td className="py-2.5 px-3">
                          <div className="flex flex-wrap gap-1">
                            {(k.scopes && k.scopes.length > 0 ? k.scopes : ['*']).map((sc) => (
                              <span key={sc} className={`px-1.5 py-0.5 rounded border text-[10px] ${borderSubtle} ${bgSubtle}`}>
                                {sc}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                              k.is_active
                                ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20'
                                : 'bg-rose-500/10 text-rose-500 border-rose-500/20'
                            }`}
                          >
                            {k.is_active ? 'ACTIVE' : 'REVOKED'}
                          </span>
                        </td>
                        <td className={`py-2.5 px-3 ${textMuted}`}>
                          {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : 'Never'}
                        </td>
                        <td className={`py-2.5 px-3 ${textMuted}`}>
                          {new Date(k.created_at).toLocaleDateString()}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          {k.is_active ? (
                            <div className="inline-flex items-center gap-2 font-sans">
                              <button
                                type="button"
                                onClick={() => handleRotate(k.key_id)}
                                disabled={rotatingKeyId === k.key_id}
                                className="text-cyan-500 hover:underline font-medium inline-flex items-center gap-1 disabled:opacity-50"
                              >
                                <RotateCw className="w-3 h-3" />
                                <span>{rotatingKeyId === k.key_id ? 'Rotating...' : 'Rotate'}</span>
                              </button>
                              {confirmRevokeId === k.key_id ? (
                                <span className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => handleConfirmRevoke(k.key_id)}
                                    disabled={revokingKeyId === k.key_id}
                                    className="px-2 py-0.5 rounded bg-rose-600 text-white text-[11px] font-semibold"
                                  >
                                    Confirm
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmRevokeId(null)}
                                    className={`px-1.5 py-0.5 rounded border text-[11px] ${borderSubtle}`}
                                  >
                                    Cancel
                                  </button>
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmRevokeId(k.key_id)}
                                  className="text-rose-500 hover:underline font-medium inline-flex items-center gap-1"
                                >
                                  <Trash2 className="w-3 h-3" />
                                  <span>Revoke</span>
                                </button>
                              )}
                            </div>
                          ) : (
                            <span className={`text-[11px] font-sans ${textMuted}`}>
                              {k.revoked_at ? `Revoked ${new Date(k.revoked_at).toLocaleDateString()}` : 'Revoked'}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Key Audit Log */}
          <div className={`rounded-2xl border p-5 ${bgCard}`}>
            <h3 className="font-bold text-sm mb-2">API Key Audit Events</h3>
            {keyAuditEvents.length === 0 ? (
              <p className={`text-xs ${textMuted}`}>No key creation, rotation, or revocation events recorded yet in recent audit entries.</p>
            ) : (
              <div className="space-y-2 text-xs font-mono">
                {keyAuditEvents.slice(0, 10).map((evt) => (
                  <div key={evt.audit_id} className={`p-2.5 rounded-lg border ${borderSubtle} ${bgSubtle} flex items-center justify-between gap-2`}>
                    <div>
                      <span className="font-bold text-cyan-500 mr-2">{evt.execution_status}</span>
                      <span>{evt.verdict?.reasoning || evt.action_id}</span>
                    </div>
                    <span className={`text-[11px] ${textMuted} shrink-0`}>{new Date(evt.recorded_at).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB D: API DOCS & SCHEMAS */}
      {activeTab === 'api_docs' && (
        <div className="space-y-5">
          <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="font-bold text-sm flex items-center gap-2">
                  <BookOpen className="w-4 h-4 text-cyan-400" />
                  <span>CCK Control Plane REST &amp; MCP API Reference</span>
                </h3>
                <p className={`text-xs ${textMuted} mt-0.5`}>
                  Base URL: <code className="font-mono">{liveOrigin}</code> &bull; Trace Header: <code className="font-mono">X-Correlation-Id</code>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <a
                  href="/api-docs"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs inline-flex items-center gap-1.5"
                >
                  <span>Full HTML Docs</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
                <a
                  href="/api/v1/openapi.json"
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`px-3 py-1.5 rounded-lg border ${borderSubtle} text-xs font-mono font-semibold inline-flex items-center gap-1.5 ${isDark ? 'hover:bg-slate-800 text-slate-200' : 'hover:bg-slate-100 text-slate-800'}`}
                >
                  <span>OpenAPI 3.0 JSON</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>

            {/* Auth Modes & Rate Limits */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div className={`p-3.5 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
                <div className="font-bold text-cyan-500">Authentication &amp; Key Scopes</div>
                <p className={textMuted}>
                  Authenticate agents via <code className="font-mono">Authorization: Bearer cck_live_...</code> or <code className="font-mono">x-api-key</code>, and console sessions via <code className="font-mono">cck_sess_...</code> tokens or HttpOnly cookies.
                </p>
                <div className="font-mono text-[11px] pt-1">
                  Scopes: <code>*</code>, <code>gate:evaluate</code>, <code>mcp:invoke</code>, <code>evidence:write</code>, <code>receipts:read</code>, <code>agent:heartbeat</code>
                </div>
              </div>
              <div className={`p-3.5 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5`}>
                <div className="font-bold text-emerald-500">Rate Limits &amp; Response Headers</div>
                <ul className={`list-disc pl-4 space-y-0.5 text-[11px] ${textMuted}`}>
                  <li>Login brute-force limit: 10 failed attempts / 300s</li>
                  <li>Webhook Change Radar: 240 events / 60s per tenant &amp; source</li>
                  <li>Pagination headers: <code>X-Total-Count</code> with <code>limit</code> &amp; <code>offset</code></li>
                  <li>Request correlation: <code>X-Correlation-Id</code> echoed on every response</li>
                </ul>
              </div>
            </div>

            {/* Endpoint Matrix */}
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                    <th className="py-2 px-3">Method</th>
                    <th className="py-2 px-3">Endpoint</th>
                    <th className="py-2 px-3">Required Scope</th>
                    <th className="py-2 px-3">Purpose</th>
                  </tr>
                </thead>
                <tbody className={`divide-y ${isDark ? 'divide-slate-800' : 'divide-slate-200'} font-mono`}>
                  {[
                    { m: 'POST', path: '/api/v1/actions/evaluate', scope: 'gate:evaluate', desc: 'Zero-Bypass Action Gate decision & receipt generation' },
                    { m: 'POST', path: '/mcp', scope: 'tool-specific', desc: 'Streamable HTTP MCP JSON-RPC 2.0 (initialize, tools/list, tools/call)' },
                    { m: 'POST', path: '/api/v1/webhooks/ingest', scope: 'evidence:write | HMAC', desc: 'Ingest signed or authenticated external state changes' },
                    { m: 'POST', path: '/api/v1/agents/:id/heartbeat', scope: 'agent:heartbeat', desc: 'Verify agent connection and mark status CONNECTED' },
                    { m: 'GET', path: '/api/v1/receipts', scope: 'receipts:read', desc: 'List redacted paginated decision receipts (limit, offset)' },
                    { m: 'POST', path: '/api/v1/receipts/:id/share', scope: 'receipts:read', desc: 'Retrieve authorized share verification link' },
                    { m: 'GET', path: '/api/v1/entities', scope: 'session | *', desc: 'List tenant tracked entities, fact counts, and dependencies' },
                    { m: 'GET', path: '/api/v1/security/events', scope: 'supervisor session', desc: 'Sanitized tenant security telemetry & repeated failure alerts' },
                  ].map((row) => (
                    <tr key={`${row.m}-${row.path}`}>
                      <td className="py-2 px-3 font-bold text-cyan-500">{row.m}</td>
                      <td className="py-2 px-3">{row.path}</td>
                      <td className="py-2 px-3 text-amber-500">{row.scope}</td>
                      <td className={`py-2 px-3 font-sans ${textMuted}`}>{row.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Action Gate Request & Error Codes */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-bold">cURL — Evaluate Action Gate</span>
                  <button
                    type="button"
                    onClick={() =>
                      copyText(
                        `curl -sS -X POST "${liveOrigin}/api/v1/actions/evaluate" \\\n  -H "Authorization: Bearer ${effectiveTokenPlaceholder}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"session_id":"sess-01","agent":{"agent_id":"agt-01","name":"Fulfillment"},"capability":"logistics.ship","target":"courier.fedex","entity_id":"order:1099","command":"dispatch()"}'`,
                        'api-docs-curl'
                      )
                    }
                    className="text-cyan-500 hover:underline font-mono text-[11px] flex items-center gap-1"
                  >
                    {copiedKey === 'api-docs-curl' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>Copy cURL</span>
                  </button>
                </div>
                <pre className={codeBlockClass}>
{`curl -sS -X POST "${liveOrigin}/api/v1/actions/evaluate" \\
  -H "Authorization: Bearer ${effectiveTokenPlaceholder}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "session_id": "sess-01",
    "agent": { "agent_id": "agt-01", "name": "Fulfillment" },
    "capability": "logistics.ship",
    "target": "courier.fedex",
    "entity_id": "order:1099",
    "command": "dispatch()"
  }'`}
                </pre>
              </div>

              <div>
                <div className="font-bold mb-1.5">Standard HTTP Error Codes</div>
                <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle} space-y-1.5 font-mono text-[11px]`}>
                  <div><strong className="text-amber-500">400</strong> BAD_REQUEST / INVALID_SCOPE &mdash; Invalid input or scope name</div>
                  <div><strong className="text-rose-500">401</strong> UNAUTHORIZED / INVALID_SIGNATURE &mdash; Missing or invalid token/HMAC</div>
                  <div><strong className="text-amber-500">402</strong> QUOTA_EXCEEDED &mdash; Workspace plan limit reached</div>
                  <div><strong className="text-rose-500">403</strong> REVOKED / FORBIDDEN / INSUFFICIENT_KEY_SCOPE &mdash; Denied</div>
                  <div><strong className="text-cyan-500">409</strong> CONFLICT &mdash; Duplicate or idempotency replay conflict</div>
                  <div><strong className="text-amber-500">429</strong> RATE_LIMIT_EXCEEDED &mdash; Retry after backoff window</div>
                  <div><strong className="text-rose-500">503</strong> STORAGE_UNAVAILABLE / WEBHOOK_SECRET_NOT_CONFIGURED</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB E: INTEGRATION STATUS */}
      {activeTab === 'status' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className={`rounded-2xl border p-4 space-y-2 ${bgCard}`}>
              <div className="flex items-center justify-between">
                <span className={`text-xs font-semibold ${textMuted}`}>MCP Transport Probe</span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeForState(mcpProbe.status)}`}>
                  {mcpProbe.status}
                </span>
              </div>
              <div className="text-xs font-mono">
                {mcpProbe.testedAt ? `Checked ${new Date(mcpProbe.testedAt).toLocaleTimeString()} (${mcpProbe.latencyMs ?? 0}ms)` : 'No probe executed in this session'}
              </div>
              {mcpProbe.errorMessage && <div className="text-[11px] text-rose-500 font-mono">{mcpProbe.errorMessage}</div>}
            </div>

            <div className={`rounded-2xl border p-4 space-y-2 ${bgCard}`}>
              <div className="flex items-center justify-between">
                <span className={`text-xs font-semibold ${textMuted}`}>REST / SDK Endpoint Probe</span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badgeForState(sdkProbe.status)}`}>
                  {sdkProbe.status}
                </span>
              </div>
              <div className="text-xs font-mono">
                {sdkProbe.testedAt ? `Checked ${new Date(sdkProbe.testedAt).toLocaleTimeString()} (${sdkProbe.latencyMs ?? 0}ms)` : 'No probe executed in this session'}
              </div>
              {sdkProbe.errorMessage && <div className="text-[11px] text-rose-500 font-mono">{sdkProbe.errorMessage}</div>}
            </div>

            <div className={`rounded-2xl border p-4 space-y-2 ${bgCard}`}>
              <div className="flex items-center justify-between">
                <span className={`text-xs font-semibold ${textMuted}`}>Credentials &amp; Heartbeats</span>
                <span className="text-xs font-mono font-bold text-cyan-500">{activeKeys.length} Active Keys</span>
              </div>
              <div className="text-xs font-mono">
                {agents.filter((a) => a.status === 'CONNECTED').length} / {agents.length} Registered Agents Connected
              </div>
            </div>
          </div>

          <div className={`rounded-2xl border p-5 ${bgCard}`}>
            <div className="flex items-center justify-between mb-3">
              <h3 className="font-bold text-sm flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-400" />
                <span>Registered Agents Readiness</span>
              </h3>
              <button
                type="button"
                onClick={onOpenAgentWizard}
                className="text-xs text-cyan-500 hover:underline font-semibold"
              >
                + Register Agent
              </button>
            </div>
            {agents.length === 0 ? (
              <p className={`text-xs ${textMuted}`}>
                No registered agents yet. Use &ldquo;Guided Agent Wizard&rdquo; or connect directly with an API key from the API Keys tab.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                      <th className="py-2 px-3">Agent</th>
                      <th className="py-2 px-3">Framework</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Last Heartbeat</th>
                      <th className="py-2 px-3">Evaluations</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? 'divide-slate-800' : 'divide-slate-200'} font-mono tabular-nums`}>
                    {agents.map((a) => (
                      <tr key={a.agent_id}>
                        <td className="py-2.5 px-3 font-sans font-medium">
                          <div>{a.name}</div>
                          <div className={`text-[10px] font-mono ${textMuted}`}>{a.agent_id}</div>
                        </td>
                        <td className="py-2.5 px-3">{a.framework}</td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                              a.status === 'CONNECTED'
                                ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20'
                                : 'bg-amber-500/10 text-amber-500 border-amber-500/20'
                            }`}
                          >
                            {a.status}
                          </span>
                        </td>
                        <td className={`py-2.5 px-3 ${textMuted}`}>
                          {a.last_seen_at ? new Date(a.last_seen_at).toLocaleString() : 'Never'}
                        </td>
                        <td className="py-2.5 px-3">{a.total_evaluations || 0} ({a.blocked_evaluations || 0} blocked)</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
