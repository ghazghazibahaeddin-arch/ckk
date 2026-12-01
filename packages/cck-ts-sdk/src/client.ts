/**
 * CCK Official TypeScript Client
 */

import {
  AgentAction,
  ExecutionVerdict,
  DecisionReceipt,
  HeartbeatResult,
  CCKClientOptions,
} from './types.js';
import { CCKConnectionError, CCKError } from './errors.js';

export class CCKClient {
  private baseUrl: string;
  private apiKey?: string;
  private sessionToken?: string;
  private tenantId?: string;
  private timeoutMs: number;
  private maxRetries: number;

  constructor(options: CCKClientOptions = {}) {
    this.baseUrl = (options.baseUrl || process.env.CCK_BASE_URL || 'http://localhost:3000').replace(/\/+$/, '');
    this.apiKey = options.apiKey || process.env.CCK_API_KEY;
    this.sessionToken = options.sessionToken || process.env.CCK_SESSION_TOKEN;
    this.tenantId = options.tenantId;
    this.timeoutMs = Number.isFinite(options.timeoutMs) && (options.timeoutMs as number) > 0 ? (options.timeoutMs as number) : 10000;
    this.maxRetries = Number.isFinite(options.maxRetries) && (options.maxRetries as number) >= 0 ? (options.maxRetries as number) : 2;
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const url = `${this.baseUrl}${endpoint}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(options.headers as Record<string, string>),
    };

    const bearer = this.apiKey || this.sessionToken;
    if (bearer) {
      headers['Authorization'] = `Bearer ${bearer}`;
      if (this.apiKey && this.apiKey.startsWith('cck_live_')) {
        headers['x-api-key'] = this.apiKey;
      }
    }
    if (this.tenantId) {
      headers['x-tenant-id'] = this.tenantId;
    }

    let lastError: Error | null = null;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await fetch(url, {
          ...options,
          headers,
          signal: controller.signal,
        });

        if (!res.ok) {
          const body = await res.text();
          let detail = body;
          try {
            const parsed = JSON.parse(body);
            detail = parsed.detail || parsed.error || body;
          } catch {
            // Keep raw body
          }
          throw new CCKError(`CCK API Error [HTTP ${res.status}]: ${detail}`);
        }

        if (res.status === 204) {
          return {} as T;
        }
        const raw = await res.text();
        return (raw ? JSON.parse(raw) : {}) as T;
      } catch (err: unknown) {
        if (err instanceof CCKError) {
          throw err;
        }
        const error = err instanceof Error ? err : new Error(String(err));
        lastError = error;

        if (attempt === this.maxRetries) {
          break;
        }

        // Brief exponential backoff
        await new Promise((r) => setTimeout(r, Math.min(1000, 100 * Math.pow(2, attempt))));
      } finally {
        clearTimeout(timer);
      }
    }

    throw new CCKConnectionError(
      `Failed to connect to CCK Control Plane at ${url}: ${lastError?.message || 'Connection timeout or network failure'}`
    );
  }

  /**
   * Check Control Plane health
   */
  async health(): Promise<{ status: string; version?: string; engine_version?: string; service?: string; persistence?: string }> {
    return this.request<{ status: string; version?: string; engine_version?: string; service?: string; persistence?: string }>('/health');
  }

  /**
   * Send heartbeat to verify agent connection and update last_seen_at
   */
  async heartbeat(agentId: string): Promise<HeartbeatResult> {
    return this.request<HeartbeatResult>(`/api/v1/agents/${encodeURIComponent(agentId)}/heartbeat`, {
      method: 'POST',
    });
  }

  /**
   * Evaluate an agent action against CCK Action Gate
   */
  async evaluateAction(action: AgentAction): Promise<ExecutionVerdict> {
    return this.request<ExecutionVerdict>('/api/v1/actions/evaluate', {
      method: 'POST',
      body: JSON.stringify(action),
    });
  }

  /**
   * Record new evidence / observation to update facts
   */
  async recordEvidence(params: {
    entity_id: string;
    field_name: string;
    value: unknown;
    source?: string;
    payload?: unknown;
    idempotency_key?: string;
    trace_id?: string;
  }): Promise<{ status: string; evidence_id: string }> {
    return this.request<{ status: string; evidence_id: string }>('/api/v1/webhooks/ingest', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Evaluate adaptive freshness of a fact
   */
  async evaluateFreshness(params: { entity_id: string; field_name: string }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/freshness/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Evaluate permission graph & least privilege
   */
  async evaluatePermissions(params: {
    agent_id: string;
    tool_id: string;
    resource?: string;
    action?: string;
    requested_scopes?: string[];
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/permissions/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Invoke a downstream MCP tool through CCK Runtime Enforcement Gateway
   */
  async mcpGatewayCall(params: {
    agent_id: string;
    tool_name: string;
    target: string;
    entity_id?: string;
    required_fact_field?: string;
    secret_ref?: string;
    secret_scope?: string;
    session_id?: string;
    arguments?: Record<string, unknown>;
    trace_id?: string;
    idempotency_key?: string;
    allow_loopback_upstream?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/mcp/gateway/invoke', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async evaluateMultiSourceConflict(params: {
    entity_id: string;
    field_name: string;
    manual_winner_observation_id?: string;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/conflicts/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async runSmartRevalidation(params: {
    mode?: 'DELTA' | 'FULL';
    entity_id?: string;
    field_name?: string;
    source_id?: string;
    refresh_budget?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/revalidation/plan-and-run', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async leaseEphemeralSecret(params: {
    secret_ref: string;
    agent_id: string;
    tool_id: string;
    requested_scope: string;
    resource_scope?: string;
    purpose?: string;
    ttl_seconds?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/secrets/lease', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async evaluateDataFlow(params: {
    destination: string;
    payload: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/data-flow/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async evaluateEgress(params: {
    tool_id?: string;
    agent_id?: string;
    url: string;
    method?: string;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/egress/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async runSafeReplayPack(packId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/replay-packs/safe/${encodeURIComponent(packId)}/run`, {
      method: 'POST',
    });
  }

  async computeSourceHealth(sourceId: string, params?: { is_public?: boolean; min_sample_threshold?: number }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/sources/${encodeURIComponent(sourceId)}/health/compute`, {
      method: 'POST',
      body: JSON.stringify(params || {}),
    });
  }

  async runConnectorHarness(manifest: Record<string, unknown>, sampleItems?: unknown[]): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/connectors/harness/run', {
      method: 'POST',
      body: JSON.stringify({ manifest, sample_items: sampleItems }),
    });
  }

  async evaluatePrGuardian(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/pr-guardian/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async createTrustProfile(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/trust/profiles', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async searchTrustRegistry(query?: string): Promise<Array<Record<string, unknown>>> {
    const qs = query ? `?q=${encodeURIComponent(query)}` : '';
    return this.request<Array<Record<string, unknown>>>(`/api/v1/trust/registry${qs}`);
  }

  async verifyPublicTrustProfile(profileId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/public/trust/profiles/${encodeURIComponent(profileId)}`);
  }

  /**
   * List pending human-in-the-loop approval requests
   */
  async listPendingApprovals(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/v1/approvals');
  }

  /**
   * Resolve a pending human-in-the-loop approval request
   */
  async resolveApproval(
    approvalId: string,
    params: { approved: boolean; reviewer?: string; notes?: string }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * List registered grounded facts for the active tenant
   */
  async listFacts(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/v1/facts');
  }

  /**
   * Retrieve immutable decision receipt by ID (or signed share token)
   */
  async getReceipt(receiptId: string, shareToken?: string): Promise<DecisionReceipt> {
    const qs = shareToken ? `?share=true&share_token=${encodeURIComponent(shareToken)}` : '';
    const raw = await this.request<Record<string, any>>(`/api/v1/receipts/${encodeURIComponent(receiptId)}${qs}`);
    const action = (raw.action || {}) as Record<string, any>;
    const verdict = (raw.verdict || {}) as Record<string, any>;
    const matched = Array.isArray(raw.matched_policies) ? raw.matched_policies : [];
    const auditRef = (raw.audit_ref || {}) as Record<string, any>;
    const proof = (raw.proof || {}) as Record<string, any>;

    return {
      ...raw,
      receipt_id: String(raw.receipt_id || ''),
      action_id: String(raw.action_id || ''),
      decision: (raw.decision || raw.status || verdict.decision || 'BLOCK') as DecisionReceipt['decision'],
      agent_id: String(raw.agent_id || ''),
      tenant_id: String(raw.tenant_id || ''),
      project_id: String(raw.project_id || ''),
      capability: String(raw.capability || action.capability || ''),
      target_resource: String(raw.target_resource || action.target || ''),
      risk_score: Number(raw.risk_score ?? verdict.risk_score ?? 0),
      timestamp: String(raw.timestamp || ''),
      rule_name: String(raw.rule_name || matched[0]?.name || matched[0]?.rule_id || ''),
      receipt_hash: String(raw.receipt_hash || proof.payload_digest || auditRef.action_hash || ''),
      verified_chain_status: Boolean(
        raw.verified_chain_status ?? (Boolean(auditRef.action_hash) && Boolean(proof.hmac_signature || auditRef.audit_id))
      ),
    };
  }
}
