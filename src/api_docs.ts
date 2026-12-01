/**
 * CCK OpenAPI 3.0.3 Specification & Styled HTML Documentation Page
 */

export function buildOpenApiSpec(baseUrl: string) {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  return {
    openapi: '3.0.3',
    info: {
      title: 'CCK — Causal Continuity Kernel Control Plane API',
      version: '0.2.0',
      description:
        'Decision Integrity Infrastructure for AI Agents: Zero-Bypass Action Gate, Grounded Fact & Evidence Registry, Dependency Graph, Immutable SHA-256 Audit Ledger, Cryptographic Decision Receipts, and Streamable HTTP MCP Server.',
      contact: {
        email: 'bahaghazghazi@gmail.com',
        url: cleanBase,
      },
      license: {
        name: 'Apache 2.0',
      },
    },
    servers: [{ url: cleanBase, description: 'Active CCK Control Plane' }],
    components: {
      securitySchemes: {
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          description: 'Provide a user session token (cck_sess_...) or a project-scoped agent API key (cck_live_...).',
        },
        ApiKeyHeader: {
          type: 'apiKey',
          in: 'header',
          name: 'x-api-key',
          description: 'Project-scoped agent API key (cck_live_...) supporting granular scopes: *, gate:evaluate, mcp:invoke, evidence:write, receipts:read, agent:heartbeat.',
        },
        WebhookHmac: {
          type: 'apiKey',
          in: 'header',
          name: 'x-cck-signature',
          description: 'HMAC-SHA256 signature ("sha256=<hex>") computed with CCK_WEBHOOK_SECRET over canonical JSON payload, paired with x-cck-timestamp replay window.',
        },
      },
      schemas: {
        ErrorResponse: {
          type: 'object',
          properties: {
            error: { type: 'string', example: 'UNAUTHORIZED' },
            detail: { type: 'string', example: 'Authentication required.' },
          },
          required: ['error'],
        },
        ActionEvaluateRequest: {
          type: 'object',
          required: ['agent', 'capability', 'target', 'command'],
          properties: {
            session_id: { type: 'string', example: 'sess-order-1099' },
            agent: {
              type: 'object',
              required: ['agent_id'],
              properties: {
                agent_id: { type: 'string', example: 'agt-fulfillment-01' },
                name: { type: 'string', example: 'Fulfillment Agent' },
                trust_tier: { type: 'string', example: 'STANDARD' },
              },
            },
            capability: { type: 'string', example: 'logistics.ship' },
            target: { type: 'string', example: 'courier.fedex' },
            entity_id: { type: 'string', example: 'order:1099' },
            command: { type: 'string', example: "dispatch(order_id='1099')" },
            severity: { type: 'string', enum: ['INFORMATIONAL', 'STANDARD', 'MUTATION', 'DESTRUCTIVE'] },
            idempotency_key: { type: 'string', example: 'idem-1099-01' },
            parameters: { type: 'object', additionalProperties: true },
          },
        },
        ActionEvaluateResponse: {
          type: 'object',
          properties: {
            verdict_id: { type: 'string' },
            action_id: { type: 'string' },
            decision: { type: 'string', enum: ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL', 'REVALIDATE'] },
            risk_level: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] },
            risk_score: { type: 'number', format: 'float' },
            reason: { type: 'string' },
            receipt_id: { type: 'string' },
            receipt: { type: 'object', additionalProperties: true },
          },
        },
      },
    },
    'x-cck-rate-limits': {
      auth_endpoints: '10 failed login attempts / 300s per IP+username; 120 registrations / 300s per IP',
      webhook_change_radar: '240 requests / 60s per tenant + source',
      headers: ['X-Correlation-Id', 'X-Total-Count (on paginated list endpoints)'],
    },
    'x-cck-error-codes': [
      { status: 400, code: 'BAD_REQUEST / INVALID_SCOPE', meaning: 'Malformed body, missing required field, or unsupported API key scope.' },
      { status: 401, code: 'UNAUTHORIZED / INVALID_CREDENTIALS / INVALID_SIGNATURE', meaning: 'Missing, unrecognized, expired token, or invalid webhook HMAC signature.' },
      { status: 402, code: 'PAYMENT_REQUIRED / QUOTA_EXCEEDED', meaning: 'Free tier workspace limit reached or Pro feature requested.' },
      { status: 403, code: 'FORBIDDEN / REVOKED / INSUFFICIENT_KEY_SCOPE', meaning: 'Cross-tenant access denied, revoked API key, or API key lacks required scope.' },
      { status: 404, code: 'NOT_FOUND', meaning: 'Requested entity, receipt, agent, or project does not exist in caller tenant.' },
      { status: 409, code: 'CONFLICT / DUPLICATE_IDEMPOTENCY', meaning: 'Resource or replay conflict detected.' },
      { status: 429, code: 'RATE_LIMIT_EXCEEDED', meaning: 'Rate limit window exceeded; check retry_after_seconds.' },
      { status: 503, code: 'STORAGE_UNAVAILABLE / WEBHOOK_SECRET_NOT_CONFIGURED / GEMINI_API_KEY_NOT_CONFIGURED', meaning: 'Fail-closed guard triggered due to unavailable dependency or missing server secret.' },
    ],
    'x-cck-mcp': {
      endpoint: '/mcp',
      alias: '/api/v1/mcp',
      protocol_version: '2025-03-26',
      transport: ['streamable-http', 'stdio (npx tsx src/cli/cck.ts mcp)'],
      tools: [
        { name: 'cck_evaluate_action', required_scope: 'gate:evaluate', description: 'Zero-Bypass Action Gate evaluation before execution' },
        { name: 'cck_gateway_call', required_scope: 'mcp:invoke', description: 'Invoke a registered downstream MCP tool through CCK Runtime Enforcement Gateway' },
        { name: 'cck_record_evidence', required_scope: 'evidence:write', description: 'Mint cryptographic evidence token and update grounded facts' },
        { name: 'cck_verify_heartbeat', required_scope: 'agent:heartbeat', description: 'Verify authenticated agent heartbeat and transition status to CONNECTED' },
        { name: 'cck_get_receipt', required_scope: 'receipts:read', description: 'Retrieve tenant-scoped redacted cryptographic decision receipt' },
      ],
    },
    paths: {
      '/health': {
        get: {
          summary: 'Public Health Check',
          responses: { '200': { description: 'Control plane and database healthy' }, '503': { description: 'Database degraded or fail-closed storage guard active' } },
        },
      },
      '/api/v1/info': {
        get: {
          summary: 'Public Control Plane Metadata & Safe Readiness Booleans',
          responses: { '200': { description: 'Runtime environment, persistence label, and boolean secret readiness' } },
        },
      },
      '/api/v1/auth/register': {
        post: {
          summary: 'Register Customer Account & Starter Tenant Workspace',
          responses: { '201': { description: 'Account created with session cookie & bearer token' }, '409': { description: 'Username already registered' } },
        },
      },
      '/api/v1/auth/login': {
        post: {
          summary: 'Sign In with Username & Password',
          responses: { '200': { description: 'Session established' }, '401': { description: 'Invalid credentials' }, '429': { description: 'Rate limit exceeded' } },
        },
      },
      '/api/v1/auth/sandbox': {
        post: {
          summary: 'Launch Isolated Tenant Sandbox Session',
          responses: { '201': { description: 'Isolated sandbox tenant initialized' } },
        },
      },
      '/api/v1/system/status': {
        get: {
          summary: 'Authenticated Tenant System Status & Audit Chain Integrity',
          security: [{ BearerAuth: [] }],
          responses: { '200': { description: 'Tenant metrics and SHA-256 chain status' }, '401': { description: 'Unauthorized' } },
        },
      },
      '/api/v1/projects': {
        get: { summary: 'List Tenant Projects', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Array of tenant projects' } } },
        post: { summary: 'Create Project', security: [{ BearerAuth: [] }], responses: { '201': { description: 'Created project' } } },
      },
      '/api/v1/projects/{id}/keys': {
        get: { summary: 'List Masked API Keys & Scopes', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Masked API keys (plaintext never stored)' } } },
        post: {
          summary: 'Mint Scoped Agent API Key (Show-Once Plaintext)',
          security: [{ BearerAuth: [] }],
          responses: { '201': { description: 'API key minted with cck_live_ prefix token' }, '400': { description: 'Invalid scopes' } },
        },
      },
      '/api/v1/projects/{projId}/keys/{keyId}/rotate': {
        post: { summary: 'Atomic API Key Rotation', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Old key revoked, new key returned once' } } },
      },
      '/api/v1/projects/{projId}/keys/{keyId}': {
        delete: { summary: 'Immediately Revoke API Key', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Key revoked' } } },
      },
      '/api/v1/agents': {
        get: { summary: 'List Registered Agents', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Array of tenant agents' } } },
        post: { summary: 'Register Agent & Provision Scoped Key', security: [{ BearerAuth: [] }], responses: { '201': { description: 'Agent registered in DISCONNECTED state' } } },
      },
      '/api/v1/agents/{id}/heartbeat': {
        post: {
          summary: 'Verify Authenticated Agent Heartbeat',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          responses: { '200': { description: 'Agent status transitioned to CONNECTED' }, '403': { description: 'Insufficient scope agent:heartbeat' } },
        },
      },
      '/api/v1/entities': {
        get: {
          summary: 'List Tenant Tracked Entities Aggregated from Facts, Evidence & Dependencies',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          responses: { '200': { description: 'Tenant entities list' } },
        },
      },
      '/api/v1/facts': {
        get: { summary: 'List Grounded World Facts', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Tenant facts' } } },
        post: { summary: 'Record Grounded Fact & Mint Evidence Hash', security: [{ BearerAuth: [] }], responses: { '201': { description: 'Fact recorded' } } },
      },
      '/api/v1/webhooks/ingest': {
        post: {
          summary: 'Ingest Real-World Change Webhook (Authenticated or Strict HMAC)',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }, { WebhookHmac: [] }],
          responses: { '200': { description: 'Webhook ingested into Change Radar' }, '401': { description: 'Missing/invalid signature or expired timestamp' }, '503': { description: 'CCK_WEBHOOK_SECRET not configured in production' } },
        },
      },
      '/api/v1/actions/evaluate': {
        post: {
          summary: 'Zero-Bypass Action Gate Evaluation',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          requestBody: { required: true, content: { 'application/json': { schema: { $ref: '#/components/schemas/ActionEvaluateRequest' } } } },
          responses: {
            '200': { description: 'Authoritative decision verdict & receipt', content: { 'application/json': { schema: { $ref: '#/components/schemas/ActionEvaluateResponse' } } } },
            '403': { description: 'Revoked key, cross-tenant violation, or missing gate:evaluate scope' },
          },
        },
      },
      '/api/v1/approvals': {
        get: { summary: 'List Pending & Resolved Approvals', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Tenant approvals' } } },
      },
      '/api/v1/approvals/{id}/resolve': {
        post: { summary: 'Approve or Reject Pending Action', security: [{ BearerAuth: [] }], responses: { '200': { description: 'Approval resolved' } } },
      },
      '/api/v1/receipts': {
        get: {
          summary: 'List Paginated & Always-Redacted Decision Receipts (limit, offset, X-Total-Count)',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          parameters: [
            { name: 'limit', in: 'query', schema: { type: 'integer', default: 50, minimum: 1, maximum: 200 } },
            { name: 'offset', in: 'query', schema: { type: 'integer', default: 0, minimum: 0 } },
          ],
          responses: { '200': { description: 'Always-redacted decision receipts array' } },
        },
      },
      '/api/v1/receipts/{id}/share': {
        post: {
          summary: 'Mint / Retrieve Explicit Share Verification Link for Authorized Owner',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          responses: { '200': { description: 'Returns shareable_token and share_path for owner' }, '403': { description: 'Forbidden' } },
        },
      },
      '/api/v1/audits': {
        get: {
          summary: 'List Paginated SHA-256 Audit Ledger Entries (limit, offset, X-Total-Count)',
          security: [{ BearerAuth: [] }],
          responses: { '200': { description: 'Tenant audit entries' } },
        },
      },
      '/api/v1/security/events': {
        get: {
          summary: 'Sanitized Security Telemetry Events (Supervisor Only)',
          security: [{ BearerAuth: [] }],
          responses: { '200': { description: 'Sanitized security events list' } },
        },
      },
      '/api/v1/security/alerts': {
        get: {
          summary: 'Active Security Anomaly Alerts (Supervisor Only)',
          security: [{ BearerAuth: [] }],
          responses: { '200': { description: 'Elevated security alerts summary' } },
        },
      },
      '/mcp': {
        post: {
          summary: 'Streamable HTTP MCP JSON-RPC 2.0 Endpoint (initialize, tools/list, tools/call)',
          security: [{ BearerAuth: [] }, { ApiKeyHeader: [] }],
          responses: { '200': { description: 'JSON-RPC 2.0 response with Mcp-Session-Id header' }, '401': { description: 'Unauthorized' } },
        },
      },
    },
  };
}

export function renderApiDocsHtml(baseUrl: string): string {
  const spec = buildOpenApiSpec(baseUrl);
  const paths = Object.entries(spec.paths);
  const rows = paths
    .map(([routePath, ops]) =>
      Object.entries(ops as Record<string, { summary?: string; security?: unknown[] }>)
        .map(
          ([method, meta]) =>
            `<tr><td><span class="method m-${method}">${method.toUpperCase()}</span></td><td><code>${routePath}</code></td><td>${meta.summary || ''}</td><td>${meta.security ? 'Auth / Scope Required' : 'Public'}</td></tr>`
        )
        .join('')
    )
    .join('\n');

  const mcpToolsRows = spec['x-cck-mcp'].tools
    .map(
      (t) =>
        `<tr><td><code>${t.name}</code></td><td><code>${t.required_scope}</code></td><td>${t.description}</td></tr>`
    )
    .join('\n');

  const errorRows = spec['x-cck-error-codes']
    .map((e) => `<tr><td><strong>${e.status}</strong></td><td><code>${e.code}</code></td><td>${e.meaning}</td></tr>`)
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CCK API Documentation & OpenAPI Reference</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #020617; color: #e2e8f0; margin: 0; padding: 2rem 1.25rem; line-height: 1.6; }
    .wrap { max-width: 1020px; margin: 0 auto; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 14px; padding: 1.5rem; margin-bottom: 1.5rem; }
    h1 { margin: 0 0 .35rem; font-size: 1.65rem; color: #f8fafc; }
    h2 { margin: 0 0 .85rem; font-size: 1.1rem; color: #38bdf8; }
    code { background: #1e293b; color: #67e8f9; padding: .15rem .4rem; border-radius: 5px; font-size: .85em; }
    pre { background: #020617; border: 1px solid #1e293b; padding: 1rem; border-radius: 10px; overflow-x: auto; font-size: .82rem; color: #cbd5e1; }
    table { width: 100%; border-collapse: collapse; font-size: .88rem; }
    th, td { border-bottom: 1px solid #1e293b; padding: .6rem .5rem; text-align: left; }
    th { color: #94a3b8; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }
    .method { display: inline-block; padding: .18rem .5rem; border-radius: 6px; font-size: .74rem; font-weight: 700; font-family: monospace; }
    .m-get { background: #064e3b; color: #6ee7b7; }
    .m-post { background: #1e3a8a; color: #93c5fd; }
    .m-delete { background: #7f1d1d; color: #fca5a5; }
    a { color: #38bdf8; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>CCK Control Plane — API &amp; MCP Documentation</h1>
      <p>Base URL: <code>${baseUrl}</code> &middot; Machine-Readable Spec: <a href="/api/v1/openapi.json"><code>GET /api/v1/openapi.json</code></a></p>
      <p>Authentication modes: <code>Authorization: Bearer cck_sess_...</code> (user session), <code>Authorization: Bearer cck_live_...</code> or <code>x-api-key: cck_live_...</code> (scoped agent API key), or signed <code>x-cck-signature</code> webhook HMAC.</p>
    </div>

    <div class="card">
      <h2>REST API Endpoints</h2>
      <table>
        <thead><tr><th>Method</th><th>Endpoint</th><th>Summary</th><th>Security</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>MCP Streamable HTTP (<code>POST /mcp</code>) &amp; Stdio Tools</h2>
      <table>
        <thead><tr><th>Tool Name</th><th>Required Scope</th><th>Description</th></tr></thead>
        <tbody>${mcpToolsRows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>HTTP Error Codes &amp; Rate Limits</h2>
      <p>Every response includes <code>X-Correlation-Id</code> for distributed tracing. Paginated endpoints include <code>X-Total-Count</code>.</p>
      <table>
        <thead><tr><th>HTTP Status</th><th>Error Code</th><th>Meaning</th></tr></thead>
        <tbody>${errorRows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>Quick cURL Example</h2>
      <pre>curl -sS -X POST "${baseUrl}/api/v1/actions/evaluate" \\
  -H "Authorization: Bearer cck_live_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"session_id":"sess-01","agent":{"agent_id":"agt-01","name":"Fulfillment"},"capability":"logistics.ship","target":"courier.fedex","command":"dispatch()"}'</pre>
    </div>
  </div>
</body>
</html>`;
}
