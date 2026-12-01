/**
 * CLI Trigger for Real Gemini AI Agent Validation Suite
 *
 * Calls the running CCK control plane's supervisor-only /api/v1/agent-validation/run
 * endpoint and saves the actual response (whether PASSED, FAILED, or 503 BLOCKED due to
 * missing GEMINI_API_KEY) without ever fabricating LLM responses.
 */

import fs from 'fs';
import crypto from 'crypto';

const BASE_URL = (process.env.CCK_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const OUT_FILE = process.env.CCK_VALIDATION_OUT || '/tmp/cck_gemini_validation_result.json';

async function main() {
  const infoRes = await fetch(`${BASE_URL}/api/v1/info`);
  const info = (await infoRes.json().catch(() => ({}))) as Record<string, unknown>;

  const suffix = crypto.randomUUID().slice(0, 8);
  const regRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: `ai_val_${suffix}`,
      password: `AiValPass!${suffix}`,
      displayName: 'AI Agent Validator',
    }),
  });
  const regData = (await regRes.json()) as { token: string };

  const valRes = await fetch(`${BASE_URL}/api/v1/agent-validation/run`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regData.token}`,
    },
    body: JSON.stringify({}),
  });
  const valBody = (await valRes.json().catch(() => ({}))) as Record<string, unknown>;

  const output = {
    checked_at: new Date().toISOString(),
    base_url: BASE_URL,
    http_status: valRes.status,
    server_readiness: (info.readiness as Record<string, unknown>) || null,
    result: valBody,
  };

  fs.writeFileSync(OUT_FILE, JSON.stringify(output, null, 2), 'utf-8');
  console.log(JSON.stringify(output, null, 2));
}

main().catch((err) => {
  console.error('[AI Agent Validation Runner Error]', err);
  process.exit(1);
});
