import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const tempDir = await mkdtemp(path.join(tmpdir(), 'cck-json-restart-'));
const signingSecret = 'synthetic-json-restart-signing-secret-2026';
const hmacSecret = 'synthetic-json-restart-hmac-secret-2026';

after(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

async function availablePort(): Promise<number> {
  const listener = createServer();
  await new Promise<void>((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const address = listener.address();
  assert.ok(address && typeof address !== 'string');
  await new Promise<void>((resolve, reject) => {
    listener.close((error) => (error ? reject(error) : resolve()));
  });
  return address.port;
}

async function startServer(dataFile: string) {
  const port = await availablePort();
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', path.join(process.cwd(), 'server.ts')],
    {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        NODE_ENV: 'development',
        PORT: String(port),
        CCK_DATA_FILE: dataFile,
        CCK_DISABLE_VITE: '1',
        CCK_SIGNING_SECRET: signingSecret,
        CCK_HMAC_SECRET: hmacSecret,
        CCK_WEBHOOK_SECRET: 'synthetic-json-restart-webhook-secret-2026',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  let logs = '';
  const capture = (chunk: Buffer) => {
    logs = `${logs}${chunk.toString()}`.slice(-8000);
  };
  child.stdout.on('data', capture);
  child.stderr.on('data', capture);
  const exited = once(child, 'exit');

  try {
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) throw new Error(`Synthetic server exited early:\n${logs}`);
      try {
        const health = await fetch(`http://127.0.0.1:${port}/health`);
        if (health.ok) break;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    const health = await fetch(`http://127.0.0.1:${port}/health`).catch(() => null);
    assert.ok(health?.ok, `Synthetic server did not become healthy:\n${logs}`);
  } catch (error) {
    child.kill('SIGTERM');
    await exited;
    throw error;
  }

  let stopped = false;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    stop: async () => {
      if (stopped) return;
      stopped = true;
      child.kill('SIGTERM');
      await exited;
    },
  };
}

async function requestJson(baseUrl: string, route: string, options: RequestInit = {}) {
  const response = await fetch(`${baseUrl}${route}`, options);
  const body = await response.json();
  assert.ok(
    response.ok,
    `${options.method || 'GET'} ${route} failed with HTTP ${response.status}: ${body.detail || body.error || 'unknown error'}`
  );
  return body;
}

test('JSON persistence survives process restart and detects tampering in a copy', { timeout: 60_000 }, async () => {
  const stateFile = path.join(tempDir, 'state.json');
  const username = `restart_${Date.now()}`;
  const password = 'SyntheticRestartPass!2026';
  const entityId = `order:restart_${Date.now()}`;
  let server = await startServer(stateFile);

  try {
    const registration = await requestJson(server.baseUrl, '/api/v1/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email: `${username}@example.com`, password, display_name: 'Synthetic Restart User' }),
    });
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${registration.token}`,
    };
    const projectId = registration.starter_project.project_id;

    const agent = await requestJson(server.baseUrl, '/api/v1/agents', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Synthetic Restart Agent',
        framework: 'local-test',
        target_capability: 'orders.fulfill',
        target_resource: 'synthetic.orders',
        guardrail_mode: 'ENFORCE_AND_BLOCK',
        freshness_ttl_seconds: 300,
      }),
    });
    const apiKey = agent.credentials.api_key as string;
    assert.ok(apiKey.startsWith('cck_live_'));

    await requestJson(server.baseUrl, '/api/v1/facts', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        entity_id: entityId,
        field_name: 'status',
        value: 'paid',
        source: 'synthetic_restart_test',
        force_override: true,
      }),
    });
    const blockedAction = await requestJson(server.baseUrl, '/api/v1/actions/evaluate', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        capability: 'bash.execute',
        target: 'server.root',
        command: 'rm -rf / --no-preserve-root',
        severity: 'DESTRUCTIVE',
      }),
    });
    assert.equal(blockedAction.decision, 'BLOCK');

    await server.stop();
    server = await startServer(stateFile);

    const login = await requestJson(server.baseUrl, '/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const restoredHeaders = { Authorization: `Bearer ${login.token}` };
    const projects = await requestJson(server.baseUrl, '/api/v1/projects', { headers: restoredHeaders });
    assert.ok(projects.some((project: { project_id: string }) => project.project_id === projectId));
    const facts = await requestJson(server.baseUrl, '/api/v1/facts', { headers: restoredHeaders });
    assert.ok(facts.some((fact: { entity_id: string; value: string }) => fact.entity_id === entityId && fact.value === 'paid'));

    const heartbeat = await requestJson(server.baseUrl, `/api/v1/agents/${encodeURIComponent(agent.agent_id)}/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(heartbeat.status, 'CONNECTED');
    const chain = await requestJson(server.baseUrl, '/api/v1/audits/verify-chain', { headers: restoredHeaders });
    assert.equal(chain.verified, true);
    assert.ok(chain.total_records > 0);

    await server.stop();
    const copiedState = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.ok(copiedState.auditLedger.length > 0);
    copiedState.auditLedger[0].action_hash = 'synthetic-tampered-hash';
    const tamperedCopy = path.join(tempDir, 'tampered-copy.json');
    await writeFile(tamperedCopy, JSON.stringify(copiedState), 'utf8');
    server = await startServer(tamperedCopy);

    const tamperLogin = await requestJson(server.baseUrl, '/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    const tamperCheck = await requestJson(server.baseUrl, '/api/v1/audits/verify-chain', {
      headers: { Authorization: `Bearer ${tamperLogin.token}` },
    });
    assert.equal(tamperCheck.verified, false);
    assert.equal(tamperCheck.tamper_detected, true);
  } finally {
    await server.stop();
  }
});
