import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright';

const sections = [
  'Platform Overview',
  'Connect Your Agent',
  'Plans & Billing',
  'Fact Freshness & Change Radar',
  'Tool Drift & MCP Gateway',
  'Secure Runtime & Data Guard',
  'Trust Registry & Open SDK',
  'Pre-Flight Simulator',
  'Kill Switch & Breakers',
  'Policy Studio & CI Gate',
  'Proof Verifier & Passport',
  'Multi-Hop Delegations',
  'Runtime Budget Guard',
  'MCP Server Governance',
  'Capability Proofs',
  'Action Contracts (EFFECT)',
  'Evidence & Conflicts (CASCADE)',
  'Delegated Mandates & Invariants',
  'Skill Trust & Integrity',
  'Skill Impact Evaluations',
  'Incidents & Replay Packs',
  'Connected AI Agents',
  'CCK Failure Lab (Demo)',
  'Decision Receipts',
  'Public Benchmark',
  'Action Gate Console',
  'Facts & Evidence Registry',
  'Dependency Graph',
  'Human Approval Queue',
  'Cryptographic Audit Ledger',
  'Integrations & MCP Hub',
  'Workspaces & Projects',
  'API Keys & Credentials',
  'Causal Continuity & Value',
  'Scenarios Testing Lab',
  'Diagnostics & System Health',
];

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function getAvailablePort(): Promise<number> {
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

async function startSyntheticServer() {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-browser-'));
  const port = await getAvailablePort();
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', join(process.cwd(), 'server.ts')],
    {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(port),
        CCK_DATA_FILE: join(dataDir, 'state.json'),
        CCK_DISABLE_VITE: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  let serverOutput = '';
  const captureOutput = (chunk: Buffer) => {
    serverOutput = `${serverOutput}${chunk.toString()}`.slice(-8000);
  };
  child.stdout.on('data', captureOutput);
  child.stderr.on('data', captureOutput);
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`Synthetic CCK server exited early:\n${serverOutput}`);
      }
      try {
        const response = await fetch(`${baseUrl}/health`);
        if (response.ok) break;
      } catch {
        await pause(200);
      }
    }
    const health = await fetch(`${baseUrl}/health`).catch(() => null);
    assert.ok(health?.ok, `Synthetic CCK server did not become healthy:\n${serverOutput}`);
  } catch (error) {
    child.kill('SIGTERM');
    await Promise.race([exit, pause(5_000)]);
    await rm(dataDir, { recursive: true, force: true });
    throw error;
  }

  return {
    baseUrl,
    diagnostics: () => serverOutput,
    exitStatus: () => ({ code: child.exitCode, signal: child.signalCode }),
    stop: async () => {
      child.kill('SIGTERM');
      const stopped = await Promise.race([exit.then(() => true), pause(5_000).then(() => false)]);
      if (!stopped) {
        child.kill('SIGKILL');
        await exit;
      }
      await rm(dataDir, { recursive: true, force: true });
    },
  };
}

test('real browser: anonymous session, restored sandbox, and all navigation sections at desktop/mobile', { timeout: 120_000 }, async (t) => {
  const server = await startSyntheticServer();
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedResponses: string[] = [];
  const failedRequests: string[] = [];
  const failedExternalRequests: string[] = [];
  const blockedExternalOrigins = new Set<string>();

  try {
    const fallbackExecutable = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';
    const defaultExecutable = chromium.executablePath();
    const executablePath =
      process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
      (existsSync(defaultExecutable)
        ? defaultExecutable
        : existsSync(fallbackExecutable)
        ? fallbackExecutable
        : undefined);
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const page = await browser.newPage({ viewport: { width: 360, height: 800 } });
    await page.route('**/*', (route) => {
      if (new URL(route.request().url()).origin !== base.origin) {
        blockedExternalOrigins.add(new URL(route.request().url()).origin);
        return route.abort();
      }
      return route.continue();
    });
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.on('response', (response) => {
      if (response.status() >= 400 && new URL(response.url()).origin === base.origin) {
        failedResponses.push(`${response.status()} ${new URL(response.url()).pathname}`);
      }
    });
    page.on('requestfailed', (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin === base.origin) {
        failedRequests.push(
          `${request.method()} ${requestUrl.pathname}: ${request.failure()?.errorText || 'unknown'}`
        );
      } else {
        failedExternalRequests.push(
          `${requestUrl.origin}: ${request.failure()?.errorText || 'unknown'}`
        );
      }
    });

    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
    const anonymousSessionResponse = await page.request.get(`${server.baseUrl}/api/v1/auth/session`);
    const anonymousSession = await anonymousSessionResponse.json();
    const privateAuthResponse = await page.request.get(`${server.baseUrl}/api/v1/auth/me`);
    assert.equal(anonymousSessionResponse.status(), 200);
    assert.equal(anonymousSession.authenticated, false);
    assert.equal(privateAuthResponse.status(), 401);

    // Verify Google sign-in is completely removed and email-only + Show Password + Forgot Password work
    await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);
    const emailInput = page.locator('input[type="email"]');
    await emailInput.waitFor();
    assert.equal(await emailInput.count(), 1);

    const passwordInput = page.locator('input[autocomplete="current-password"]');
    await passwordInput.fill('SecretTest123!');
    assert.equal(await passwordInput.getAttribute('type'), 'password');
    await page.getByRole('button', { name: 'Show password' }).click();
    assert.equal(await passwordInput.getAttribute('type'), 'text');
    await page.getByRole('button', { name: 'Hide password' }).click();
    assert.equal(await passwordInput.getAttribute('type'), 'password');

    await page.getByRole('button', { name: 'Forgot password?' }).click();
    await page.getByRole('heading', { name: 'Reset Your Password' }).waitFor();
    await page.locator('input[type="email"]').fill('reset-check@example.com');
    await page.getByRole('button', { name: 'Send Reset Instructions' }).click();
    await page.getByText(/Recovery request recorded|password reset instructions/i).waitFor();
    await page.getByRole('button', { name: 'Back to Sign In' }).click();
    await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();

    await page.getByRole('button', { name: 'Launch Isolated Sandbox' }).click();
    await page.getByText('Isolated Sandbox Mode', { exact: false }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);

    await page.getByRole('button', { name: /Account \(/ }).click();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);
    await page.getByRole('button', { name: 'Switch to Persistent Email Account' }).waitFor();
    await page.getByRole('textbox', { name: 'Display name' }).fill('Browser Sandbox Profile');
    await page.getByRole('textbox', { name: 'Email' }).fill('browser-profile@example.com');
    await page.getByRole('button', { name: 'Save Profile' }).click();
    await page.getByText('Browser Sandbox Profile', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Close modal' }).click();

    const nav = page.locator('aside nav').first();
    assert.equal(await nav.locator('button').count(), sections.length);

    const menuToggle = page.getByRole('button', { name: 'Toggle menu' });
    await menuToggle.focus();
    await page.keyboard.press('Enter');
    await nav.getByRole('button', { name: sections[0], exact: false }).waitFor();
    await nav.getByRole('button', { name: sections[0], exact: false }).click();
    assert.equal(await page.locator('aside').isVisible(), false);

    const checkMobileLayout = async (section: string) => {
      const { clientWidth, scrollWidth } = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(clientWidth, 360);
      assert.equal(
        scrollWidth,
        clientWidth,
        `${section}: mobile page must not overflow horizontally (scroll width ${scrollWidth}).`
      );
    };

    for (const section of sections) {
      await page.getByRole('button', { name: 'Toggle menu' }).click();
      await nav.getByRole('button', { name: section, exact: false }).click();
      await page.waitForTimeout(250);
      assert.equal(await page.locator('aside').isVisible(), false, `${section}: mobile menu should close after navigation`);
      await checkMobileLayout(section);
    }

    try {
      await page.reload({ waitUntil: 'domcontentloaded' });
    } catch (error) {
      const health = await fetch(`${server.baseUrl}/health`)
        .then((response) => `HTTP ${response.status}`)
        .catch((healthError: unknown) => `unavailable (${String(healthError)})`);
      throw new Error(
        `Browser reload failed; health=${health}; child=${JSON.stringify(server.exitStatus())}; logs:\n${server.diagnostics()}\n${String(error)}`
      );
    }
    await page.getByText('Isolated Sandbox Mode', { exact: false }).waitFor();
    const restoredSession = await page.evaluate(async () => {
      const response = await fetch('/api/v1/auth/session', { credentials: 'include' });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(restoredSession.status, 200);
    assert.equal(restoredSession.body.authenticated, true);

    await page.setViewportSize({ width: 1440, height: 900 });
    assert.equal(await nav.locator('button').count(), sections.length);
    for (const section of sections) {
      await nav.getByRole('button', { name: section, exact: false }).click();
      await page.waitForTimeout(120);
      const { clientWidth, scrollWidth } = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(clientWidth, 1440);
      assert.equal(scrollWidth, clientWidth, `${section}: desktop page must not overflow horizontally.`);
    }

    assert.deepEqual(failedResponses, []);
    assert.deepEqual(failedRequests, []);
    assert.deepEqual(pageErrors, []);
    const unexpectedConsoleErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource: net::ERR_')
    );
    assert.deepEqual(unexpectedConsoleErrors, []);
    t.diagnostic(
      `Blocked non-loopback browser requests to ${[...blockedExternalOrigins].join(', ') || '(none)'}; ${failedExternalRequests.length} external requests were intentionally aborted, and all same-origin requests succeeded.`
    );
  } finally {
    await browser?.close();
    await server.stop();
  }
});
