import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { promisify } from 'node:util';
import { Webhook } from 'standardwebhooks';
import {
  buildPgPoolConfig,
  connectWithRetry,
  createPGliteExecutor,
  detectSupabaseConnectionMode,
  redactPostgresUrl,
  resolveStorageConfiguration,
} from '../../src/storage/postgres_driver.ts';
import { PostgresStorageStore } from '../../src/storage/postgres_store.ts';
import {
  decryptBackupPayload,
  encryptBackupPayload,
  importBackupToPostgres,
} from '../../src/storage/backup_and_migration.ts';
import type { ProductionBackupManifest, SqlClient, SqlExecutor } from '../../src/storage/types.ts';

const execFileAsync = promisify(execFile);

function signWhopWebhook(secret: string, msgId: string, timestampDate: Date, rawBody: string) {
  const b64Key = Buffer.from(secret, 'utf8').toString('base64');
  const signer = new Webhook(b64Key);
  const sig = signer.sign(msgId, timestampDate, rawBody);
  return {
    'webhook-id': msgId,
    'webhook-timestamp': String(Math.floor(timestampDate.getTime() / 1000)),
    'webhook-signature': sig,
  };
}

interface SpawnedCckInstance {
  baseUrl: string;
  stop: () => Promise<void>;
}

async function spawnPostgresBackedCckInstance(opts: {
  pgliteDir: string;
  whopWebhookSecret: string;
  cckSigningSecret: string;
}): Promise<SpawnedCckInstance> {
  const harnessCode = `
    import { startServer, flushPersistence, closePersistence } from './server.ts';
    try {
      console.log('CCK_TEST_STARTING');
      const srv = await startServer(0);
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      console.log('CCK_TEST_READY:' + port);
      const shutdown = async () => {
        await flushPersistence();
        await new Promise((r) => srv.close(() => r()));
        await closePersistence();
        process.exit(0);
      };
      process.on('SIGTERM', shutdown);
      process.on('SIGINT', shutdown);
    } catch (error) {
      console.error('CCK_TEST_START_ERROR', error);
      process.exitCode = 1;
    }
  `;

  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', harnessCode],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        CCK_NO_AUTOSTART: '1',
        CCK_DISABLE_VITE: '1',
        CCK_EMBEDDED_PGLITE_DIR: opts.pgliteDir,
        CCK_DATA_FILE: path.join(os.tmpdir(), `cck_unused_${Date.now()}.json`),
        WHOP_WEBHOOK_SECRET: opts.whopWebhookSecret,
        CCK_WEBHOOK_SECRET: opts.whopWebhookSecret,
        CCK_HMAC_SECRET: 'cck_test_hmac_postgres_restart_2026',
        WHOP_SANDBOX: 'true',
        CCK_SIGNING_SECRET: opts.cckSigningSecret,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  const port = await new Promise<number>((resolve, reject) => {
    let logs = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timed out waiting for CCK PostgreSQL child server. Logs:\n${logs}`));
    }, 60000);

    child.stdout?.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      logs += text;
      const m = text.match(/CCK_TEST_READY:(\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    child.stderr?.on('data', (chunk) => {
      logs += chunk.toString('utf8');
    });
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      reject(new Error(`Child server exited early with code ${code} (signal ${signal}). Logs:\n${logs}`));
    });
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    baseUrl,
    stop: async () => {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 10000);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        child.kill('SIGTERM');
      });
    },
  };
}

describe('CCK Canonical Supabase PostgreSQL Storage Migration Suite', () => {
  const tempDirs: string[] = [];

  const makeTempDir = (prefix: string) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  };

  after(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  test('1. Fail-closed production config, Supabase pooler mode detection, and DSN credential redaction', () => {
    // Production without SUPABASE_DB_URL MUST fail closed
    assert.throws(
      () => resolveStorageConfiguration({ NODE_ENV: 'production' }),
      /FAIL_CLOSED_STORAGE_CONFIG/
    );
    assert.throws(
      () => resolveStorageConfiguration({ K_SERVICE: 'cck-cloud-run' }),
      /FAIL_CLOSED_STORAGE_CONFIG/
    );
    // Asking for json rollback without explicit CCK_ALLOW_JSON_ROLLBACK=true STILL fails closed
    assert.throws(
      () => resolveStorageConfiguration({ NODE_ENV: 'production', CCK_STORAGE_MODE: 'json' }),
      /FAIL_CLOSED_STORAGE_CONFIG/
    );
    // Explicit controlled rollback works only when BOTH flags are set
    const rollbackCfg = resolveStorageConfiguration({
      NODE_ENV: 'production',
      CCK_STORAGE_MODE: 'json',
      CCK_ALLOW_JSON_ROLLBACK: 'true',
    });
    assert.equal(rollbackCfg.mode, 'json');
    assert.equal(rollbackCfg.allowJsonRollback, true);

    // HTTP(S) Project URL in SUPABASE_DB_URL fails closed in production & explicit postgres mode
    assert.throws(
      () =>
        resolveStorageConfiguration({
          NODE_ENV: 'production',
          SUPABASE_DB_URL: 'https://example.supabase.co/',
        }),
      /INVALID_SUPABASE_DB_URL/
    );
    assert.throws(
      () =>
        resolveStorageConfiguration({
          NODE_ENV: 'development',
          CCK_STORAGE_MODE: 'postgres',
          SUPABASE_DB_URL: 'https://example.supabase.co/',
        }),
      /INVALID_SUPABASE_DB_URL/
    );
    const devHttpCfg = resolveStorageConfiguration({
      NODE_ENV: 'development',
      SUPABASE_DB_URL: 'https://example.supabase.co/',
    });
    assert.equal(devHttpCfg.mode, 'json');
    assert.equal(devHttpCfg.supabaseDbUrlConfigured, false);

    // Supabase pooler vs direct detection + secret redaction
    const supavisorTxn =
      'postgresql://postgres.projref:super_secret_pw@aws-0-eu-west-2.pooler.supabase.com:6543/postgres';
    const supavisorSess =
      'postgresql://postgres.projref:super_secret_pw@aws-0-eu-west-2.pooler.supabase.com:5432/postgres';
    assert.equal(detectSupabaseConnectionMode(supavisorTxn), 'supavisor_transaction');
    assert.equal(detectSupabaseConnectionMode(supavisorSess), 'supavisor_session_or_direct');
    const redacted = redactPostgresUrl(supavisorTxn);
    assert.equal(redacted.includes('super_secret_pw'), false);
    assert.ok(redacted.includes('***REDACTED***'));
  });

  test('1a. Required PostgreSQL TLS and certificate verification cannot be disabled by the DSN', () => {
    for (const dsn of [
      'postgresql://cck:synthetic@db.local/cck?sslmode=disable',
      'postgresql://cck:synthetic@db.local/cck?ssl=false',
    ]) {
      assert.throws(
        () => buildPgPoolConfig(dsn, { sslRequired: true }),
        /POSTGRES_TLS_REQUIRED/
      );
    }

    assert.throws(
      () =>
        buildPgPoolConfig('postgresql://cck:synthetic@db.local/cck?sslmode=no-verify', {
          sslRequired: true,
        }),
      /POSTGRES_TLS_VERIFICATION_REQUIRED/
    );
    assert.throws(
      () =>
        buildPgPoolConfig('postgresql://cck:synthetic@db.local/cck', {
          sslRequired: true,
          sslRejectUnauthorized: false,
        }),
      /POSTGRES_TLS_VERIFICATION_REQUIRED/
    );

    const localPlaintext = buildPgPoolConfig(
      'postgresql://cck:synthetic@localhost/cck?sslmode=disable',
      { sslRequired: false }
    );
    assert.equal(localPlaintext.ssl, false);

    assert.throws(
      () =>
        resolveStorageConfiguration({
          NODE_ENV: 'production',
          CCK_STORAGE_MODE: 'postgres',
          SUPABASE_DB_URL: 'postgresql://cck:synthetic@db.local/cck',
          SUPABASE_DB_SSL_REJECT_UNAUTHORIZED: 'false',
        }),
      /cannot disable TLS certificate verification/
    );
  });

  test('1b. Production startup rejects missing or placeholder CCK secrets without echoing values', async () => {
    const startupCheck = `
      process.env.CCK_NO_AUTOSTART = '1';
      const { startServer } = await import('./server.ts');
      try {
        await startServer(0);
        process.exitCode = 2;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (message.startsWith('PRODUCTION_SECRET_CONFIG:')) {
          console.log(message);
        } else {
          console.error('UNEXPECTED_STARTUP_ERROR');
          process.exitCode = 3;
        }
      }
    `;
    const validSigning = 'synthetic-signing-secret-for-production-test-0001';
    const validHmac = 'synthetic-hmac-secret-for-production-test-0002';
    const cases = [
      {
        secrets: { signing: '', hmac: '', webhook: '' },
        expected: ['CCK_SIGNING_SECRET', 'CCK_WEBHOOK_SECRET'],
      },
      {
        secrets: { signing: validSigning, hmac: validHmac, webhook: '' },
        expected: ['CCK_WEBHOOK_SECRET'],
      },
      {
        secrets: { signing: 'MY_CCK_SIGNING_SECRET', hmac: validHmac, webhook: validSigning },
        expected: ['CCK_SIGNING_SECRET'],
      },
      {
        secrets: { signing: validSigning, hmac: 'MY_CCK_HMAC_SECRET', webhook: validSigning },
        expected: ['CCK_HMAC_SECRET'],
      },
    ];

    for (const { secrets, expected } of cases) {
      const { stdout, stderr } = await execFileAsync(
        process.execPath,
        ['--import', 'tsx', '--input-type=module', '-e', startupCheck],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            NODE_ENV: 'production',
            CCK_NO_AUTOSTART: '1',
            CCK_DISABLE_VITE: '1',
            CCK_STORAGE_MODE: 'json',
            CCK_ALLOW_JSON_ROLLBACK: 'true',
            CCK_DATA_FILE: path.join(os.tmpdir(), `cck-production-secret-${Date.now()}.json`),
            CCK_SIGNING_SECRET: secrets.signing,
            CCK_HMAC_SECRET: secrets.hmac,
            CCK_WEBHOOK_SECRET: secrets.webhook,
          },
          timeout: 15000,
        }
      );
      assert.match(stdout, /PRODUCTION_SECRET_CONFIG/);
      assert.doesNotMatch(stderr, /UNEXPECTED_STARTUP_ERROR/);
      for (const name of expected) assert.ok(stdout.includes(name));
      assert.ok(!stdout.includes(validSigning));
      assert.ok(!stdout.includes(validHmac));
    }

    // Production startup succeeds when CCK_HMAC_SECRET is omitted (derived cleanly from CCK_SIGNING_SECRET)
    const derivedCheck = `
      process.env.CCK_NO_AUTOSTART = '1';
      const { startServer, closePersistence } = await import('./server.ts');
      const srv = await startServer(0);
      await new Promise((r) => srv.close(() => r()));
      await closePersistence();
      console.log('DERIVED_HMAC_STARTUP_OK');
    `;
    const { stdout: okOut } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', '--input-type=module', '-e', derivedCheck],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          NODE_ENV: 'production',
          CCK_NO_AUTOSTART: '1',
          CCK_DISABLE_VITE: '1',
          CCK_STORAGE_MODE: 'json',
          CCK_ALLOW_JSON_ROLLBACK: 'true',
          CCK_DATA_FILE: path.join(os.tmpdir(), `cck-production-derived-hmac-${Date.now()}.json`),
          CCK_SIGNING_SECRET: validSigning,
          CCK_HMAC_SECRET: '',
          CCK_WEBHOOK_SECRET: validSigning,
        },
        timeout: 15000,
      }
    );
    assert.match(okOut, /DERIVED_HMAC_STARTUP_OK/);
  });

  test('1c. Supabase Auth config uses NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY, SUPABASE_URL, and SUPABASE_SECRET_KEY safely', async () => {
    const checkScript = `
      process.env.CCK_NO_AUTOSTART = '1';
      const { getSupabaseAuthConfig } = await import('./server.ts');
      const primary = getSupabaseAuthConfig({
        SUPABASE_URL: 'https://demo.supabase.co/',
        NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_demo_key',
        SUPABASE_SECRET_KEY: 'sb_secret_demo_key',
      });
      const secretLeakGuard = getSupabaseAuthConfig({
        SUPABASE_URL: 'https://demo.supabase.co',
        NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: 'sb_secret_accidental',
        SUPABASE_SECRET_KEY: 'sb_secret_demo_key',
      });
      console.log('SUPABASE_CFG_JSON:' + JSON.stringify({ primary, secretLeakGuard }));
    `;
    const { stdout } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', '--input-type=module', '-e', checkScript],
      {
        cwd: process.cwd(),
        env: { ...process.env, CCK_NO_AUTOSTART: '1' },
        timeout: 15000,
      }
    );
    const jsonLine = stdout.split(/\r?\n/).find((line) => line.startsWith('SUPABASE_CFG_JSON:'));
    assert.ok(jsonLine, `Missing SUPABASE_CFG_JSON marker in output:\n${stdout}`);
    const parsed = JSON.parse(jsonLine.slice('SUPABASE_CFG_JSON:'.length));
    assert.equal(parsed.primary.configured, true);
    assert.equal(parsed.primary.url, 'https://demo.supabase.co');
    assert.equal(parsed.primary.publishableKey, 'sb_publishable_demo_key');
    assert.equal(parsed.primary.serverKey, 'sb_secret_demo_key');
    assert.equal(parsed.secretLeakGuard.publishableKey, '');
  });

  test('2. Schema migrations (001, 002, 003 & 004) are idempotent and detect checksum tampering', async () => {
    const exec = await createPGliteExecutor();
    try {
      const store = new PostgresStorageStore(exec);
      const firstRun = await store.runMigrations();
      assert.equal(firstRun.length, 4);
      assert.equal(firstRun[0].version, 1);
      assert.equal(firstRun[1].version, 2);
      assert.equal(firstRun[2].version, 3);
      assert.equal(firstRun[3].version, 4);
      assert.equal(await store.getCurrentSchemaVersion(), 4);

      // Re-running migrations is cleanly idempotent
      const secondRun = await store.runMigrations();
      assert.equal(secondRun.length, 4);

      // Tampering checksum must fail closed
      await exec.query("UPDATE cck_schema_migrations SET checksum = 'tampered' WHERE version = 1");
      await assert.rejects(() => store.runMigrations(), /MIGRATION_CHECKSUM_MISMATCH/);
    } finally {
      await exec.close();
    }
  });

  test('2a. PostgreSQL startup fails closed when the runtime RLS role cannot be activated', async () => {
    const executorWithoutRuntimeRole: SqlExecutor = {
      kind: 'pg_pool',
      isTransactionPooler: false,
      async query<T = Record<string, unknown>>() {
        return { rows: [] as T[], rowCount: 0 };
      },
      async exec(sql: string) {
        if (sql.trim() === 'SET LOCAL ROLE cck_app_runtime') {
          throw new Error('simulated runtime role permission denial');
        }
      },
      async transaction<T>(fn: (tx: SqlClient) => Promise<T>) {
        const tx: SqlClient = {
          query: this.query.bind(this),
          exec: this.exec.bind(this),
        };
        return fn(tx);
      },
      async ping() {
        return true;
      },
      async close() {},
    };

    const store = new PostgresStorageStore(executorWithoutRuntimeRole);
    await assert.rejects(
      () => store.runMigrations(),
      /RLS_RUNTIME_ROLE_REQUIRED: PostgreSQL startup is blocked/
    );
  });

  test('3. PostgreSQL Row-Level Security (RLS) isolates tenants and blocks cross-tenant reads & mutations under cck_app_runtime', async () => {
    const exec = await createPGliteExecutor();
    try {
      const store = new PostgresStorageStore(exec);
      await store.runMigrations();

      await store.importDatabaseSnapshot(
        {
          projects: [
            {
              project_id: 'proj-rls-a',
              name: 'Tenant A Project',
              tenant_id: 'tenant_rls_a',
              description: 'Isolated A',
              connectors: ['stripe'],
              rate_limit_per_minute: 500,
              active_agents: 1,
              created_at: new Date().toISOString(),
            },
            {
              project_id: 'proj-rls-b',
              name: 'Tenant B Project',
              tenant_id: 'tenant_rls_b',
              description: 'Isolated B',
              connectors: ['fedex'],
              rate_limit_per_minute: 500,
              active_agents: 1,
              created_at: new Date().toISOString(),
            },
          ],
          facts: [
            {
              entity_id: 'order:a-1',
              field_name: 'status',
              value: 'paid',
              source: 'stripe',
              observed_at: new Date().toISOString(),
              version: 1,
              state: 'VALID',
              ttl_seconds: 300,
              field_fingerprint: 'fp-a-1',
              tenant_id: 'tenant_rls_a',
            },
            {
              entity_id: 'order:b-1',
              field_name: 'status',
              value: 'refunded',
              source: 'stripe',
              observed_at: new Date().toISOString(),
              version: 1,
              state: 'VALID',
              ttl_seconds: 300,
              field_fingerprint: 'fp-b-1',
              tenant_id: 'tenant_rls_b',
            },
          ],
          policies: [
            {
              rule_id: 'POL-GLOBAL-RLS',
              name: 'Global Baseline Guard',
              description: 'Baseline',
              capability_pattern: '*',
              target_pattern: '*',
              action_effect: 'ALLOW',
              risk_level: 'LOW',
              is_active: true,
              is_custom: false,
            },
            {
              rule_id: 'POL-TENANT-B-SECRET',
              tenant_id: 'tenant_rls_b',
              name: 'Tenant B Confidential Policy',
              description: 'Private B',
              capability_pattern: 'payments.*',
              target_pattern: '*',
              action_effect: 'BLOCK',
              risk_level: 'HIGH',
              is_active: true,
              is_custom: true,
            },
          ],
          subscriptions: [
            {
              subscription_id: 'sub-rls-b',
              tenant_id: 'tenant_rls_b',
              user_id: 'usr-b',
              plan_key: 'pro_monthly',
              plan_tier: 'pro',
              billing_cycle: 'monthly',
              status: 'active',
              last_event_timestamp_ms: 1000,
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            },
          ],
        },
        { markSeedInitialized: true }
      );

      // Tenant A query under least-privilege role sees ONLY Tenant A rows + global policies
      const aProjects = await store.listProjectsForTenantRls('tenant_rls_a');
      assert.equal(aProjects.length, 1);
      assert.equal(aProjects[0].project_id, 'proj-rls-a');

      const aFacts = await store.listFactsForTenantRls('tenant_rls_a');
      assert.equal(aFacts.length, 1);
      assert.equal(aFacts[0].entity_id, 'order:a-1');

      const aPolicies = await store.listPoliciesForTenantRls('tenant_rls_a');
      assert.equal(aPolicies.length, 1);
      assert.equal(aPolicies[0].rule_id, 'POL-GLOBAL-RLS');

      const aSub = await store.getSubscriptionForTenantRls('tenant_rls_a');
      assert.equal(aSub, null);

      // Verify cck_app_runtime role is active AND cross-tenant INSERT fails via RLS
      await store.withTenantRls('tenant_rls_a', async (tx) => {
        const who = await tx.query<{ current_user: string }>('SELECT current_user::text AS current_user');
        assert.equal(who.rows[0].current_user, 'cck_app_runtime');

        await assert.rejects(
          () =>
            tx.query(
              `INSERT INTO cck_projects (project_id, name, tenant_id) VALUES ('proj-hijack', 'Hijack', 'tenant_rls_b')`
            ),
          /row-level security policy|42501/
        );
      });

      // Cross-tenant DELETE affects 0 rows under cck_app_runtime
      await store.withTenantRls('tenant_rls_a', async (tx) => {
        const del = await tx.query("DELETE FROM cck_projects WHERE project_id = 'proj-rls-b'");
        assert.equal(del.rowCount, 0);
      });

      // Global policy cannot be mutated by tenant runtime
      await store.withTenantRls('tenant_rls_a', async (tx) => {
        await assert.rejects(
          () =>
            tx.query(
              `INSERT INTO cck_policies (rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, risk_level)
               VALUES ('POL-FAKE-GLOBAL', NULL, 'Fake', 'Fake', '*', '*', 'ALLOW', 'LOW')`
            ),
          /row-level security policy|42501/
        );
      });

      // With empty app.tenant_id under cck_app_runtime, zero tenant projects are visible
      await exec.transaction(async (tx) => {
        await tx.exec('SET LOCAL ROLE cck_app_runtime');
        await tx.query("SELECT set_config('app.tenant_id', '', true)");
        const res = await tx.query('SELECT * FROM cck_projects');
        assert.equal(res.rows.length, 0);
      });
    } finally {
      await exec.close();
    }
  });

  test('4. Append-only immutability triggers reject UPDATE and DELETE on audit, receipts, evidence, webhooks, and billing history', async () => {
    const exec = await createPGliteExecutor();
    try {
      const store = new PostgresStorageStore(exec);
      await store.runMigrations();

      const now = new Date().toISOString();
      await store.importDatabaseSnapshot(
        {
          auditLedger: [
            {
              audit_id: 'aud-imm-1',
              action_id: 'act-imm-1',
              agent_id: 'agt-imm',
              tenant_id: 'tenant_imm',
              action_hash: 'h1',
              previous_hash: '0'.repeat(64),
              verdict: { decision: 'BLOCK', risk_score: 0.9 },
              execution_status: 'BLOCKED',
              recorded_at: now,
              is_demo: false,
            },
          ],
          receipts: [
            {
              receipt_id: 'rcpt-imm-1',
              action_id: 'act-imm-1',
              tenant_id: 'tenant_imm',
              timestamp: now,
              status: 'BLOCK',
              action: { capability: 'db.drop', target: 'prod', command: 'DROP' },
              agent_id: 'agt-imm',
              entity_id: 'db:prod',
              relevant_facts: [],
              evidence: [],
              dependency: {},
              matched_policies: [],
              verdict: { decision: 'BLOCK', risk_score: 0.9, reasoning: 'Denied' },
              audit_ref: { audit_id: 'aud-imm-1', action_hash: 'h1', previous_hash: '0'.repeat(64) },
              redacted: false,
              shareable_token: 'tok-imm-1',
              is_demo: false,
            },
          ],
          evidenceList: [
            {
              evidence_id: 'ev-imm-1',
              tenant_id: 'tenant_imm',
              entity_id: 'order:1',
              field_name: 'status',
              raw_payload: { paid: true },
              source: 'stripe',
              observed_at: now,
              payload_hash: 'eh1',
            },
          ],
          processedWebhooks: [
            {
              dedup_key: 'whk:imm:1',
              webhook_id: 'whk_imm_1',
              event_id: 'evt_imm_1',
              event_type: 'payment.succeeded',
              tenant_id: 'tenant_imm',
              occurred_at_ms: Date.now(),
              processed_at: now,
              outcome: 'applied',
            },
          ],
          billingHistory: [
            {
              history_id: 'bill-imm-1',
              event_id: 'evt_imm_1',
              event_type: 'payment.succeeded',
              tenant_id: 'tenant_imm',
              plan_tier: 'pro',
              billing_cycle: 'monthly',
              currency: 'USD',
              status: 'succeeded',
              occurred_at: now,
              processed_at: now,
              summary: 'Paid',
            },
          ],
        },
        { markSeedInitialized: true }
      );

      for (const [table, where] of [
        ['cck_audit_ledger', "audit_id = 'aud-imm-1'"],
        ['cck_receipts', "receipt_id = 'rcpt-imm-1'"],
        ['cck_evidence', "evidence_id = 'ev-imm-1'"],
        ['cck_processed_webhooks', "dedup_key = 'whk:imm:1'"],
        ['cck_billing_history', "history_id = 'bill-imm-1'"],
      ]) {
        await assert.rejects(
          () => exec.query(`UPDATE ${table} SET ${table === 'cck_evidence' ? "source = 'tampered'" : table === 'cck_processed_webhooks' ? "outcome = 'tampered'" : table === 'cck_billing_history' ? "summary = 'tampered'" : table === 'cck_receipts' ? "status = 'ALLOW'" : "execution_status = 'TAMPERED'"} WHERE ${where}`),
          /CCK_IMMUTABLE_RECORD/
        );
        await assert.rejects(
          () => exec.query(`DELETE FROM ${table} WHERE ${where}`),
          /CCK_IMMUTABLE_RECORD/
        );
      }
    } finally {
      await exec.close();
    }
  });

  test('5. End-to-End OS Process Restart Persistence against real PostgreSQL (Auth, Projects, API Keys, MCP, Action Gate, Approvals, Audit Chain, Whop Billing)', async () => {
    const pgDir = makeTempDir('cck-pg-restart-');
    const whopSecret = 'whsec_test_postgres_restart_secret_12345';
    const signingSecret = 'cck_test_signing_secret_postgres_123';

    const username = `pg_user_${Date.now()}`;
    const password = 'StrongPassword#2026';
    let sessionToken = '';
    let tenantId = '';
    let projectId = '';
    let agentId = '';
    let apiKeyToken = '';
    let mcpReceiptId = '';
    let approvalId = '';
    let pendingActionId = '';
    const whopMsgId = `msg_pg_restart_${Date.now()}`;

    // -------- INSTANCE A --------
    const instA = await spawnPostgresBackedCckInstance({
      pgliteDir: pgDir,
      whopWebhookSecret: whopSecret,
      cckSigningSecret: signingSecret,
    });

    try {
      const regRes = await fetch(`${instA.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, display_name: 'Postgres Restart Lead' }),
      });
      assert.equal(regRes.status, 201);
      const regData = await regRes.json();
      sessionToken = regData.token;
      tenantId = regData.user.tenant_id;
      assert.ok(sessionToken && tenantId);

      const authHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
      };

      // Create Project, Agent, and live API key
      const projRes = await fetch(`${instA.baseUrl}/api/v1/projects`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ name: 'PG Persisted Project', description: 'Survives restart' }),
      });
      assert.equal(projRes.status, 201);
      projectId = (await projRes.json()).project_id;

      const agRes = await fetch(`${instA.baseUrl}/api/v1/agents`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          project_id: projectId,
          name: 'PgGuardianBot',
          framework: 'mcp',
          target_capability: 'orders.refund',
          target_resource: 'stripe.charges',
          guardrail_mode: 'ENFORCE_AND_BLOCK',
          freshness_ttl_seconds: 300,
        }),
      });
      assert.equal(agRes.status, 201);
      agentId = (await agRes.json()).agent_id;

      const keyRes = await fetch(`${instA.baseUrl}/api/v1/projects/${projectId}/keys`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ name: 'Restart Test Agent Key' }),
      });
      assert.equal(keyRes.status, 200);
      apiKeyToken = (await keyRes.json()).token;
      assert.ok(apiKeyToken.startsWith('cck_live_'));

      // Record Fact + Evidence + Custom Policy (REQUIRE_APPROVAL on wire.transfer)
      const factRes = await fetch(`${instA.baseUrl}/api/v1/facts`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          entity_id: 'order:pg-501',
          field_name: 'status',
          value: 'paid',
          source: 'stripe',
          ttl_seconds: 600,
          raw_evidence: { stripe_charge: 'ch_pg_501', verified: true },
        }),
      });
      assert.equal(factRes.status, 200);

      const evRes = await fetch(`${instA.baseUrl}/api/v1/evidence`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          entity_id: 'order:pg-501',
          field_name: 'status',
          source: 'stripe',
          raw_payload: { stripe_charge: 'ch_pg_501', paid: true },
        }),
      });
      assert.equal(evRes.status, 200);

      const polRes = await fetch(`${instA.baseUrl}/api/v1/policies`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: 'PG Approval Gate',
          description: 'Require approval for wire transfer',
          capability_pattern: 'treasury.wire',
          target_pattern: '*',
          action_effect: 'REQUIRE_APPROVAL',
          risk_level: 'HIGH',
        }),
      });
      assert.equal(polRes.status, 201);

      // Action Gate REQUIRE_APPROVAL + Approval Resolution
      const reqAppRes = await fetch(`${instA.baseUrl}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          agent_id: agentId,
          capability: 'treasury.wire',
          target: 'bank.fedwire',
          command: 'wire 250',
        }),
      });
      assert.equal(reqAppRes.status, 200);
      const reqAppJson = await reqAppRes.json();
      assert.equal(reqAppJson.decision, 'REQUIRE_APPROVAL');
      pendingActionId = reqAppJson.action_id;

      const appList = await (await fetch(`${instA.baseUrl}/api/v1/approvals`, { headers: authHeaders })).json();
      const pending = appList.find((a: { action_id: string }) => a.action_id === reqAppJson.action_id);
      assert.ok(pending);
      approvalId = pending.approval_id;

      const resolveRes = await fetch(`${instA.baseUrl}/api/v1/approvals/${approvalId}/resolve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ approved: true, reviewer: 'pg-supervisor' }),
      });
      assert.equal(resolveRes.status, 200);

      // MCP Streamable HTTP session using Agent API Key -> initialize -> tools/call
      const mcpInit = await fetch(`${instA.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-API-Key': apiKeyToken,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'pg-test', version: '1.0' } },
        }),
      });
      assert.equal(mcpInit.status, 200);
      const mcpSid = mcpInit.headers.get('mcp-session-id');
      assert.ok(mcpSid);

      const mcpCall = await fetch(`${instA.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-API-Key': apiKeyToken,
          'Mcp-Session-Id': mcpSid,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'cck_evaluate_action',
            arguments: {
              agent_id: agentId,
              capability: 'orders.refund',
              target: 'stripe.charges',
              command: 'refund order:pg-501',
              entity_id: 'order:pg-501',
            },
          },
        }),
      });
      assert.equal(mcpCall.status, 200);
      const mcpCallJson = await mcpCall.json();
      const toolOutput = JSON.parse(mcpCallJson.result.content[0].text);
      mcpReceiptId = toolOutput.receipt_id;
      assert.ok(mcpReceiptId);

      // Whop signed webhook activation for tenantId
      const whopRaw = JSON.stringify({
        id: whopMsgId,
        type: 'payment.succeeded',
        timestamp: new Date().toISOString(),
        data: {
          id: `pay_pg_${Date.now()}`,
          membership_id: `mem_pg_${Date.now()}`,
          plan_id: process.env.WHOP_PRO_MONTHLY_PLAN_ID || 'plan_pro_monthly',
          amount: 19,
          currency: 'usd',
          metadata: { cck_tenant_id: tenantId, plan_key: 'pro_monthly' },
        },
      });
      const whopHdrs = signWhopWebhook(whopSecret, whopMsgId, new Date(), whopRaw);
      const whopRes = await fetch(`${instA.baseUrl}/api/v1/billing/whop/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...whopHdrs },
        body: whopRaw,
      });
      assert.equal(whopRes.status, 200);
      const whopJson = await whopRes.json();
      assert.equal(whopJson.received, true);
      assert.equal(whopJson.outcome, 'applied');
    } finally {
      await instA.stop();
    }

    // -------- INSTANCE B (Fresh OS Process, Same PostgreSQL Dir) --------
    const instB = await spawnPostgresBackedCckInstance({
      pgliteDir: pgDir,
      whopWebhookSecret: whopSecret,
      cckSigningSecret: signingSecret,
    });

    try {
      // System info & status confirm PostgreSQL + schema v2 + intact SHA-256 chain
      const infoRes = await fetch(`${instB.baseUrl}/api/v1/info`);
      assert.equal(infoRes.status, 200);
      const infoJson = await infoRes.json();
      assert.ok(infoJson.storage_backend.includes('PostgreSQL'));

      // Re-authenticate registered user AFTER restart
      const loginRes = await fetch(`${instB.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      assert.equal(loginRes.status, 200);
      const loginJson = await loginRes.json();
      assert.equal(loginJson.user.tenant_id, tenantId);
      const authHdrsB = { Authorization: `Bearer ${loginJson.token}` };

      const sysStatus = await (await fetch(`${instB.baseUrl}/api/v1/system/status`, { headers: authHdrsB })).json();
      assert.equal(sysStatus.database, 'Supabase PostgreSQL');
      assert.equal(sysStatus.schema_version, 4);
      assert.equal(sysStatus.audit_chain_verified, true);

      // Existing Project, Fact, Evidence, Approval Resolution survived restart
      const projsB = await (await fetch(`${instB.baseUrl}/api/v1/projects`, { headers: authHdrsB })).json();
      assert.ok(projsB.some((p: { project_id: string }) => p.project_id === projectId));

      const factsB = await (await fetch(`${instB.baseUrl}/api/v1/facts`, { headers: authHdrsB })).json();
      assert.ok(factsB.some((f: { entity_id: string; value: unknown }) => f.entity_id === 'order:pg-501' && f.value === 'paid'));

      const evidenceB = await (await fetch(`${instB.baseUrl}/api/v1/evidence`, { headers: authHdrsB })).json();
      assert.ok(evidenceB.some((e: { entity_id: string }) => e.entity_id === 'order:pg-501'));

      const approvalsB = await (await fetch(`${instB.baseUrl}/api/v1/approvals`, { headers: authHdrsB })).json();
      assert.equal(approvalsB.some((a: { approval_id: string }) => a.approval_id === approvalId), false);
      assert.equal(sysStatus.pending_approvals_count, 0);

      const auditsB = await (await fetch(`${instB.baseUrl}/api/v1/audits`, { headers: authHdrsB })).json();
      assert.ok(
        auditsB.some(
          (e: { action_id?: string; execution_status?: string; verdict?: { decision?: string } }) =>
            e.action_id === pendingActionId &&
            e.verdict?.decision === 'ALLOW' &&
            e.execution_status === 'SUPERVISOR_APPROVED',
        ),
      );

      // Existing API Key still authenticates MCP & retrieves previously minted receipt!
      const mcpInitB = await fetch(`${instB.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-API-Key': apiKeyToken,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'pg-test-b', version: '1.0' } },
        }),
      });
      assert.equal(mcpInitB.status, 200);
      const mcpSidB = mcpInitB.headers.get('mcp-session-id')!;
      assert.ok(mcpSidB);

      const getRcptRes = await fetch(`${instB.baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-API-Key': apiKeyToken,
          'Mcp-Session-Id': mcpSidB,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'cck_get_receipt', arguments: { receipt_id: mcpReceiptId } },
        }),
      });
      assert.equal(getRcptRes.status, 200);
      const getRcptJson = await getRcptRes.json();
      const loadedReceipt = JSON.parse(getRcptJson.result.content[0].text);
      assert.equal(loadedReceipt.receipt_id, mcpReceiptId);

      // Whop Pro entitlement survived restart AND replay webhook is deduplicated
      const subB = await (await fetch(`${instB.baseUrl}/api/v1/billing/subscription`, { headers: authHdrsB })).json();
      assert.equal(subB.entitlements.is_pro, true);
      assert.equal(subB.entitlements.plan_tier, 'pro');

      const replayRaw = JSON.stringify({
        id: whopMsgId,
        type: 'payment.succeeded',
        timestamp: new Date().toISOString(),
        data: { metadata: { cck_tenant_id: tenantId, plan_key: 'pro_monthly' } },
      });
      const replayHdrs = signWhopWebhook(whopSecret, whopMsgId, new Date(), replayRaw);
      const replayRes = await fetch(`${instB.baseUrl}/api/v1/billing/whop/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...replayHdrs },
        body: replayRaw,
      });
      assert.equal(replayRes.status, 200);
      const replayJson = await replayRes.json();
      assert.equal(replayJson.received, true);
      assert.equal(replayJson.outcome, 'ignored_duplicate');

      // Register second tenant on Instance B and verify strict cross-tenant isolation
      const regOther = await fetch(`${instB.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: `other_${Date.now()}`, password }),
      });
      const otherHdrs = { Authorization: `Bearer ${(await regOther.json()).token}` };
      const otherProjs = await (await fetch(`${instB.baseUrl}/api/v1/projects`, { headers: otherHdrs })).json();
      assert.equal(otherProjs.some((p: { project_id: string }) => p.project_id === projectId), false);
      const crossRcpt = await fetch(`${instB.baseUrl}/api/v1/receipts/${mcpReceiptId}`, { headers: otherHdrs });
      assert.equal(crossRcpt.status, 403);
    } finally {
      await instB.stop();
    }
  });

  test('6. Two concurrent server/store instances sharing one PostgreSQL engine synchronize projects, facts, and API keys immediately', async () => {
    const sharedExec: SqlExecutor = await createPGliteExecutor();
    const previousDataFile = process.env.CCK_DATA_FILE;
    process.env.CCK_DATA_FILE = path.join(makeTempDir('cck-multi-server-'), 'state.json');
    process.env.CCK_NO_AUTOSTART = '1';
    process.env.CCK_DISABLE_VITE = '1';
    const { startServer, flushPersistence, closePersistence, getPostgresStore } = await import('../../server.ts');

    const srv1 = await startServer(0, sharedExec);
    const addr1 = srv1.address();
    assert.ok(addr1 && typeof addr1 === 'object');
    const url1 = `http://127.0.0.1:${addr1.port}`;

    try {
      // Simulate second concurrent Cloud Run instance sharing the exact same PostgreSQL DB
      const store2 = new PostgresStorageStore(sharedExec);
      const seedState = await store2.hydrateState(() => ({
        users: [],
        sessions: [],
        workspaces: [],
        projects: [],
        agents: [],
        apiKeys: [],
        facts: [],
        evidenceList: [],
        dependencies: [],
        policies: [],
        pendingApprovals: [],
        auditLedger: [],
        receipts: [],
        lastChainHash: '0'.repeat(64),
        contracts: [],
        contractExecutions: [],
        mandates: [],
        subscriptions: [],
        billingHistory: [],
        processedWebhooks: [],
        checkoutAttempts: [],
      }));

      // Instance 2 creates a brand-new tenant project, fact, and cck_live_ API key
      const rawKey2 = `cck_live_multi_inst_${crypto.randomBytes(12).toString('hex')}`;
      const keyHash2 = crypto.createHash('sha256').update(rawKey2).digest('hex');
      const now = new Date().toISOString();
      const multiTenantId = 'tenant_multi_sync';

      seedState.projects.push({
        project_id: 'proj-from-inst2',
        name: 'Created On Instance 2',
        tenant_id: multiTenantId,
        description: 'Multi-instance sync verification',
        connectors: ['in_memory_sandbox'],
        rate_limit_per_minute: 1000,
        active_agents: 1,
        created_at: now,
      });
      seedState.apiKeys.push({
        key_id: 'key-from-inst2',
        project_id: 'proj-from-inst2',
        name: 'Instance 2 Key',
        key_prefix: rawKey2.slice(0, 14),
        key_hash: keyHash2,
        created_at: now,
        is_active: true,
      });
      seedState.facts.push({
        entity_id: 'invoice:sync-99',
        field_name: 'settled',
        value: true,
        source: 'erp',
        observed_at: now,
        version: 1,
        state: 'VALID',
        ttl_seconds: 300,
        field_fingerprint: 'fp-sync-99',
        tenant_id: multiTenantId,
      });
      await store2.enqueuePersist(seedState);

      // Immediately hit Instance 1 with the newly created API key from Instance 2!
      const projsOn1 = await fetch(`${url1}/api/v1/projects`, {
        headers: { 'X-API-Key': rawKey2 },
      });
      assert.equal(projsOn1.status, 200);
      const projsJson = await projsOn1.json();
      assert.ok(projsJson.some((p: { project_id: string }) => p.project_id === 'proj-from-inst2'));

      // Verify newly synced API key from Instance 2 authenticates MCP on Instance 1 immediately
      const mcpOn1 = await fetch(`${url1}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-API-Key': rawKey2,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'multi', version: '1.0' } },
        }),
      });
      assert.equal(mcpOn1.status, 200);

      // Instance 1 writes a new Fact, Instance 2 syncs it from shared PostgreSQL
      const postFactOn1 = await fetch(`${url1}/api/v1/facts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': rawKey2 },
        body: JSON.stringify({
          entity_id: 'invoice:written-on-1',
          field_name: 'approved',
          value: true,
          source: 'erp',
          ttl_seconds: 300,
        }),
      });
      assert.equal(postFactOn1.status, 200);
      await flushPersistence();

      const synced = await store2.syncIfRemoteChanged(seedState, () => seedState);
      assert.equal(synced, true);
      assert.ok(
        seedState.facts.some(
          (f: { entity_id: string; tenant_id: string }) =>
            f.entity_id === 'invoice:written-on-1' && f.tenant_id === multiTenantId
        )
      );
      assert.ok(getPostgresStore() !== null);
    } finally {
      await new Promise<void>((r) => srv1.close(() => r()));
      await closePersistence();
      if (previousDataFile === undefined) {
        delete process.env.CCK_DATA_FILE;
      } else {
        process.env.CCK_DATA_FILE = previousDataFile;
      }
    }
  });

  test('7. Encrypted backup AES-256-GCM verification & idempotent import/reconciliation', async () => {
    const tmp = makeTempDir('cck-bak-verify-');
    const backupFile = path.join(tmp, 'enc_backup.json');
    const passphrase = 'backup-encryption-test-key';
    const now = new Date().toISOString();

    const sampleSnapshot = {
      projects: [
        {
          project_id: 'proj-bak-1',
          name: 'Backup Project',
          tenant_id: 'tenant_bak',
          description: 'Test',
          connectors: ['stripe'],
          rate_limit_per_minute: 1000,
          active_agents: 1,
          created_at: now,
        },
      ],
      agents: [
        {
          agent_id: 'agt-bak-1',
          project_id: 'proj-bak-1',
          tenant_id: 'tenant_bak',
          name: 'BackupBot',
          framework: 'mcp',
          target_capability: '*',
          target_resource: '*',
          guardrail_mode: 'ENFORCE_AND_BLOCK',
          freshness_ttl_seconds: 300,
          created_at: now,
          total_evaluations: 0,
          blocked_evaluations: 0,
          status: 'CONNECTED',
        },
      ],
      facts: [],
      evidenceList: [],
      dependencies: [],
      policies: [],
      pendingApprovals: [],
      auditLedger: [],
      receipts: [],
      contracts: [],
      contractExecutions: [],
      mandates: [],
    };

    const manifest: ProductionBackupManifest = {
      backup_version: '1.0',
      created_at: now,
      source_url: 'http://test',
      coverage: 'COMPLETE',
      encrypted: true,
      encryption_algorithm: 'aes-256-gcm',
      recoverable_counts: { projects: 1, agents: 1 },
      unrecoverable_collections: [],
      reconciliation_notes: [],
      sha256_payload_digest: 'test',
    };

    const envelope = encryptBackupPayload(sampleSnapshot, passphrase, manifest);
    fs.writeFileSync(backupFile, JSON.stringify(envelope, null, 2), 'utf8');

    // Wrong passphrase rejected by AES-GCM auth tag
    assert.throws(() => decryptBackupPayload(envelope, 'wrong-passphrase'));
    assert.equal(decryptBackupPayload<typeof sampleSnapshot>(envelope, passphrase).projects[0].project_id, 'proj-bak-1');

    const exec = await createPGliteExecutor();
    try {
      const store = new PostgresStorageStore(exec);
      const dry = await importBackupToPostgres({ inputPath: backupFile, store, passphrase, dryRun: true });
      assert.equal(dry.dryRun, true);
      assert.equal(dry.sourceCounts.projects, 1);

      const res1 = await importBackupToPostgres({ inputPath: backupFile, store, passphrase });
      assert.equal(res1.reconciliation?.verified, true);
      assert.equal(res1.reconciliation?.ownership_integrity_ok, true);

      // Second import is completely idempotent (counts remain exact, no duplicates)
      const res2 = await importBackupToPostgres({ inputPath: backupFile, store, passphrase });
      assert.equal(res2.reconciliation?.verified, true);
      const projCount = res2.reconciliation?.collections.find((c) => c.collection === 'projects');
      assert.equal(projCount?.target_count, 1);
    } finally {
      await exec.close();
    }
  });

  test('8. SSL config is not clobbered by ?sslmode=require and connectWithRetry recovers transient timeouts while redacting credentials', async () => {
    const cfgWithCa = buildPgPoolConfig(
      'postgresql://postgres.proj:secret_pass@aws-0-eu-west-2.pooler.supabase.com:6543/postgres?sslmode=require',
      { sslRequired: true, caCert: '---BEGIN CERT---' }
    );
    assert.equal(cfgWithCa.connectionString?.includes('sslmode='), false);
    assert.deepEqual(cfgWithCa.ssl, { rejectUnauthorized: true, ca: '---BEGIN CERT---' });
    assert.equal(cfgWithCa.keepAlive, true);
    assert.ok((cfgWithCa.connectionTimeoutMillis || 0) >= 15_000);

    assert.throws(
      () =>
        buildPgPoolConfig(
          'postgresql://postgres.proj:secret_pass@aws-0-eu-west-2.pooler.supabase.com:6543/postgres?sslmode=no-verify',
          { sslRequired: true }
        ),
      /POSTGRES_TLS_VERIFICATION_REQUIRED/
    );

    // Transient timeout on attempt 1 recovers cleanly on attempt 2
    let attempts = 0;
    const baseExec = await createPGliteExecutor();
    try {
      const flakyExec: SqlExecutor = {
        ...baseExec,
        async ping() {
          attempts += 1;
          if (attempts === 1) {
            throw new Error('Connection terminated due to connection timeout', {
              cause: new Error('Connection terminated unexpectedly'),
            });
          }
          return baseExec.ping();
        },
      };
      await connectWithRetry(flakyExec, 'postgresql://postgres:topsecret@127.0.0.1:5432/postgres', 2);
      assert.equal(attempts, 2);

      // Persistent failure wraps error cleanly without exposing raw password
      const deadExec: SqlExecutor = {
        ...baseExec,
        async ping() {
          throw new Error('Connection terminated due to connection timeout', {
            cause: new Error('Connection terminated unexpectedly'),
          });
        },
      };
      await assert.rejects(
        () => connectWithRetry(deadExec, 'postgresql://postgres:topsecret_pw_99@127.0.0.1:5432/postgres', 1),
        (err: Error) => {
          assert.equal(err.message.includes('topsecret_pw_99'), false);
          assert.ok(err.message.includes('***REDACTED***'));
          return true;
        }
      );
    } finally {
      await baseExec.close();
    }
  });
});
