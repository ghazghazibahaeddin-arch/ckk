#!/usr/bin/env tsx
import 'dotenv/config';
import path from 'path';
import {
  createPgPoolExecutor,
  createPGliteExecutor,
  redactPostgresUrl,
  resolveStorageConfiguration,
} from '../storage/postgres_driver.ts';
import { PostgresStorageStore } from '../storage/postgres_store.ts';
import {
  exportLiveCloudRunRecoveryBackup,
  importBackupToPostgres,
} from '../storage/backup_and_migration.ts';

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'status';

  const getFlag = (name: string): string | undefined => {
    const idx = args.indexOf(name);
    if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
    return undefined;
  };
  const hasFlag = (name: string): boolean => args.includes(name);

  if (cmd === 'backup-live') {
    const url =
      getFlag('--url') ||
      'https://cck-ai-agent-action-control-reliability-platform-838742268934.europe-west2.run.app';
    const outPath = getFlag('--out') || '/tmp/cck_prod_recovery_backup.json';
    const passphrase = getFlag('--passphrase') || process.env.CCK_BACKUP_PASSPHRASE;
    const res = await exportLiveCloudRunRecoveryBackup({
      baseUrl: url,
      outPath,
      encryptionPassphrase: passphrase,
    });
    console.log(
      JSON.stringify(
        {
          action: 'backup-live',
          outPath: res.outPath,
          manifest: res.manifest,
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === 'migrate' || cmd === 'import' || cmd === 'reconcile') {
    const dryRun = hasFlag('--dry-run');
    const useEmbeddedPglite = hasFlag('--pglite-dir');
    const pgliteDir = getFlag('--pglite-dir');
    const dbUrl = (process.env.SUPABASE_DB_URL || '').trim();

    if (!dbUrl && !useEmbeddedPglite) {
      throw new Error('SUPABASE_DB_URL is required (or pass --pglite-dir <dir> for local PostgreSQL test).');
    }

    const executor = useEmbeddedPglite
      ? await createPGliteExecutor(pgliteDir)
      : createPgPoolExecutor(dbUrl, {
          sslRequired: resolveStorageConfiguration().sslRequired,
          sslRejectUnauthorized: resolveStorageConfiguration().sslRejectUnauthorized,
        });

    const store = new PostgresStorageStore(executor);

    try {
      if (cmd === 'migrate') {
        if (dryRun) {
          console.log(
            JSON.stringify({
              action: 'migrate',
              dryRun: true,
              target: useEmbeddedPglite ? `pglite:${pgliteDir}` : redactPostgresUrl(dbUrl),
            })
          );
          return;
        }
        const applied = await store.runMigrations();
        console.log(JSON.stringify({ action: 'migrate', applied }, null, 2));
        return;
      }

      const inputPath =
        getFlag('--file') || path.resolve(process.cwd(), 'data', 'cck_storage.json');
      const passphrase = getFlag('--passphrase') || process.env.CCK_BACKUP_PASSPHRASE;
      const result = await importBackupToPostgres({
        inputPath,
        store,
        passphrase,
        dryRun,
      });
      console.log(JSON.stringify({ action: cmd, ...result }, null, 2));
    } finally {
      await executor.close();
    }
    return;
  }

  const cfg = resolveStorageConfiguration();
  console.log(
    JSON.stringify(
      {
        mode: cfg.mode,
        reason: cfg.reason,
        supabaseDbUrlConfigured: cfg.supabaseDbUrlConfigured,
        supabaseConnectionMode: cfg.supabaseConnectionMode,
        sslRequired: cfg.sslRequired,
        isProductionRuntime: cfg.isProductionRuntime,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error('[cck-migrate] Error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
