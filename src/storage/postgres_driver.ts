import dns from 'dns';
import net from 'net';
import path from 'path';
import { Pool, type PoolClient, type PoolConfig } from 'pg';
import type { ResolvedStorageConfig, SqlClient, SqlExecutor } from './types.ts';

let ipv4OrderConfigured = false;
export function preferIpv4DnsOrder(): void {
  if (!ipv4OrderConfigured && typeof dns.setDefaultResultOrder === 'function') {
    try {
      dns.setDefaultResultOrder('ipv4first');
      ipv4OrderConfigured = true;
    } catch {
      // Non-fatal on runtimes that disallow changing DNS result order
    }
  }
}

function isNonEmptySecret(value: string | undefined): boolean {
  const trimmed = (value || '').trim();
  if (!trimmed) return false;
  if (
    trimmed.startsWith('MY_') ||
    trimmed.includes('CHANGE_ME') ||
    trimmed.includes('[YOUR-PASSWORD]') ||
    trimmed === 'placeholder'
  ) {
    return false;
  }
  return true;
}

export function detectSupabaseConnectionMode(
  connectionString: string
): ResolvedStorageConfig['supabaseConnectionMode'] {
  if (!connectionString) return 'none';
  try {
    const parsed = new URL(connectionString);
    const port = parsed.port || '5432';
    const host = parsed.hostname.toLowerCase();
    if (host.includes('pooler.supabase.com') && port === '6543') {
      return 'supavisor_transaction';
    }
    if (host.includes('pooler.supabase.com') || host.endsWith('.supabase.co')) {
      return 'supavisor_session_or_direct';
    }
    return 'custom_postgres';
  } catch {
    return 'custom_postgres';
  }
}

export function redactPostgresUrl(connectionString: string): string {
  if (!connectionString) return '<unset>';
  try {
    const parsed = new URL(connectionString);
    if (parsed.password) parsed.password = '***REDACTED***';
    if (parsed.username) parsed.username = '***';
    return parsed.toString();
  } catch {
    return '<invalid-dsn>';
  }
}

export function isValidPostgresDsn(value: string | undefined): boolean {
  const trimmed = (value || '').trim();
  if (!isNonEmptySecret(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'postgres:' || parsed.protocol === 'postgresql:';
  } catch {
    return false;
  }
}

function isHttpUrlMisconfiguredAsDbUrl(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  return trimmed.startsWith('https://') || trimmed.startsWith('http://');
}

export function resolveStorageConfiguration(
  env: NodeJS.ProcessEnv = process.env
): ResolvedStorageConfig {
  const dataDir = path.resolve(process.cwd(), 'data');
  const dataFilePath = env.CCK_DATA_FILE ? path.resolve(env.CCK_DATA_FILE) : path.join(dataDir, 'cck_storage.json');
  const isProductionRuntime =
    env.NODE_ENV === 'production' ||
    env.CCK_REQUIRE_DURABLE_STORAGE === 'true' ||
    (Boolean(env.K_SERVICE) && env.NODE_ENV !== 'development' && env.NODE_ENV !== 'test');
  const allowJsonRollback = env.CCK_ALLOW_JSON_ROLLBACK === 'true';
  const requestedMode = (env.CCK_STORAGE_MODE || '').trim().toLowerCase();
  const rawDbUrl = (env.SUPABASE_DB_URL || '').trim();
  const isHttpApiUrl = isNonEmptySecret(rawDbUrl) && isHttpUrlMisconfiguredAsDbUrl(rawDbUrl);
  const hasValidPgDsn = isValidPostgresDsn(rawDbUrl);
  const hasNonEmptyRawUrl = isNonEmptySecret(rawDbUrl);
  const hasDbUrl = hasValidPgDsn;
  const connMode = detectSupabaseConnectionMode(hasDbUrl ? rawDbUrl : '');

  const sslRejectUnauthorized = env.SUPABASE_DB_SSL_REJECT_UNAUTHORIZED !== 'false';
  const sslRequired =
    hasDbUrl &&
    (rawDbUrl.includes('sslmode=require') ||
      rawDbUrl.includes('supabase.co') ||
      rawDbUrl.includes('supabase.com') ||
      env.SUPABASE_DB_SSL === 'true' ||
      isProductionRuntime);

  if (isProductionRuntime && hasDbUrl && !sslRejectUnauthorized) {
    throw new Error(
      'FAIL_CLOSED_STORAGE_CONFIG: Production PostgreSQL connections cannot disable TLS certificate verification.'
    );
  }

  if (requestedMode === 'postgres') {
    if (isHttpApiUrl) {
      throw new Error(
        `FAIL_CLOSED_STORAGE_CONFIG: INVALID_SUPABASE_DB_URL (${redactPostgresUrl(rawDbUrl)}). SUPABASE_DB_URL was set to an HTTP(S) Supabase Project API URL instead of a PostgreSQL DSN. Put the https:// URL in SUPABASE_URL, and set SUPABASE_DB_URL to postgresql://postgres.<ref>:[PASSWORD]@aws-0-<region>.pooler.supabase.com:6543/postgres?sslmode=require.`
      );
    }
    if (!hasDbUrl) {
      throw new Error(
        'FAIL_CLOSED_STORAGE_CONFIG: CCK_STORAGE_MODE=postgres requires a valid postgresql:// SUPABASE_DB_URL environment variable.'
      );
    }
    return {
      mode: 'postgres',
      reason: 'Explicit CCK_STORAGE_MODE=postgres with SUPABASE_DB_URL',
      supabaseDbUrlConfigured: true,
      supabaseConnectionMode: connMode,
      sslRequired,
      sslRejectUnauthorized,
      allowJsonRollback,
      isProductionRuntime,
      dataFilePath,
    };
  }

  if (requestedMode === 'json') {
    if (isProductionRuntime && !allowJsonRollback) {
      throw new Error(
        'FAIL_CLOSED_STORAGE_CONFIG: JSON storage is prohibited in production without explicit CCK_ALLOW_JSON_ROLLBACK=true.'
      );
    }
    return {
      mode: 'json',
      reason: allowJsonRollback
        ? 'Controlled JSON rollback mode active (CCK_STORAGE_MODE=json & CCK_ALLOW_JSON_ROLLBACK=true)'
        : 'Local development JSON mode active',
      supabaseDbUrlConfigured: hasDbUrl,
      supabaseConnectionMode: connMode,
      sslRequired,
      sslRejectUnauthorized,
      allowJsonRollback,
      isProductionRuntime,
      dataFilePath,
    };
  }

  if (hasDbUrl) {
    return {
      mode: 'postgres',
      reason: 'SUPABASE_DB_URL configured; Supabase PostgreSQL active',
      supabaseDbUrlConfigured: true,
      supabaseConnectionMode: connMode,
      sslRequired,
      sslRejectUnauthorized,
      allowJsonRollback,
      isProductionRuntime,
      dataFilePath,
    };
  }

  if (hasNonEmptyRawUrl) {
    if (isProductionRuntime && !allowJsonRollback) {
      throw new Error(
        `FAIL_CLOSED_STORAGE_CONFIG: INVALID_SUPABASE_DB_URL (${redactPostgresUrl(rawDbUrl)}). Expected postgresql:// connection URI (not an HTTP/HTTPS Project API URL).`
      );
    }
    return {
      mode: 'json',
      reason: isHttpApiUrl
        ? 'Local dev JSON active: SUPABASE_DB_URL holds an https:// Supabase API URL instead of a postgresql:// database URI'
        : 'Local dev JSON active: SUPABASE_DB_URL is not a valid postgresql:// URI',
      supabaseDbUrlConfigured: false,
      supabaseConnectionMode: 'none',
      sslRequired: false,
      sslRejectUnauthorized,
      allowJsonRollback,
      isProductionRuntime,
      dataFilePath,
    };
  }

  // Production Fail-Closed Guard: NEVER silently fall back to empty ephemeral JSON on Cloud Run / production!
  if (isProductionRuntime && !allowJsonRollback) {
    throw new Error(
      'FAIL_CLOSED_STORAGE_CONFIG: SUPABASE_DB_URL is not configured in production runtime. Refusing silent fallback to ephemeral JSON storage. Configure SUPABASE_DB_URL or explicitly set CCK_STORAGE_MODE=json and CCK_ALLOW_JSON_ROLLBACK=true for emergency rollback.'
    );
  }

  return {
    mode: 'json',
    reason: allowJsonRollback
      ? 'Controlled rollback JSON mode active'
      : 'Local dev/test JSON store active (SUPABASE_DB_URL unset)',
    supabaseDbUrlConfigured: false,
    supabaseConnectionMode: 'none',
    sslRequired: false,
    sslRejectUnauthorized,
    allowJsonRollback,
    isProductionRuntime,
    dataFilePath,
  };
}

function wrapPoolClient(client: PoolClient): SqlClient {
  return {
    async query<T = Record<string, unknown>>(text: string, values?: unknown[]) {
      // Never pass `name` (named prepared statements) so Supavisor transaction pooling (:6543) remains 100% compatible.
      const res = await client.query({ text, values });
      return {
        rows: res.rows as T[],
        rowCount: res.rowCount ?? res.rows.length,
      };
    },
    async exec(sql: string) {
      await client.query(sql);
    },
  };
}

export function sanitizePgConnectionStringForPool(connectionString: string): {
  sanitizedUrl: string;
  urlSslMode: string | null;
  urlSslDisabled: boolean;
  urlLibpqCompat: boolean;
} {
  try {
    const parsed = new URL(connectionString);
    const urlSslMode = parsed.searchParams.get('sslmode');
    const urlSsl = parsed.searchParams.get('ssl')?.toLowerCase();
    const urlLibpqCompat = parsed.searchParams.get('uselibpqcompat') === 'true';
    for (const param of ['sslmode', 'ssl', 'uselibpqcompat', 'sslcert', 'sslkey', 'sslrootcert']) {
      parsed.searchParams.delete(param);
    }
    return {
      sanitizedUrl: parsed.toString(),
      urlSslMode: urlSslMode ? urlSslMode.toLowerCase() : null,
      urlSslDisabled: urlSsl === 'false' || urlSsl === '0',
      urlLibpqCompat,
    };
  } catch {
    return { sanitizedUrl: connectionString, urlSslMode: null, urlSslDisabled: false, urlLibpqCompat: false };
  }
}

export function buildPgPoolConfig(
  connectionString: string,
  options: {
    sslRequired?: boolean;
    sslRejectUnauthorized?: boolean;
    caCert?: string;
    maxConnections?: number;
    connectionTimeoutMillis?: number;
  } = {}
): PoolConfig {
  const { sanitizedUrl, urlSslMode, urlSslDisabled, urlLibpqCompat } =
    sanitizePgConnectionStringForPool(connectionString);
  const poolConfig: PoolConfig = {
    connectionString: sanitizedUrl,
    max: options.maxConnections ?? Number(process.env.SUPABASE_DB_POOL_MAX || 10),
    idleTimeoutMillis: 20_000,
    connectionTimeoutMillis:
      options.connectionTimeoutMillis ?? Number(process.env.SUPABASE_DB_CONNECT_TIMEOUT_MS || 25_000),
    keepAlive: true,
    keepAliveInitialDelayMillis: 10_000,
    allowExitOnIdle: true,
    statement_timeout: 30_000,
  };

  const sslDisabledByUrl = urlSslMode === 'disable' || urlSslDisabled;
  const sslNoVerifyByUrl =
    urlSslMode === 'no-verify' || (urlLibpqCompat && urlSslMode === 'require');
  const effectiveSslRequired = options.sslRequired ?? true;

  if (effectiveSslRequired && sslDisabledByUrl) {
    throw new Error('POSTGRES_TLS_REQUIRED: Connection string cannot disable TLS when sslRequired is true.');
  }
  if (
    effectiveSslRequired &&
    (sslNoVerifyByUrl || options.sslRejectUnauthorized === false)
  ) {
    throw new Error(
      'POSTGRES_TLS_VERIFICATION_REQUIRED: Certificate verification cannot be disabled when sslRequired is true.'
    );
  }

  if (effectiveSslRequired) {
    if (options.caCert) {
      poolConfig.ssl = { rejectUnauthorized: true, ca: options.caCert };
    } else if (sslNoVerifyByUrl || options.sslRejectUnauthorized === false) {
      poolConfig.ssl = { rejectUnauthorized: false };
    } else {
      poolConfig.ssl = { rejectUnauthorized: options.sslRejectUnauthorized ?? true };
    }
  } else {
    poolConfig.ssl = false;
  }

  return poolConfig;
}

async function probeTcpReachable(
  address: string,
  port: number,
  family: 4 | 6,
  timeoutMs: number
): Promise<{ ok: boolean; reason?: string }> {
  return new Promise((resolve) => {
    const sock = net.connect({ host: address, port, family });
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ ok: false, reason: `TCP connect timeout after ${timeoutMs}ms` });
    }, timeoutMs);
    if (timer.unref) timer.unref();

    sock.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve({ ok: true });
    });
    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve({ ok: false, reason: err.message });
    });
  });
}

export async function preflightPostgresTcpCheck(connectionString: string): Promise<void> {
  let host = '';
  let port = 5432;
  try {
    const parsed = new URL(connectionString);
    host = parsed.hostname;
    port = Number(parsed.port || '5432');
  } catch {
    return;
  }
  if (!host || host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return;
  }

  const redactedDsn = redactPostgresUrl(connectionString);
  let v4Addrs: string[] = [];
  let v6Addrs: string[] = [];
  if (net.isIPv4(host)) {
    v4Addrs = [host];
  } else if (net.isIPv6(host)) {
    v6Addrs = [host];
  } else {
    const [r4, r6] = await Promise.all([
      dns.promises.resolve4(host).catch(() => [] as string[]),
      dns.promises.resolve6(host).catch(() => [] as string[]),
    ]);
    v4Addrs = r4;
    v6Addrs = r6;
  }

  if (v4Addrs.length === 0 && v6Addrs.length > 0) {
    const probe = await probeTcpReachable(v6Addrs[0], port, 6, 1500);
    if (!probe.ok) {
      throw new Error(
        `POSTGRES_IPV6_UNREACHABLE: Host ${host}:${port} (${redactedDsn}) resolved only to IPv6 (${v6Addrs.length} AAAA records, 0 IPv4 A records), which is unreachable from this IPv4-only runtime (${probe.reason}). Switch SUPABASE_DB_URL to the Supabase Supavisor Pooler connection string (aws-0-<region>.pooler.supabase.com:6543 or :5432) which supports IPv4.`
      );
    }
    return;
  }

  if (v4Addrs.length > 0) {
    const probe = await probeTcpReachable(v4Addrs[0], port, 4, 3500);
    if (!probe.ok) {
      throw new Error(
        `POSTGRES_TCP_UNREACHABLE: Host ${host}:${port} (${redactedDsn}) resolved to IPv4 ${v4Addrs[0]} but TCP connection failed (${probe.reason}). Check firewall/network egress and database status.`
      );
    }
  }
}

export async function diagnosePostgresConnectivityError(
  err: unknown,
  connectionString: string
): Promise<Error> {
  const baseErr = err instanceof Error ? err : new Error(String(err));
  const redactedDsn = redactPostgresUrl(connectionString);
  let host = '';
  let port = '5432';
  try {
    const parsed = new URL(connectionString);
    host = parsed.hostname;
    port = parsed.port || '5432';
  } catch {
    return baseErr;
  }

  const msg = baseErr.message || '';
  const code = (baseErr as { code?: string }).code || '';
  if (code === 'SELF_SIGNED_CERT_IN_CHAIN' || /self-signed certificate in certificate chain/i.test(msg)) {
    return new Error(
      `POSTGRES_SSL_CA_REQUIRED (${redactedDsn}): Remote PostgreSQL uses a private/Supabase Root CA not in Node's default trust store. Set SUPABASE_DB_CA_CERT to the PEM certificate from Supabase Database Settings.`,
      { cause: baseErr }
    );
  }

  const isTimeoutOrDrop =
    /timeout|ETIMEDOUT|ECONNRESET|Connection terminated|EHOSTUNREACH|ENETUNREACH/i.test(msg);

  if (host && isTimeoutOrDrop) {
    let ipv4Count = 0;
    let ipv6Count = 0;
    try {
      const v4 = await dns.promises.resolve4(host);
      ipv4Count = v4.length;
    } catch {
      ipv4Count = 0;
    }
    try {
      const v6 = await dns.promises.resolve6(host);
      ipv6Count = v6.length;
    } catch {
      ipv6Count = 0;
    }

    if (ipv4Count === 0 && ipv6Count > 0) {
      return new Error(
        `POSTGRES_IPV6_UNREACHABLE: Host ${host}:${port} (${redactedDsn}) resolved only to IPv6 (${ipv6Count} AAAA records, 0 IPv4 A records), which times out in IPv4-only Cloud Run/sandbox runtimes. Switch SUPABASE_DB_URL to the Supabase Supavisor Pooler connection string (e.g. aws-0-<region>.pooler.supabase.com:6543 or :5432) which provides IPv4 connectivity. Original error: ${msg}`,
        { cause: baseErr }
      );
    }
  }

  return new Error(
    `POSTGRES_CONNECTION_FAILED (${redactedDsn}): ${msg}`,
    { cause: baseErr }
  );
}

export async function connectWithRetry(
  executor: SqlExecutor,
  connectionString: string,
  maxAttempts: number = 3
): Promise<void> {
  if (executor.kind === 'pg_pool') {
    await preflightPostgresTcpCheck(connectionString);
  }
  let lastErr: unknown;
  for (let attempt = 1; attempt <= Math.max(1, maxAttempts); attempt++) {
    try {
      const ok = await executor.ping();
      if (ok) return;
      throw new Error('PostgreSQL SELECT 1 ping returned unexpected result.');
    } catch (err) {
      lastErr = err;
      const msg = err instanceof Error ? err.message : String(err);
      const transient = /timeout|ETIMEDOUT|ECONNRESET|Connection terminated|EAI_AGAIN/i.test(msg);
      if (!transient || attempt >= maxAttempts) {
        break;
      }
      const delayMs = attempt * 1000;
      console.log(
        `[CCK Persistence Engine] Retrying PostgreSQL handshake (${attempt}/${maxAttempts}) in ${delayMs}ms...`
      );
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  throw await diagnosePostgresConnectivityError(lastErr, connectionString);
}

export function createPgPoolExecutor(
  connectionString: string,
  options: {
    sslRequired?: boolean;
    sslRejectUnauthorized?: boolean;
    caCert?: string;
    maxConnections?: number;
    connectionTimeoutMillis?: number;
  } = {}
): SqlExecutor {
  preferIpv4DnsOrder();
  const connMode = detectSupabaseConnectionMode(connectionString);
  const isTransactionPooler = connMode === 'supavisor_transaction';
  const poolConfig = buildPgPoolConfig(connectionString, options);

  const pool = new Pool(poolConfig);

  pool.on('error', (err) => {
    console.error('[CCK PostgreSQL Pool] Unexpected idle client error:', err.message);
  });

  return {
    kind: 'pg_pool',
    isTransactionPooler,
    async query<T = Record<string, unknown>>(text: string, values?: unknown[]) {
      const res = await pool.query({ text, values });
      return {
        rows: res.rows as T[],
        rowCount: res.rowCount ?? res.rows.length,
      };
    },
    async exec(sql: string) {
      await pool.query(sql);
    },
    async transaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T> {
      const client = await pool.connect();
      const wrapped = wrapPoolClient(client);
      try {
        await client.query('BEGIN');
        const result = await fn(wrapped);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
    },
    async ping(): Promise<boolean> {
      const res = await pool.query('SELECT 1 AS ok');
      return res.rows[0]?.ok === 1;
    },
    async close(): Promise<void> {
      await pool.end();
    },
  };
}

/**
 * Embedded PostgreSQL (PGlite WASM) executor for local & CI integration tests
 * when a live Supabase PostgreSQL instance is not attached.
 */
export async function createPGliteExecutor(dataDir?: string): Promise<SqlExecutor> {
  const { PGlite } = await import('@electric-sql/pglite');
  const db = dataDir ? new PGlite(dataDir) : new PGlite();
  await db.waitReady;

  let txChain: Promise<unknown> = Promise.resolve();

  const runSerialized = <T>(fn: () => Promise<T>): Promise<T> => {
    const next = txChain.then(fn, fn);
    txChain = next.catch(() => {});
    return next;
  };

  return {
    kind: 'pglite',
    isTransactionPooler: false,
    async query<T = Record<string, unknown>>(text: string, values?: unknown[]) {
      return runSerialized(async () => {
        const res = await db.query<T>(text, values);
        return {
          rows: res.rows as T[],
          rowCount: res.affectedRows ?? res.rows.length,
        };
      });
    },
    async exec(sql: string) {
      return runSerialized(async () => {
        await db.exec(sql);
      });
    },
    async transaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T> {
      return runSerialized(async () => {
        await db.exec('BEGIN');
        const wrapped: SqlClient = {
          async query<R = Record<string, unknown>>(text: string, values?: unknown[]) {
            const res = await db.query<R>(text, values);
            return {
              rows: res.rows as R[],
              rowCount: res.affectedRows ?? res.rows.length,
            };
          },
          async exec(sql: string) {
            await db.exec(sql);
          },
        };
        try {
          const result = await fn(wrapped);
          await db.exec('COMMIT');
          return result;
        } catch (err) {
          await db.exec('ROLLBACK').catch(() => {});
          throw err;
        }
      });
    },
    async ping(): Promise<boolean> {
      const res = await db.query<{ ok: number }>('SELECT 1 AS ok');
      return res.rows[0]?.ok === 1;
    },
    async close(): Promise<void> {
      await db.close();
    },
  };
}
