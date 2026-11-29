export interface SqlQueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number;
}

export interface SqlClient {
  query<T = Record<string, unknown>>(text: string, values?: unknown[]): Promise<SqlQueryResult<T>>;
  exec(sql: string): Promise<void>;
}

export interface SqlExecutor extends SqlClient {
  kind: 'pg_pool' | 'pglite';
  isTransactionPooler: boolean;
  transaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T>;
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

export type StorageMode = 'postgres' | 'json';

export interface ResolvedStorageConfig {
  mode: StorageMode;
  reason: string;
  supabaseDbUrlConfigured: boolean;
  supabaseConnectionMode: 'supavisor_transaction' | 'supavisor_session_or_direct' | 'custom_postgres' | 'none';
  sslRequired: boolean;
  sslRejectUnauthorized: boolean;
  allowJsonRollback: boolean;
  isProductionRuntime: boolean;
  dataFilePath: string;
}

export interface SchemaMigrationRecord {
  version: number;
  name: string;
  checksum: string;
  applied_at: string;
}

export interface ReconciliationCollectionDiff {
  collection: string;
  source_count: number;
  target_count: number;
  matched: boolean;
  note?: string;
}

export interface ReconciliationReport {
  verified: boolean;
  schema_version: number;
  total_source_records: number;
  total_target_records: number;
  collections: ReconciliationCollectionDiff[];
  ownership_integrity_ok: boolean;
  ownership_errors: string[];
  audit_chain_verified: boolean;
  missing_or_unrecoverable_collections: string[];
}

export interface ProductionBackupManifest {
  backup_version: string;
  created_at: string;
  source_url: string;
  coverage: 'COMPLETE' | 'PARTIAL_BLOCKED';
  encrypted: boolean;
  encryption_algorithm?: string;
  recoverable_counts: Record<string, number>;
  unrecoverable_collections: Array<{
    collection: string;
    reason: string;
    detected_count_hint?: number;
  }>;
  reconciliation_notes: string[];
  sha256_payload_digest: string;
}
