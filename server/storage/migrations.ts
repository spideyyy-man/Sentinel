import crypto from 'crypto';

export interface MigrationDefinition {
  version: string;
  name: string;
  sql: string;
  checksum: string;
}

export interface MigrationStatusReport {
  currentVersion: string | null;
  appliedCount: number;
  pendingCount: number;
  appliedVersions: string[];
  pendingVersions: string[];
}

export interface SqlQueryable {
  query: <T extends Record<string, unknown> = Record<string, unknown>>(
    text: string,
    values?: unknown[],
  ) => Promise<{ rows: T[]; rowCount: number | null }>;
}

const MIGRATION_001_SQL = `
CREATE TABLE IF NOT EXISTS workspace_sessions (
  token_hash TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
  scan_id TEXT PRIMARY KEY,
  owner_workspace_id TEXT NOT NULL,
  project_name TEXT NOT NULL,
  source_type TEXT NOT NULL,
  mode TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  duration_ms INTEGER,
  error_message TEXT,
  stages_json TEXT NOT NULL,
  project_json TEXT,
  coverage_json TEXT,
  engines_json TEXT,
  perspectives_json TEXT,
  severity_totals_json TEXT,
  verification_totals_json TEXT,
  code_quality_json TEXT,
  limitations_json TEXT,
  ai_available BOOLEAN NOT NULL DEFAULT FALSE,
  report_meta_json TEXT
);

CREATE TABLE IF NOT EXISTS scan_findings (
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  primary_file TEXT NOT NULL,
  primary_line INTEGER NOT NULL,
  sort_order INTEGER NOT NULL,
  finding_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id),
  FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_finding_perspectives (
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  perspective_id TEXT NOT NULL,
  category_code TEXT NOT NULL,
  PRIMARY KEY (scan_id, finding_id, perspective_id, category_code),
  FOREIGN KEY (scan_id, finding_id) REFERENCES scan_findings(scan_id, finding_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  bucket_key TEXT PRIMARY KEY,
  window_start_ms BIGINT NOT NULL,
  request_count INTEGER NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_owner_created ON scans(owner_workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status_updated ON scans(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON scan_findings(scan_id, severity, verification_status);
CREATE INDEX IF NOT EXISTS idx_finding_persp ON scan_finding_perspectives(scan_id, perspective_id);
CREATE INDEX IF NOT EXISTS idx_rate_limit_updated ON rate_limit_buckets(updated_at);
`.trim();

function makeMigration(version: string, name: string, sql: string): MigrationDefinition {
  const checksum = crypto.createHash('sha256').update(sql).digest('hex').slice(0, 16);
  return { version, name, sql, checksum };
}

export const POSTGRES_MIGRATIONS: MigrationDefinition[] = [
  makeMigration('001', 'initial_schema', MIGRATION_001_SQL),
];

const ENSURE_MIGRATIONS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`;

/**
 * Applies pending non-destructive PostgreSQL schema migrations idempotently.
 * Safe to invoke on startup or from a dedicated Cloud Run Job before traffic cutover.
 */
export async function applyPostgresMigrations(
  pool: { connect: () => Promise<SqlQueryable & { release: () => void }> },
): Promise<MigrationStatusReport> {
  const client = await pool.connect();
  try {
    await client.query(ENSURE_MIGRATIONS_TABLE_SQL);
    const existingRes = await client.query<{ version: string; checksum: string }>(
      'SELECT version, checksum FROM schema_migrations ORDER BY version ASC',
    );
    const appliedMap = new Map(existingRes.rows.map((r) => [r.version, r.checksum]));

    for (const migration of POSTGRES_MIGRATIONS) {
      const existingChecksum = appliedMap.get(migration.version);
      if (existingChecksum) {
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(migration.sql);
        await client.query(
          `INSERT INTO schema_migrations (version, name, checksum)
           VALUES ($1, $2, $3)
           ON CONFLICT (version) DO NOTHING`,
          [migration.version, migration.name, migration.checksum],
        );
        await client.query('COMMIT');
        appliedMap.set(migration.version, migration.checksum);
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      }
    }

    const appliedVersions = POSTGRES_MIGRATIONS.filter((m) => appliedMap.has(m.version)).map(
      (m) => m.version,
    );
    const pendingVersions = POSTGRES_MIGRATIONS.filter((m) => !appliedMap.has(m.version)).map(
      (m) => m.version,
    );

    return {
      currentVersion: appliedVersions[appliedVersions.length - 1] ?? null,
      appliedCount: appliedVersions.length,
      pendingCount: pendingVersions.length,
      appliedVersions,
      pendingVersions,
    };
  } finally {
    client.release();
  }
}

export async function getPostgresMigrationStatus(
  queryable: SqlQueryable,
): Promise<MigrationStatusReport> {
  try {
    const res = await queryable.query<{ version: string }>(
      'SELECT version FROM schema_migrations ORDER BY version ASC',
    );
    const appliedSet = new Set(res.rows.map((r) => r.version));
    const appliedVersions = POSTGRES_MIGRATIONS.filter((m) => appliedSet.has(m.version)).map(
      (m) => m.version,
    );
    const pendingVersions = POSTGRES_MIGRATIONS.filter((m) => !appliedSet.has(m.version)).map(
      (m) => m.version,
    );
    return {
      currentVersion: appliedVersions[appliedVersions.length - 1] ?? null,
      appliedCount: appliedVersions.length,
      pendingCount: pendingVersions.length,
      appliedVersions,
      pendingVersions,
    };
  } catch {
    return {
      currentVersion: null,
      appliedCount: 0,
      pendingCount: POSTGRES_MIGRATIONS.length,
      appliedVersions: [],
      pendingVersions: POSTGRES_MIGRATIONS.map((m) => m.version),
    };
  }
}
