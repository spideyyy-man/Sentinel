import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { Pool } from 'pg';
import { resolvePostgresSettings } from '../config/runtimeConfig';
import { applyPostgresMigrations } from './migrations';
import type { PgPoolLike } from './postgresScanRepository';
import { buildPgPoolConfig } from './postgresScanRepository';

export interface SqliteToPostgresMigrationReport {
  workspacesCopied: number;
  scansCopied: number;
  findingsCopied: number;
  perspectivesCopied: number;
  sourcePath: string;
}

/**
 * Safely migrates existing local SQLite WAL data into a PostgreSQL database.
 * - Opens source SQLite in strict read-only mode (never mutates source data).
 * - Runs PostgreSQL schema migrations idempotently before copying.
 * - Uses ON CONFLICT DO NOTHING so repeated runs never create duplicates.
 */
export async function migrateSqliteToPostgres(
  sqlitePath: string,
  targetPool: PgPoolLike,
): Promise<SqliteToPostgresMigrationReport> {
  const resolvedPath = path.resolve(sqlitePath);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Source SQLite database not found at ${resolvedPath}`);
  }

  await applyPostgresMigrations(targetPool);

  const sqlite = new DatabaseSync(resolvedPath, { readOnly: true });
  try {
    const workspaces = sqlite
      .prepare('SELECT token_hash, workspace_id, created_at, last_seen_at FROM workspace_sessions')
      .all() as {
      token_hash: string;
      workspace_id: string;
      created_at: string;
      last_seen_at: string;
    }[];

    const scans = sqlite.prepare('SELECT * FROM scans').all() as Record<string, unknown>[];
    const findings = sqlite.prepare('SELECT * FROM scan_findings').all() as Record<string, unknown>[];
    const perspectives = sqlite
      .prepare('SELECT * FROM scan_finding_perspectives')
      .all() as Record<string, unknown>[];

    const client = await targetPool.connect();
    let workspacesCopied = 0;
    let scansCopied = 0;
    let findingsCopied = 0;
    let perspectivesCopied = 0;

    try {
      await client.query('BEGIN');

      for (const ws of workspaces) {
        const res = await client.query(
          `INSERT INTO workspace_sessions (token_hash, workspace_id, created_at, last_seen_at)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (token_hash) DO NOTHING`,
          [ws.token_hash, ws.workspace_id, ws.created_at, ws.last_seen_at],
        );
        workspacesCopied += res.rowCount ?? 0;
      }

      for (const s of scans) {
        const res = await client.query(
          `INSERT INTO scans (
            scan_id, owner_workspace_id, project_name, source_type, mode, status,
            created_at, updated_at, completed_at, duration_ms, error_message,
            stages_json, project_json, coverage_json, engines_json, perspectives_json,
            severity_totals_json, verification_totals_json, code_quality_json,
            limitations_json, ai_available, report_meta_json
          ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22
          ) ON CONFLICT (scan_id) DO NOTHING`,
          [
            s.scan_id,
            s.owner_workspace_id,
            s.project_name,
            s.source_type,
            s.mode,
            s.status,
            s.created_at,
            s.updated_at,
            s.completed_at ?? null,
            s.duration_ms ?? null,
            s.error_message ?? null,
            s.stages_json,
            s.project_json ?? null,
            s.coverage_json ?? null,
            s.engines_json ?? null,
            s.perspectives_json ?? null,
            s.severity_totals_json ?? null,
            s.verification_totals_json ?? null,
            s.code_quality_json ?? null,
            s.limitations_json ?? null,
            Boolean(s.ai_available),
            s.report_meta_json ?? null,
          ],
        );
        scansCopied += res.rowCount ?? 0;
      }

      for (const f of findings) {
        const res = await client.query(
          `INSERT INTO scan_findings (
            scan_id, finding_id, fingerprint, severity, confidence,
            verification_status, primary_file, primary_line, sort_order, finding_json
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
          ON CONFLICT (scan_id, finding_id) DO NOTHING`,
          [
            f.scan_id,
            f.finding_id,
            f.fingerprint,
            f.severity,
            f.confidence,
            f.verification_status,
            f.primary_file,
            f.primary_line,
            f.sort_order,
            f.finding_json,
          ],
        );
        findingsCopied += res.rowCount ?? 0;
      }

      for (const p of perspectives) {
        const res = await client.query(
          `INSERT INTO scan_finding_perspectives (
            scan_id, finding_id, perspective_id, category_code
          ) VALUES ($1,$2,$3,$4)
          ON CONFLICT (scan_id, finding_id, perspective_id, category_code) DO NOTHING`,
          [p.scan_id, p.finding_id, p.perspective_id, p.category_code],
        );
        perspectivesCopied += res.rowCount ?? 0;
      }

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }

    return {
      workspacesCopied,
      scansCopied,
      findingsCopied,
      perspectivesCopied,
      sourcePath: resolvedPath,
    };
  } finally {
    sqlite.close();
  }
}

async function runCli(): Promise<void> {
  const sourcePath = process.argv[2] || process.env.SENTINEL_DB_PATH || './data/sentinel.sqlite';
  const pgInfo = resolvePostgresSettings(process.env);
  if (!pgInfo.configured) {
    console.error('Error: PostgreSQL connection environment variables (DATABASE_URL or CLOUD_SQL_CONNECTION_NAME/PG*) are required.');
    process.exit(1);
  }
  const pool = new Pool(buildPgPoolConfig(pgInfo.settings)) as unknown as PgPoolLike;
  try {
    const report = await migrateSqliteToPostgres(sourcePath, pool);
    console.log(
      JSON.stringify({
        event: 'sqlite_to_postgres_migration_complete',
        workspacesCopied: report.workspacesCopied,
        scansCopied: report.scansCopied,
        findingsCopied: report.findingsCopied,
        perspectivesCopied: report.perspectivesCopied,
      }),
    );
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && process.argv[1].endsWith('migrateSqliteToPostgres.ts')) {
  runCli().catch((err) => {
    console.error('Migration failed:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
