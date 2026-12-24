import crypto from 'crypto';
import { appendFindingReview } from '../../shared/findingReview';
import { Pool, type PoolConfig } from 'pg';
import type {
  CodeQualitySignal,
  CoverageSummary,
  EngineExecutionRecord,
  Finding,
  PerspectiveSummary,
  ProjectIntelligence,
  ScanMode,
  ScanResult,
  ScanSourceType,
  ScanStageState,
  ScanStatus,
  ScanSummaryItem,
  Severity,
  ThreatPerspectiveId,
  VerificationStatus,
} from '../../shared/types';
import type { PostgresConnectionSettings } from '../config/runtimeConfig';
import { logger } from '../observability/logger';
import {
  applyPostgresMigrations,
  getPostgresMigrationStatus,
  type SqlQueryable,
} from './migrations';
import {
  safeJsonParse,
  type CreateScanRecordInput,
  type FindingQueryFilters,
  type PersistedScanRecord,
  type RateLimitConsumeResult,
  type ScanRepository,
  type StorageReadiness,
} from './scanRepository';

export interface PgPoolClientLike extends SqlQueryable {
  release: () => void;
}

export interface PgPoolLike extends SqlQueryable {
  connect: () => Promise<PgPoolClientLike>;
  end: () => Promise<void>;
}

function isPgPoolLike(
  val: PostgresConnectionSettings | PgPoolLike,
): val is PgPoolLike {
  return 'connect' in val && typeof (val as PgPoolLike).connect === 'function';
}

type PgScanRow = {
  scan_id: string;
  owner_workspace_id: string;
  project_name: string;
  source_type: ScanSourceType;
  mode: ScanMode;
  status: ScanStatus;
  created_at: string | Date;
  updated_at: string | Date;
  completed_at: string | Date | null;
  duration_ms: number | null;
  error_message: string | null;
  stages_json: string;
  project_json: string | null;
  coverage_json: string | null;
  engines_json: string | null;
  perspectives_json: string | null;
  severity_totals_json: string | null;
  verification_totals_json: string | null;
  code_quality_json: string | null;
  limitations_json: string | null;
  ai_available: boolean;
}

function toIsoString(val: string | Date | null | undefined): string {
  if (!val) return new Date().toISOString();
  return val instanceof Date ? val.toISOString() : String(val);
}

export function buildPgPoolConfig(settings: PostgresConnectionSettings): PoolConfig {
  const config: PoolConfig = {
    max: settings.poolMax,
    idleTimeoutMillis: settings.idleTimeoutMs,
    connectionTimeoutMillis: settings.connectionTimeoutMs,
    statement_timeout: settings.statementTimeoutMs,
  };

  if (settings.connectionString) {
    config.connectionString = settings.connectionString;
  } else {
    config.host = settings.host;
    config.port = settings.port;
    config.database = settings.database;
    config.user = settings.user;
    config.password = settings.password;
  }

  if (settings.sslMode === 'require' || settings.sslMode === 'verify-full') {
    config.ssl = {
      rejectUnauthorized: settings.sslMode === 'verify-full',
    };
  }

  return config;
}

export class PostgresScanRepository implements ScanRepository {
  private readonly pool: PgPoolLike;
  private readonly locationLabel: string;
  private closed = false;
  private initialized = false;
  private lastMigrationVersion: string | null = null;

  constructor(
    settingsOrPool: PostgresConnectionSettings | PgPoolLike,
    locationLabel?: string,
  ) {
    if (isPgPoolLike(settingsOrPool)) {
      this.pool = settingsOrPool;
      this.locationLabel = locationLabel || 'postgresql-pool';
    } else {
      const pool = new Pool(buildPgPoolConfig(settingsOrPool));
      // An idle client dropped by the server emits 'error'; unhandled, it kills the process.
      pool.on('error', (err) => logger.error('postgres_idle_client_error', { error: err.message }));
      this.pool = pool as unknown as PgPoolLike;
      this.locationLabel =
        locationLabel ||
        (settingsOrPool.cloudSqlConnectionName
          ? 'cloud-sql-unix-socket'
          : settingsOrPool.connectionString
            ? 'postgresql-database-url'
            : 'postgresql-tcp');
    }
  }

  async initialize(): Promise<void> {
    if (this.initialized) return;
    const status = await applyPostgresMigrations(this.pool);
    this.lastMigrationVersion = status.currentVersion;
    this.initialized = true;
  }

  private async runInTransaction<T>(fn: (client: PgPoolClientLike) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async isReady(): Promise<StorageReadiness> {
    if (this.closed) {
      return {
        ok: false,
        engine: 'postgresql',
        location: this.locationLabel,
        detail: 'PostgreSQL connection pool is closed.',
        migrationVersion: this.lastMigrationVersion,
      };
    }

    try {
      const res = await this.pool.query<{ ok: number }>('SELECT 1 AS ok');
      const migration = await getPostgresMigrationStatus(this.pool);
      this.lastMigrationVersion = migration.currentVersion;

      if (migration.pendingCount > 0) {
        return {
          ok: false,
          engine: 'postgresql',
          location: this.locationLabel,
          detail: `PostgreSQL reachable but ${migration.pendingCount} schema migration(s) are pending (${migration.pendingVersions.join(', ')}).`,
          migrationVersion: migration.currentVersion,
        };
      }

      return {
        ok: res.rows[0]?.ok === 1,
        engine: 'postgresql',
        location: this.locationLabel,
        detail: 'PostgreSQL storage connected and schema migrations are current.',
        migrationVersion: migration.currentVersion,
      };
    } catch (err) {
      return {
        ok: false,
        engine: 'postgresql',
        location: this.locationLabel,
        detail:
          err instanceof Error
            ? `PostgreSQL readiness check failed: ${err.message}`
            : 'PostgreSQL readiness check failed.',
        migrationVersion: this.lastMigrationVersion,
      };
    }
  }

  async getOrCreateWorkspaceByTokenHash(tokenHash: string): Promise<string> {
    const now = new Date().toISOString();
    const existing = await this.pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_sessions WHERE token_hash = $1',
      [tokenHash],
    );
    if (existing.rows[0]?.workspace_id) {
      await this.pool.query(
        'UPDATE workspace_sessions SET last_seen_at = $1 WHERE token_hash = $2',
        [now, tokenHash],
      );
      return existing.rows[0].workspace_id;
    }

    const workspaceId = crypto.randomUUID();
    const inserted = await this.pool.query<{ workspace_id: string }>(
      `INSERT INTO workspace_sessions (token_hash, workspace_id, created_at, last_seen_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (token_hash) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at
       RETURNING workspace_id`,
      [tokenHash, workspaceId, now, now],
    );
    return inserted.rows[0]?.workspace_id || workspaceId;
  }

  async findWorkspaceByTokenHash(tokenHash: string): Promise<string | null> {
    const existing = await this.pool.query<{ workspace_id: string }>(
      'SELECT workspace_id FROM workspace_sessions WHERE token_hash = $1',
      [tokenHash],
    );
    const workspaceId = existing.rows[0]?.workspace_id;
    if (!workspaceId) return null;

    await this.pool.query(
      'UPDATE workspace_sessions SET last_seen_at = $1 WHERE token_hash = $2',
      [new Date().toISOString(), tokenHash],
    );
    return workspaceId;
  }

  async createScan(input: CreateScanRecordInput): Promise<PersistedScanRecord> {
    const now = new Date().toISOString();
    const initialStatus: ScanStatus = input.initialStatus ?? 'running';
    await this.pool.query(
      `INSERT INTO scans (
        scan_id, owner_workspace_id, project_name, source_type, mode, status,
        created_at, updated_at, stages_json
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        input.scanId,
        input.ownerWorkspaceId,
        input.projectName,
        input.sourceType,
        input.mode,
        initialStatus,
        now,
        now,
        JSON.stringify(input.stages),
      ],
    );

    return {
      scanId: input.scanId,
      ownerWorkspaceId: input.ownerWorkspaceId,
      projectName: input.projectName,
      sourceType: input.sourceType,
      mode: input.mode,
      status: initialStatus,
      createdAt: now,
      updatedAt: now,
      stages: input.stages,
    };
  }

  async updateScanProgress(
    scanId: string,
    stages: ScanStageState[],
    status?: ScanStatus,
  ): Promise<void> {
    const now = new Date().toISOString();
    if (status) {
      await this.pool.query(
        'UPDATE scans SET stages_json = $1, status = $2, updated_at = $3 WHERE scan_id = $4',
        [JSON.stringify(stages), status, now, scanId],
      );
    } else {
      await this.pool.query(
        'UPDATE scans SET stages_json = $1, updated_at = $2 WHERE scan_id = $3',
        [JSON.stringify(stages), now, scanId],
      );
    }
  }

  async saveScanResult(scanId: string, result: ScanResult): Promise<void> {
    const now = new Date().toISOString();
    const reportMeta = {
      schemaVersion: 'sentinel-report-v1',
      uniqueFindingCount: result.findings.length,
      criticalCount: result.severityTotals.Critical ?? 0,
      highCount: result.severityTotals.High ?? 0,
      savedAt: now,
    };

    await this.runInTransaction(async (client) => {
      await client.query(
        `UPDATE scans SET
          project_name = $1,
          mode = $2,
          status = $3,
          updated_at = $4,
          completed_at = $5,
          duration_ms = $6,
          error_message = $7,
          stages_json = $8,
          project_json = $9,
          coverage_json = $10,
          engines_json = $11,
          perspectives_json = $12,
          severity_totals_json = $13,
          verification_totals_json = $14,
          code_quality_json = $15,
          limitations_json = $16,
          ai_available = $17,
          report_meta_json = $18
        WHERE scan_id = $19`,
        [
          result.project.projectName,
          result.mode,
          result.status,
          now,
          result.completedAt,
          result.durationMs,
          result.error ?? null,
          JSON.stringify(result.stages),
          JSON.stringify(result.project),
          JSON.stringify(result.coverage),
          JSON.stringify(result.engines),
          JSON.stringify(result.perspectives),
          JSON.stringify(result.severityTotals),
          JSON.stringify(result.verificationTotals),
          JSON.stringify(result.codeQualitySignals),
          JSON.stringify(result.limitations),
          Boolean(result.aiAvailable),
          JSON.stringify(reportMeta),
          scanId,
        ],
      );

      // Idempotent replace guarantees zero duplicate findings across retries
      await client.query('DELETE FROM scan_finding_perspectives WHERE scan_id = $1', [scanId]);
      await client.query('DELETE FROM scan_findings WHERE scan_id = $1', [scanId]);

      const seenIds = new Set<string>();
      for (let index = 0; index < result.findings.length; index++) {
        const finding = result.findings[index];
        if (seenIds.has(finding.id)) continue;
        seenIds.add(finding.id);

        await client.query(
          `INSERT INTO scan_findings (
            scan_id, finding_id, fingerprint, severity, confidence,
            verification_status, primary_file, primary_line, sort_order, finding_json
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
          ON CONFLICT (scan_id, finding_id) DO UPDATE SET
            fingerprint = EXCLUDED.fingerprint,
            severity = EXCLUDED.severity,
            confidence = EXCLUDED.confidence,
            verification_status = EXCLUDED.verification_status,
            primary_file = EXCLUDED.primary_file,
            primary_line = EXCLUDED.primary_line,
            sort_order = EXCLUDED.sort_order,
            finding_json = EXCLUDED.finding_json`,
          [
            scanId,
            finding.id,
            finding.fingerprint,
            finding.severity,
            finding.confidence,
            finding.verificationStatus,
            finding.primaryFile,
            finding.primaryLine,
            index,
            JSON.stringify(finding),
          ],
        );

        for (const mapping of finding.perspectives) {
          await client.query(
            `INSERT INTO scan_finding_perspectives (
              scan_id, finding_id, perspective_id, category_code
            ) VALUES ($1, $2, $3, $4)
            ON CONFLICT (scan_id, finding_id, perspective_id, category_code) DO NOTHING`,
            [scanId, finding.id, mapping.perspective, mapping.categoryCode],
          );
        }
      }
    });
  }

  async saveScanFailure(
    scanId: string,
    status: 'failed' | 'interrupted' | 'cancelled',
    error: string,
    stages: ScanStageState[],
    partialResult?: ScanResult,
  ): Promise<void> {
    if (partialResult) {
      await this.saveScanResult(scanId, {
        ...partialResult,
        status,
        error,
        stages,
      });
      return;
    }

    await this.pool.query(
      `UPDATE scans SET
        status = $1,
        error_message = $2,
        stages_json = $3,
        updated_at = $4
      WHERE scan_id = $5`,
      [status, error, JSON.stringify(stages), new Date().toISOString(), scanId],
    );
  }

  async markInFlightScansInterrupted(
    reason = 'Analysis was interrupted by a server restart before completion. Please start a new scan.',
  ): Promise<number> {
    return this.runInTransaction(async (client) => {
      const res = await client.query<{ scan_id: string; stages_json: string }>(
        `SELECT scan_id, stages_json FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling') ORDER BY scan_id FOR UPDATE`,
      );
      if (res.rows.length === 0) return 0;

      const now = new Date().toISOString();
      for (const row of res.rows) {
        const stages = safeJsonParse<ScanStageState[]>(row.stages_json) || [];
        const updatedStages = stages.map((stage) =>
          stage.status === 'running'
            ? { ...stage, status: 'failed' as const, detail: 'Interrupted by server restart' }
            : stage,
        );
        await client.query(
          `UPDATE scans SET status = 'interrupted', error_message = $1, stages_json = $2, updated_at = $3 WHERE scan_id = $4`,
          [reason, JSON.stringify(updatedStages), now, row.scan_id],
        );
      }
      return res.rows.length;
    });
  }

  async updateFindingAiEnrichment(
    scanId: string,
    findingId: string,
    aiEnriched: NonNullable<Finding['aiEnriched']>,
  ): Promise<boolean> {
    return this.runInTransaction(async (client) => {
      const scan = await client.query('SELECT scan_id FROM scans WHERE scan_id = $1 FOR UPDATE', [scanId]);
      if (!scan.rows.length) return false;
      const res = await client.query<{ finding_json: string }>(
        'SELECT finding_json FROM scan_findings WHERE scan_id = $1 AND finding_id = $2 FOR UPDATE',
        [scanId, findingId],
      );
      const raw = res.rows[0]?.finding_json;
      if (!raw) return false;
      const parsed = safeJsonParse<Finding>(raw);
      if (!parsed) return false;

      const updated: Finding = { ...parsed, aiEnriched };
      await client.query(
        'UPDATE scan_findings SET finding_json = $1 WHERE scan_id = $2 AND finding_id = $3',
        [JSON.stringify(updated), scanId, findingId],
      );
      await client.query('UPDATE scans SET updated_at = $1 WHERE scan_id = $2', [
        new Date().toISOString(),
        scanId,
      ]);
      return true;
    });
  }

  async updateFindingReview(scanId: string, findingId: string, review: NonNullable<Finding['review']>): Promise<boolean> {
    return this.runInTransaction(async (client) => {
      // Lock the scan before its finding, matching the scan-result save lock order.
      const scan = await client.query('SELECT scan_id FROM scans WHERE scan_id = $1 FOR UPDATE', [scanId]);
      if (!scan.rows.length) return false;
      const res = await client.query<{ finding_json: string }>(
        'SELECT finding_json FROM scan_findings WHERE scan_id = $1 AND finding_id = $2 FOR UPDATE',
        [scanId, findingId],
      );
      const finding = safeJsonParse<Finding>(res.rows[0]?.finding_json);
      if (!finding) return false;
      const updated = appendFindingReview(finding, review);
      await client.query('UPDATE scan_findings SET finding_json = $1 WHERE scan_id = $2 AND finding_id = $3',
        [JSON.stringify(updated), scanId, findingId]);
      await client.query('UPDATE scans SET updated_at = $1 WHERE scan_id = $2', [new Date().toISOString(), scanId]);
      return true;
    });
  }

  private async hydrateResult(row: PgScanRow): Promise<ScanResult | undefined> {
    const project = safeJsonParse<ProjectIntelligence>(row.project_json);
    const coverage = safeJsonParse<CoverageSummary>(row.coverage_json);
    const engines = safeJsonParse<EngineExecutionRecord[]>(row.engines_json);
    const perspectives = safeJsonParse<Record<ThreatPerspectiveId, PerspectiveSummary>>(
      row.perspectives_json,
    );
    const severityTotals = safeJsonParse<Record<Severity, number>>(row.severity_totals_json);
    const verificationTotals = safeJsonParse<Record<VerificationStatus, number>>(
      row.verification_totals_json,
    );
    if (!project || !coverage || !engines || !perspectives || !severityTotals || !verificationTotals) {
      return undefined;
    }

    const findings = await this.getScanFindings(row.scan_id);
    const stages = safeJsonParse<ScanStageState[]>(row.stages_json) || [];
    const codeQualitySignals = safeJsonParse<CodeQualitySignal[]>(row.code_quality_json) || [];
    const limitations = safeJsonParse<string[]>(row.limitations_json) || [];
    const resultStatus: ScanResult['status'] =
      row.status === 'completed' ||
      row.status === 'partial' ||
      row.status === 'failed' ||
      row.status === 'interrupted' ||
      row.status === 'cancelled'
        ? row.status
        : 'partial';

    return {
      scanId: row.scan_id,
      createdAt: toIsoString(row.created_at),
      completedAt: toIsoString(row.completed_at || row.updated_at),
      durationMs: row.duration_ms ?? 0,
      status: resultStatus,
      error: row.error_message || undefined,
      mode: row.mode,
      languageMode: coverage.languageSelection?.selectedMode,
      languageSelection: coverage.languageSelection,
      project,
      findings,
      codeQualitySignals,
      severityTotals,
      verificationTotals,
      perspectives,
      engines,
      stages,
      coverage,
      limitations,
      aiAvailable: Boolean(row.ai_available),
    };
  }

  async getScan(scanId: string): Promise<PersistedScanRecord | null> {
    const res = await this.pool.query<PgScanRow>('SELECT * FROM scans WHERE scan_id = $1', [scanId]);
    const row = res.rows[0];
    if (!row) return null;

    const stages = safeJsonParse<ScanStageState[]>(row.stages_json) || [];
    const result = await this.hydrateResult(row);

    return {
      scanId: row.scan_id,
      ownerWorkspaceId: row.owner_workspace_id,
      projectName: row.project_name,
      sourceType: row.source_type,
      mode: row.mode,
      status: row.status,
      createdAt: toIsoString(row.created_at),
      updatedAt: toIsoString(row.updated_at),
      completedAt: row.completed_at ? toIsoString(row.completed_at) : undefined,
      durationMs: row.duration_ms ?? undefined,
      stages,
      result,
      error: row.error_message || undefined,
    };
  }

  async listScansByOwner(ownerWorkspaceId: string, limit = 15): Promise<ScanSummaryItem[]> {
    const res = await this.pool.query<{
      scan_id: string;
      project_name: string;
      source_type: ScanSourceType;
      mode: ScanMode;
      status: ScanStatus;
      created_at: string | Date;
      completed_at: string | Date | null;
      severity_totals_json: string | null;
      report_meta_json: string | null;
    }>(
      `SELECT scan_id, project_name, source_type, mode, status, created_at, completed_at, severity_totals_json, report_meta_json
       FROM scans
       WHERE owner_workspace_id = $1
       ORDER BY created_at DESC
       LIMIT $2`,
      [ownerWorkspaceId, Math.max(1, Math.min(50, limit))],
    );

    return res.rows.map((row) => {
      const meta = safeJsonParse<{
        uniqueFindingCount?: number;
        criticalCount?: number;
        highCount?: number;
      }>(row.report_meta_json);
      const sev = safeJsonParse<Record<Severity, number>>(row.severity_totals_json);
      const totalFromSev = sev
        ? Object.values(sev).reduce((sum, n) => sum + (typeof n === 'number' ? n : 0), 0)
        : 0;
      return {
        scanId: row.scan_id,
        projectName: row.project_name,
        sourceType: row.source_type,
        mode: row.mode,
        status: row.status,
        createdAt: toIsoString(row.created_at),
        completedAt: row.completed_at ? toIsoString(row.completed_at) : undefined,
        uniqueFindingCount: meta?.uniqueFindingCount ?? totalFromSev,
        criticalCount: meta?.criticalCount ?? sev?.Critical ?? 0,
        highCount: meta?.highCount ?? sev?.High ?? 0,
      };
    });
  }

  async getScanFindings(scanId: string, filters?: FindingQueryFilters): Promise<Finding[]> {
    const params: unknown[] = [];
    let paramIdx = 1;
    let join = '';

    if (filters?.perspective) {
      const pScan = `$${paramIdx++}`;
      const pPersp = `$${paramIdx++}`;
      params.push(scanId, filters.perspective);
      join = `INNER JOIN (SELECT DISTINCT scan_id, finding_id FROM scan_finding_perspectives WHERE scan_id = ${pScan} AND perspective_id = ${pPersp}) p ON p.scan_id = f.scan_id AND p.finding_id = f.finding_id`;
    }

    const where: string[] = [`f.scan_id = $${paramIdx++}`];
    params.push(scanId);

    if (filters?.severity) {
      where.push(`f.severity = $${paramIdx++}`);
      params.push(filters.severity);
    }
    if (filters?.verificationStatus) {
      where.push(`f.verification_status = $${paramIdx++}`);
      params.push(filters.verificationStatus);
    }

    const sql = `SELECT f.finding_json FROM scan_findings f ${join} WHERE ${where.join(' AND ')} ORDER BY f.sort_order ASC`;
    const res = await this.pool.query<{ finding_json: string }>(sql, params);
    const findings: Finding[] = [];
    for (const row of res.rows) {
      const parsed = safeJsonParse<Finding>(row.finding_json);
      if (parsed) findings.push(parsed);
    }
    return findings;
  }

  async getFinding(scanId: string, findingId: string): Promise<Finding | null> {
    const res = await this.pool.query<{ finding_json: string }>(
      'SELECT finding_json FROM scan_findings WHERE scan_id = $1 AND finding_id = $2',
      [scanId, findingId],
    );
    const raw = res.rows[0]?.finding_json;
    if (!raw) return null;
    return safeJsonParse<Finding>(raw) || null;
  }

  async getScanCoverage(scanId: string): Promise<CoverageSummary | null> {
    const res = await this.pool.query<{ coverage_json: string | null }>(
      'SELECT coverage_json FROM scans WHERE scan_id = $1',
      [scanId],
    );
    const raw = res.rows[0]?.coverage_json;
    if (!raw) return null;
    return safeJsonParse<CoverageSummary>(raw) || null;
  }

  async countActiveScans(ownerWorkspaceId?: string): Promise<number> {
    if (ownerWorkspaceId) {
      const res = await this.pool.query<{ cnt: string | number }>(
        `SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling') AND owner_workspace_id = $1`,
        [ownerWorkspaceId],
      );
      return Number(res.rows[0]?.cnt ?? 0);
    }
    const res = await this.pool.query<{ cnt: string | number }>(
      `SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling')`,
    );
    return Number(res.rows[0]?.cnt ?? 0);
  }

  async deleteScan(scanId: string): Promise<boolean> {
    const res = await this.pool.query('DELETE FROM scans WHERE scan_id = $1', [scanId]);
    return (res.rowCount ?? 0) > 0;
  }

  async deleteExpiredScans(retentionMs: number, maxStoredScans: number): Promise<number> {
    const cutoffIso = new Date(Date.now() - Math.max(0, retentionMs)).toISOString();
    return this.runInTransaction(async (client) => {
      const expiredRes = await client.query(
        `DELETE FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling') AND updated_at < $1`,
        [cutoffIso],
      );
      let deleted = expiredRes.rowCount ?? 0;

      const countRes = await client.query<{ cnt: string | number }>(
        `SELECT COUNT(*) AS cnt FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling')`,
      );
      const nonRunningCount = Number(countRes.rows[0]?.cnt ?? 0);

      if (maxStoredScans > 0 && nonRunningCount > maxStoredScans) {
        const overflow = nonRunningCount - maxStoredScans;
        const overflowRes = await client.query(
          `DELETE FROM scans WHERE scan_id IN (
            SELECT scan_id FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling') ORDER BY updated_at ASC LIMIT $1
          )`,
          [overflow],
        );
        deleted += overflowRes.rowCount ?? 0;
      }

      // Clean up stale rate-limit buckets older than 2 hours
      const staleBucketCutoff = new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString();
      await client
        .query('DELETE FROM rate_limit_buckets WHERE updated_at < $1', [staleBucketCutoff])
        .catch(() => {});

      return deleted;
    });
  }

  /**
   * Multi-instance shared fixed/sliding-window rate limiter backed by PostgreSQL.
   * Ensures Cloud Run horizontal replicas enforce consistent per-workspace limits.
   */
  async consumeRateLimitBucket(
    bucketKey: string,
    windowMs: number,
    maxRequests: number,
  ): Promise<RateLimitConsumeResult> {
    const now = Date.now();
    const res = await this.pool.query<{ window_start_ms: string | number; request_count: number }>(
      `INSERT INTO rate_limit_buckets (bucket_key, window_start_ms, request_count, updated_at)
       VALUES ($1, $2, 1, NOW())
       ON CONFLICT (bucket_key) DO UPDATE SET
         window_start_ms = CASE
           WHEN ($2 - rate_limit_buckets.window_start_ms) >= $3 THEN $2
           ELSE rate_limit_buckets.window_start_ms
         END,
         request_count = CASE
           WHEN ($2 - rate_limit_buckets.window_start_ms) >= $3 THEN 1
           ELSE rate_limit_buckets.request_count + 1
         END,
         updated_at = NOW()
       RETURNING window_start_ms, request_count`,
      [bucketKey, now, windowMs],
    );

    const row = res.rows[0];
    const windowStart = Number(row?.window_start_ms ?? now);
    const count = Number(row?.request_count ?? 1);
    const allowed = count <= maxRequests;
    const retryAfterSec = allowed
      ? 0
      : Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000));

    return { allowed, retryAfterSec, count };
  }

  async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      await this.pool.end();
    }
  }
}
