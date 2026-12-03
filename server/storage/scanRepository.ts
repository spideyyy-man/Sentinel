import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import type {
  CodeQualitySignal,
  CoverageSummary,
  EngineExecutionRecord,
  Finding,
  PerspectiveSummary,
  ProjectIntelligence,
  RemediationVerificationResult,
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
import { SENTINEL_SCHEMA_VERSION } from './sqliteBackupManager';
import { appendFindingReview } from '../../shared/findingReview';

export interface CreateScanRecordInput {
  scanId: string;
  ownerWorkspaceId: string;
  projectName: string;
  sourceType: ScanSourceType;
  mode: ScanMode;
  stages: ScanStageState[];
  initialStatus?: ScanStatus;
}

export interface PersistedScanRecord {
  scanId: string;
  ownerWorkspaceId: string;
  projectName: string;
  sourceType: ScanSourceType;
  mode: ScanMode;
  status: ScanStatus;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  durationMs?: number;
  stages: ScanStageState[];
  result?: ScanResult;
  error?: string;
}

export interface FindingQueryFilters {
  perspective?: ThreatPerspectiveId;
  severity?: Severity;
  verificationStatus?: VerificationStatus;
}

export interface StorageReadiness {
  ok: boolean;
  engine: 'sqlite-wal' | 'postgresql' | 'unconfigured';
  location: string;
  detail: string;
  migrationVersion?: string | null;
}

export interface RateLimitConsumeResult {
  allowed: boolean;
  retryAfterSec: number;
  count: number;
}

export interface ScanRepository {
  initialize?(): Promise<void>;
  isReady(): Promise<StorageReadiness>;
  getOrCreateWorkspaceByTokenHash(tokenHash: string): Promise<string>;
  findWorkspaceByTokenHash(tokenHash: string): Promise<string | null>;
  createScan(input: CreateScanRecordInput): Promise<PersistedScanRecord>;
  updateScanProgress(scanId: string, stages: ScanStageState[], status?: ScanStatus): Promise<void>;
  saveScanResult(scanId: string, result: ScanResult): Promise<void>;
  saveScanFailure(
    scanId: string,
    status: 'failed' | 'interrupted' | 'cancelled',
    error: string,
    stages: ScanStageState[],
    partialResult?: ScanResult,
  ): Promise<void>;
  markInFlightScansInterrupted(reason?: string): Promise<number>;
  updateFindingAiEnrichment(
    scanId: string,
    findingId: string,
    aiEnriched: NonNullable<Finding['aiEnriched']>,
  ): Promise<boolean>;
  updateFindingReview?(scanId: string, findingId: string, review: NonNullable<Finding['review']>): Promise<boolean>;
  getScan(scanId: string): Promise<PersistedScanRecord | null>;
  listScansByOwner(ownerWorkspaceId: string, limit?: number): Promise<ScanSummaryItem[]>;
  getScanFindings(scanId: string, filters?: FindingQueryFilters): Promise<Finding[]>;
  getFinding(scanId: string, findingId: string): Promise<Finding | null>;
  getScanCoverage(scanId: string): Promise<CoverageSummary | null>;
  countActiveScans(ownerWorkspaceId?: string): Promise<number>;
  deleteScan(scanId: string): Promise<boolean>;
  deleteExpiredScans(retentionMs: number, maxStoredScans: number): Promise<number>;
  consumeRateLimitBucket?(
    bucketKey: string,
    windowMs: number,
    maxRequests: number,
  ): Promise<RateLimitConsumeResult>;
  saveRemediationVerification?(
    scanId: string,
    findingId: string,
    verification: RemediationVerificationResult,
  ): Promise<boolean>;
  getRemediationHistory?(
    scanId: string,
    findingId?: string,
  ): Promise<{ id: string; scanId: string; findingId: string; status: string; createdAt: string; verification: RemediationVerificationResult }[]>;
  getPreference?(key: string): Promise<string | null>;
  setPreference?(key: string, value: string): Promise<void>;
  getDatabasePath?(): string;
  reopen?(): Promise<void>;
  close(): Promise<void>;
}

interface ScanRow {
  scan_id: string;
  owner_workspace_id: string;
  project_name: string;
  source_type: ScanSourceType;
  mode: ScanMode;
  status: ScanStatus;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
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
  ai_available: number;
}

export function safeJsonParse<T>(raw: string | null | undefined): T | undefined {
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

/**
 * Performs a WAL-safe, consistent SQLite online backup using SQLite's VACUUM INTO command.
 * Never copies raw .sqlite/.wal files while writes are active.
 */
export function backupSqliteDatabase(sourceDbPath: string, destinationPath: string): void {
  const resolvedSource = path.resolve(sourceDbPath);
  const resolvedDest = path.resolve(destinationPath);
  if (resolvedSource === resolvedDest) {
    throw new Error('Backup destination path must differ from the source SQLite database path.');
  }
  fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
  if (fs.existsSync(resolvedDest)) {
    fs.unlinkSync(resolvedDest);
  }
  const db = new DatabaseSync(resolvedSource, { readOnly: true });
  try {
    const escapedDest = resolvedDest.replace(/'/g, "''");
    db.exec(`VACUUM INTO '${escapedDest}'`);
  } finally {
    db.close();
  }
}

export class SqliteScanRepository implements ScanRepository {
  private db: DatabaseSync;
  private readonly dbPath: string;
  private closed = false;

  constructor(dbPath?: string) {
    this.dbPath = dbPath || process.env.SENTINEL_DB_PATH || path.join(process.cwd(), 'data', 'sentinel.sqlite');
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
  }

  async initialize(): Promise<void> {
    // Schema already initialized synchronously in constructor
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspace_sessions (
        token_hash TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        owner_workspace_id TEXT NOT NULL,
        project_name TEXT NOT NULL,
        source_type TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT,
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
        ai_available INTEGER NOT NULL DEFAULT 0,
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

      CREATE TABLE IF NOT EXISTS remediation_history (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        verification_json TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS app_preferences (
        pref_key TEXT PRIMARY KEY,
        pref_value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_scans_owner_created ON scans(owner_workspace_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_scans_status_updated ON scans(status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON scan_findings(scan_id, severity, verification_status);
      CREATE INDEX IF NOT EXISTS idx_finding_persp ON scan_finding_perspectives(scan_id, perspective_id);
      CREATE INDEX IF NOT EXISTS idx_remediation_scan_finding ON remediation_history(scan_id, finding_id, created_at DESC);
    `);

    const now = new Date().toISOString();
    const recordMigration = this.db.prepare(
      `INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
    );
    recordMigration.run('001', 'initial_schema', now);
    recordMigration.run('002', 'remediation_history_and_local_preferences', now);
  }

  getDatabasePath(): string {
    return this.dbPath;
  }

  async reopen(): Promise<void> {
    if (!this.closed) {
      await this.close();
    }
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.closed = false;
    this.initSchema();
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      this.db.exec('COMMIT');
      return value;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure if connection already aborted
      }
      throw err;
    }
  }

  private getLatestMigrationVersion(): string {
    try {
      const row = this.db
        .prepare('SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1')
        .get() as { version?: string } | undefined;
      return row?.version || SENTINEL_SCHEMA_VERSION;
    } catch {
      return '001';
    }
  }

  async isReady(): Promise<StorageReadiness> {
    if (this.closed) {
      return {
        ok: false,
        engine: 'sqlite-wal',
        location: this.dbPath === ':memory:' ? 'in-memory' : 'local-sqlite',
        detail: 'SQLite storage connection is closed.',
        migrationVersion: SENTINEL_SCHEMA_VERSION,
      };
    }
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok?: number } | undefined;
      const version = this.getLatestMigrationVersion();
      return {
        ok: row?.ok === 1,
        engine: 'sqlite-wal',
        location: this.dbPath === ':memory:' ? 'in-memory' : 'local-sqlite',
        detail:
          this.dbPath === ':memory:'
            ? 'In-memory SQLite test database ready.'
            : 'Single-instance SQLite WAL storage ready (local disk; not shared across multi-instance deployments).',
        migrationVersion: version,
      };
    } catch (err) {
      return {
        ok: false,
        engine: 'sqlite-wal',
        location: this.dbPath === ':memory:' ? 'in-memory' : 'local-sqlite',
        detail: err instanceof Error ? err.message : 'SQLite readiness probe failed.',
        migrationVersion: SENTINEL_SCHEMA_VERSION,
      };
    }
  }

  async getOrCreateWorkspaceByTokenHash(tokenHash: string): Promise<string> {
    const now = new Date().toISOString();
    const existing = this.db
      .prepare('SELECT workspace_id FROM workspace_sessions WHERE token_hash = ?')
      .get(tokenHash) as { workspace_id?: string } | undefined;

    if (existing?.workspace_id) {
      this.db
        .prepare('UPDATE workspace_sessions SET last_seen_at = ? WHERE token_hash = ?')
        .run(now, tokenHash);
      return existing.workspace_id;
    }

    const workspaceId = crypto.randomUUID();
    this.db
      .prepare(
        'INSERT INTO workspace_sessions (token_hash, workspace_id, created_at, last_seen_at) VALUES (?, ?, ?, ?)',
      )
      .run(tokenHash, workspaceId, now, now);
    return workspaceId;
  }

  async findWorkspaceByTokenHash(tokenHash: string): Promise<string | null> {
    const existing = this.db
      .prepare('SELECT workspace_id FROM workspace_sessions WHERE token_hash = ?')
      .get(tokenHash) as { workspace_id?: string } | undefined;
    if (!existing?.workspace_id) return null;
    this.db
      .prepare('UPDATE workspace_sessions SET last_seen_at = ? WHERE token_hash = ?')
      .run(new Date().toISOString(), tokenHash);
    return existing.workspace_id;
  }

  async createScan(input: CreateScanRecordInput): Promise<PersistedScanRecord> {
    const now = new Date().toISOString();
    const initialStatus: ScanStatus = input.initialStatus ?? 'running';
    this.db
      .prepare(
        `INSERT INTO scans (
          scan_id, owner_workspace_id, project_name, source_type, mode, status,
          created_at, updated_at, stages_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.scanId,
        input.ownerWorkspaceId,
        input.projectName,
        input.sourceType,
        input.mode,
        initialStatus,
        now,
        now,
        JSON.stringify(input.stages),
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
      this.db
        .prepare('UPDATE scans SET stages_json = ?, status = ?, updated_at = ? WHERE scan_id = ?')
        .run(JSON.stringify(stages), status, now, scanId);
    } else {
      this.db
        .prepare('UPDATE scans SET stages_json = ?, updated_at = ? WHERE scan_id = ?')
        .run(JSON.stringify(stages), now, scanId);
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

    this.runInTransaction(() => {
      this.db
        .prepare(
          `UPDATE scans SET
            project_name = ?,
            mode = ?,
            status = ?,
            updated_at = ?,
            completed_at = ?,
            duration_ms = ?,
            error_message = ?,
            stages_json = ?,
            project_json = ?,
            coverage_json = ?,
            engines_json = ?,
            perspectives_json = ?,
            severity_totals_json = ?,
            verification_totals_json = ?,
            code_quality_json = ?,
            limitations_json = ?,
            ai_available = ?,
            report_meta_json = ?
          WHERE scan_id = ?`,
        )
        .run(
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
          result.aiAvailable ? 1 : 0,
          JSON.stringify(reportMeta),
          scanId,
        );

      // Idempotent replace guarantees zero duplicate findings on retry or repeated save
      this.db.prepare('DELETE FROM scan_finding_perspectives WHERE scan_id = ?').run(scanId);
      this.db.prepare('DELETE FROM scan_findings WHERE scan_id = ?').run(scanId);

      const insertFinding = this.db.prepare(
        `INSERT OR REPLACE INTO scan_findings (
          scan_id, finding_id, fingerprint, severity, confidence,
          verification_status, primary_file, primary_line, sort_order, finding_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const insertMapping = this.db.prepare(
        `INSERT OR IGNORE INTO scan_finding_perspectives (
          scan_id, finding_id, perspective_id, category_code
        ) VALUES (?, ?, ?, ?)`,
      );

      const seenIds = new Set<string>();
      result.findings.forEach((finding, index) => {
        if (seenIds.has(finding.id)) return;
        seenIds.add(finding.id);

        insertFinding.run(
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
        );

        for (const mapping of finding.perspectives) {
          insertMapping.run(scanId, finding.id, mapping.perspective, mapping.categoryCode);
        }
      });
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

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE scans SET
          status = ?,
          error_message = ?,
          stages_json = ?,
          updated_at = ?
        WHERE scan_id = ?`,
      )
      .run(status, error, JSON.stringify(stages), now, scanId);
  }

  async markInFlightScansInterrupted(
    reason = 'Analysis was interrupted by a server restart before completion. Please start a new scan.',
  ): Promise<number> {
    const now = new Date().toISOString();
    // Acquire the transaction before selecting unfinished records.
    return this.runInTransaction(() => {
      const rows = this.db
        .prepare(
          `SELECT scan_id, status, stages_json FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling')`,
        )
        .all() as { scan_id: string; status: ScanStatus; stages_json: string }[];
      if (rows.length === 0) return 0;
      const updateStmt = this.db.prepare(
        `UPDATE scans SET status = 'interrupted', error_message = ?, stages_json = ?, updated_at = ? WHERE scan_id = ?`,
      );
      for (const row of rows) {
        const stages = safeJsonParse<ScanStageState[]>(row.stages_json) || [];
        const updatedStages = stages.map((stage) =>
          stage.status === 'running'
            ? { ...stage, status: 'failed' as const, detail: 'Interrupted by server restart' }
            : stage,
        );
        updateStmt.run(reason, JSON.stringify(updatedStages), now, row.scan_id);
      }
      return rows.length;
    });
  }

  async updateFindingAiEnrichment(
    scanId: string,
    findingId: string,
    aiEnriched: NonNullable<Finding['aiEnriched']>,
  ): Promise<boolean> {
    const row = this.db
      .prepare('SELECT finding_json FROM scan_findings WHERE scan_id = ? AND finding_id = ?')
      .get(scanId, findingId) as { finding_json?: string } | undefined;

    if (!row?.finding_json) return false;
    const parsed = safeJsonParse<Finding>(row.finding_json);
    if (!parsed) return false;

    const updated: Finding = { ...parsed, aiEnriched };
    this.db
      .prepare('UPDATE scan_findings SET finding_json = ? WHERE scan_id = ? AND finding_id = ?')
      .run(JSON.stringify(updated), scanId, findingId);
    this.db
      .prepare('UPDATE scans SET updated_at = ? WHERE scan_id = ?')
      .run(new Date().toISOString(), scanId);
    return true;
  }

  async updateFindingReview(scanId: string, findingId: string, review: NonNullable<Finding['review']>): Promise<boolean> {
    return this.runInTransaction(() => {
      const row = this.db.prepare('SELECT finding_json FROM scan_findings WHERE scan_id = ? AND finding_id = ?').get(scanId, findingId) as { finding_json?: string } | undefined;
      const finding = safeJsonParse<Finding>(row?.finding_json);
      if (!finding) return false;
      const updated = appendFindingReview(finding, review);
      this.db.prepare('UPDATE scan_findings SET finding_json = ? WHERE scan_id = ? AND finding_id = ?').run(JSON.stringify(updated), scanId, findingId);
      this.db.prepare('UPDATE scans SET updated_at = ? WHERE scan_id = ?').run(new Date().toISOString(), scanId);
      return true;
    });
  }

  async saveRemediationVerification(
    scanId: string,
    findingId: string,
    verification: RemediationVerificationResult,
  ): Promise<boolean> {
    const now = new Date().toISOString();
    return this.runInTransaction(() => {
      const row = this.db
        .prepare('SELECT finding_json FROM scan_findings WHERE scan_id = ? AND finding_id = ?')
        .get(scanId, findingId) as { finding_json?: string } | undefined;
      if (!row?.finding_json) return false;

      const parsed = safeJsonParse<Finding>(row.finding_json);
      if (!parsed) return false;

      const updated: Finding = { ...parsed, remediationVerification: verification };
      this.db
        .prepare('UPDATE scan_findings SET finding_json = ? WHERE scan_id = ? AND finding_id = ?')
        .run(JSON.stringify(updated), scanId, findingId);

      this.db
        .prepare(
          `INSERT INTO remediation_history (id, scan_id, finding_id, status, created_at, verification_json)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          crypto.randomUUID(),
          scanId,
          findingId,
          verification.status,
          now,
          JSON.stringify(verification),
        );

      this.db.prepare('UPDATE scans SET updated_at = ? WHERE scan_id = ?').run(now, scanId);
      return true;
    });
  }

  async getRemediationHistory(
    scanId: string,
    findingId?: string,
  ): Promise<{ id: string; scanId: string; findingId: string; status: string; createdAt: string; verification: RemediationVerificationResult }[]> {
    const rows = findingId
      ? (this.db
          .prepare(
            `SELECT id, scan_id, finding_id, status, created_at, verification_json
             FROM remediation_history
             WHERE scan_id = ? AND finding_id = ?
             ORDER BY created_at DESC`,
          )
          .all(scanId, findingId) as {
          id: string;
          scan_id: string;
          finding_id: string;
          status: string;
          created_at: string;
          verification_json: string;
        }[])
      : (this.db
          .prepare(
            `SELECT id, scan_id, finding_id, status, created_at, verification_json
             FROM remediation_history
             WHERE scan_id = ?
             ORDER BY created_at DESC`,
          )
          .all(scanId) as {
          id: string;
          scan_id: string;
          finding_id: string;
          status: string;
          created_at: string;
          verification_json: string;
        }[]);

    const out: {
      id: string;
      scanId: string;
      findingId: string;
      status: string;
      createdAt: string;
      verification: RemediationVerificationResult;
    }[] = [];
    for (const r of rows) {
      const parsed = safeJsonParse<RemediationVerificationResult>(r.verification_json);
      if (parsed) {
        out.push({
          id: r.id,
          scanId: r.scan_id,
          findingId: r.finding_id,
          status: r.status,
          createdAt: r.created_at,
          verification: parsed,
        });
      }
    }
    return out;
  }

  async getPreference(key: string): Promise<string | null> {
    const row = this.db
      .prepare('SELECT pref_value FROM app_preferences WHERE pref_key = ?')
      .get(key) as { pref_value?: string } | undefined;
    return row?.pref_value ?? null;
  }

  async setPreference(key: string, value: string): Promise<void> {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO app_preferences (pref_key, pref_value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(pref_key) DO UPDATE SET pref_value = excluded.pref_value, updated_at = excluded.updated_at`,
      )
      .run(key, value, now);
  }

  private getScanFindingsSync(scanId: string, filters?: FindingQueryFilters): Finding[] {
    const where: string[] = ['f.scan_id = ?'];
    const params: (string | number)[] = [scanId];
    let join = '';

    if (filters?.perspective) {
      join =
        'INNER JOIN (SELECT DISTINCT scan_id, finding_id FROM scan_finding_perspectives WHERE scan_id = ? AND perspective_id = ?) p ON p.scan_id = f.scan_id AND p.finding_id = f.finding_id';
      params.unshift(scanId, filters.perspective);
    }
    if (filters?.severity) {
      where.push('f.severity = ?');
      params.push(filters.severity);
    }
    if (filters?.verificationStatus) {
      where.push('f.verification_status = ?');
      params.push(filters.verificationStatus);
    }

    const sql = `SELECT f.finding_json FROM scan_findings f ${join} WHERE ${where.join(' AND ')} ORDER BY f.sort_order ASC`;
    const rows = this.db.prepare(sql).all(...params) as { finding_json: string }[];
    const findings: Finding[] = [];
    for (const row of rows) {
      const parsed = safeJsonParse<Finding>(row.finding_json);
      if (parsed) findings.push(parsed);
    }
    return findings;
  }

  private hydrateResult(row: ScanRow): ScanResult | undefined {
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

    const findings = this.getScanFindingsSync(row.scan_id);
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
      createdAt: row.created_at,
      completedAt: row.completed_at || row.updated_at,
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
    const row = this.db
      .prepare('SELECT * FROM scans WHERE scan_id = ?')
      .get(scanId) as ScanRow | undefined;
    if (!row) return null;

    const stages = safeJsonParse<ScanStageState[]>(row.stages_json) || [];
    const result = this.hydrateResult(row);

    return {
      scanId: row.scan_id,
      ownerWorkspaceId: row.owner_workspace_id,
      projectName: row.project_name,
      sourceType: row.source_type,
      mode: row.mode,
      status: row.status,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      completedAt: row.completed_at || undefined,
      durationMs: row.duration_ms ?? undefined,
      stages,
      result,
      error: row.error_message || undefined,
    };
  }

  async listScansByOwner(ownerWorkspaceId: string, limit = 15): Promise<ScanSummaryItem[]> {
    const rows = this.db
      .prepare(
        `SELECT scan_id, project_name, source_type, mode, status, created_at, completed_at, severity_totals_json, report_meta_json
         FROM scans
         WHERE owner_workspace_id = ?
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .all(ownerWorkspaceId, Math.max(1, Math.min(50, limit))) as {
      scan_id: string;
      project_name: string;
      source_type: ScanSourceType;
      mode: ScanMode;
      status: ScanStatus;
      created_at: string;
      completed_at: string | null;
      severity_totals_json: string | null;
      report_meta_json: string | null;
    }[];

    return rows.map((row) => {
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
        createdAt: row.created_at,
        completedAt: row.completed_at || undefined,
        uniqueFindingCount: meta?.uniqueFindingCount ?? totalFromSev,
        criticalCount: meta?.criticalCount ?? sev?.Critical ?? 0,
        highCount: meta?.highCount ?? sev?.High ?? 0,
      };
    });
  }

  async getScanFindings(scanId: string, filters?: FindingQueryFilters): Promise<Finding[]> {
    return this.getScanFindingsSync(scanId, filters);
  }

  async getFinding(scanId: string, findingId: string): Promise<Finding | null> {
    const row = this.db
      .prepare('SELECT finding_json FROM scan_findings WHERE scan_id = ? AND finding_id = ?')
      .get(scanId, findingId) as { finding_json?: string } | undefined;
    if (!row?.finding_json) return null;
    return safeJsonParse<Finding>(row.finding_json) || null;
  }

  async getScanCoverage(scanId: string): Promise<CoverageSummary | null> {
    const row = this.db
      .prepare('SELECT coverage_json FROM scans WHERE scan_id = ?')
      .get(scanId) as { coverage_json?: string | null } | undefined;
    if (!row?.coverage_json) return null;
    return safeJsonParse<CoverageSummary>(row.coverage_json) || null;
  }

  async countActiveScans(ownerWorkspaceId?: string): Promise<number> {
    if (ownerWorkspaceId) {
      const row = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling') AND owner_workspace_id = ?`,
        )
        .get(ownerWorkspaceId) as { cnt?: number } | undefined;
      return row?.cnt ?? 0;
    }
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling')`,
      )
      .get() as { cnt?: number } | undefined;
    return row?.cnt ?? 0;
  }

  async deleteScan(scanId: string): Promise<boolean> {
    const res = this.db.prepare('DELETE FROM scans WHERE scan_id = ?').run(scanId);
    return Number(res.changes) > 0;
  }

  async deleteExpiredScans(retentionMs: number, maxStoredScans: number): Promise<number> {
    const cutoffIso = new Date(Date.now() - Math.max(0, retentionMs)).toISOString();
    return this.runInTransaction(() => {
      // Never delete actively running/queued/initializing/cancelling scans
      const expiredRes = this.db
        .prepare(
          `DELETE FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling') AND updated_at < ?`,
        )
        .run(cutoffIso);
      let deleted = Number(expiredRes.changes);

      const countRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling')`,
        )
        .get() as { cnt?: number } | undefined;
      const nonRunningCount = countRow?.cnt ?? 0;

      if (maxStoredScans > 0 && nonRunningCount > maxStoredScans) {
        const overflow = nonRunningCount - maxStoredScans;
        const overflowRes = this.db
          .prepare(
            `DELETE FROM scans WHERE scan_id IN (
              SELECT scan_id FROM scans WHERE status NOT IN ('queued', 'initializing', 'running', 'cancelling') ORDER BY updated_at ASC LIMIT ?
            )`,
          )
          .run(overflow);
        deleted += Number(overflowRes.changes);
      }

      return deleted;
    });
  }

  async close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}
