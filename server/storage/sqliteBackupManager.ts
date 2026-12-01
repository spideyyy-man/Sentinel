import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';

export const SENTINEL_APP_VERSION = '1.0.0';
export const SENTINEL_SCHEMA_VERSION = '002';
export const DEFAULT_BACKUP_RETENTION = 10;

const SQLITE_HEADER_MAGIC = Buffer.from('SQLite format 3\0', 'ascii');
const SAFE_BACKUP_FILENAME_RE = /^[A-Za-z0-9._-]+\.sqlite$/;
const REQUIRED_TABLES = [
  'workspace_sessions',
  'scans',
  'scan_findings',
  'scan_finding_perspectives',
];

export interface BackupTableCounts {
  workspaces: number;
  scans: number;
  findings: number;
  remediationHistory: number;
  preferences: number;
}

export interface BackupMetadata {
  filename: string;
  backupPath: string;
  metaPath: string;
  createdAt: string;
  appVersion: string;
  schemaVersion: string;
  sourceDbName: string;
  sizeBytes: number;
  sha256: string;
  integrityCheck: 'ok';
  foreignKeyIssues: number;
  isRecoveryBackup: boolean;
  counts: BackupTableCounts;
}

export interface BackupVerificationResult {
  valid: boolean;
  backupPath: string;
  exists: boolean;
  sizeBytes: number;
  sha256: string | null;
  checksumMatched: boolean | null;
  integrityOk: boolean;
  foreignKeyIssues: number;
  schemaVersion: string | null;
  schemaCompatible: boolean;
  counts: BackupTableCounts | null;
  errors: string[];
  metadata?: BackupMetadata;
}

export interface CreateBackupOptions {
  backupDir?: string;
  retentionCount?: number;
  prefix?: string;
  isRecoveryBackup?: boolean;
}

export interface RestoreBackupOptions {
  backupDir?: string;
  beforeReplace?: () => Promise<void> | void;
  afterReplace?: () => Promise<void> | void;
}

export interface RestoreBackupResult {
  restored: boolean;
  backupPath: string;
  targetDbPath: string;
  recoveryBackup: BackupMetadata | null;
  postRestoreVerification: BackupVerificationResult;
  rolledBack: boolean;
}

export interface DatabaseIntegrityReport {
  dbPath: string;
  exists: boolean;
  sizeBytes: number;
  walSizeBytes: number;
  shmSizeBytes: number;
  journalMode: string;
  foreignKeysEnabled: boolean;
  integrityOk: boolean;
  integrityMessages: string[];
  foreignKeyIssues: number;
  schemaVersion: string;
  counts: BackupTableCounts;
}

function sha256File(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const buf = fs.readFileSync(filePath);
  hash.update(buf);
  return hash.digest('hex');
}

function formatBackupTimestamp(date = new Date()): string {
  return date.toISOString().replace(/[:.]/g, '-');
}

export function resolveDefaultBackupDir(dbPath: string): string {
  const envDir = process.env.SENTINEL_BACKUP_DIR?.trim();
  if (envDir) return path.resolve(envDir);
  if (dbPath === ':memory:') {
    return path.resolve(process.cwd(), 'data', 'backups');
  }
  return path.join(path.dirname(path.resolve(dbPath)), 'backups');
}

export function resolveSafeBackupPath(backupDir: string, filename: string): string {
  const trimmed = filename.trim();
  if (!SAFE_BACKUP_FILENAME_RE.test(trimmed) || trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\')) {
    throw new Error('Invalid backup filename. Backup filenames must match [A-Za-z0-9._-]+.sqlite.');
  }
  const baseDir = path.resolve(backupDir);
  const resolved = path.resolve(baseDir, trimmed);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error('Backup path escapes the configured backup directory.');
  }
  return resolved;
}

function readTableCounts(db: DatabaseSync): BackupTableCounts {
  const existingTables = new Set(
    (
      db
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
        .all() as { name: string }[]
    ).map((r) => r.name),
  );

  const countTable = (name: string): number => {
    if (!existingTables.has(name)) return 0;
    const row = db.prepare(`SELECT COUNT(*) AS cnt FROM ${name}`).get() as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  };

  return {
    workspaces: countTable('workspace_sessions'),
    scans: countTable('scans'),
    findings: countTable('scan_findings'),
    remediationHistory: countTable('remediation_history'),
    preferences: countTable('app_preferences'),
  };
}

function readSchemaVersion(db: DatabaseSync): string {
  const hasMigrations = db
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`)
    .get() as { name?: string } | undefined;
  if (!hasMigrations?.name) {
    return '001';
  }
  const latest = db
    .prepare(`SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1`)
    .get() as { version?: string } | undefined;
  return latest?.version || '001';
}

export function checkDatabaseIntegrity(dbPath: string): DatabaseIntegrityReport {
  const resolved = path.resolve(dbPath);
  if (!fs.existsSync(resolved)) {
    return {
      dbPath: resolved,
      exists: false,
      sizeBytes: 0,
      walSizeBytes: 0,
      shmSizeBytes: 0,
      journalMode: 'unknown',
      foreignKeysEnabled: false,
      integrityOk: false,
      integrityMessages: ['Database file does not exist.'],
      foreignKeyIssues: 0,
      schemaVersion: '000',
      counts: { workspaces: 0, scans: 0, findings: 0, remediationHistory: 0, preferences: 0 },
    };
  }

  const stat = fs.statSync(resolved);
  const walPath = `${resolved}-wal`;
  const shmPath = `${resolved}-shm`;
  const walSizeBytes = fs.existsSync(walPath) ? fs.statSync(walPath).size : 0;
  const shmSizeBytes = fs.existsSync(shmPath) ? fs.statSync(shmPath).size : 0;

  const db = new DatabaseSync(resolved, { readOnly: true });
  try {
    const jmRow = db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
    const fkRow = db.prepare('PRAGMA foreign_keys').get() as { foreign_keys?: number } | undefined;
    const integrityRows = db.prepare('PRAGMA integrity_check').all() as { integrity_check?: string }[];
    const messages = integrityRows.map((r) => String(r.integrity_check ?? ''));
    const integrityOk = messages.length === 1 && messages[0].toLowerCase() === 'ok';
    const fkIssues = db.prepare('PRAGMA foreign_key_check').all() as unknown[];
    const schemaVersion = readSchemaVersion(db);
    const counts = readTableCounts(db);

    return {
      dbPath: resolved,
      exists: true,
      sizeBytes: stat.size,
      walSizeBytes,
      shmSizeBytes,
      journalMode: String(jmRow?.journal_mode ?? 'unknown').toLowerCase(),
      foreignKeysEnabled: Number(fkRow?.foreign_keys ?? 0) === 1,
      integrityOk,
      integrityMessages: messages,
      foreignKeyIssues: fkIssues.length,
      schemaVersion,
      counts,
    };
  } finally {
    db.close();
  }
}

export function verifyBackup(backupPath: string): BackupVerificationResult {
  const resolved = path.resolve(backupPath);
  const errors: string[] = [];

  if (!fs.existsSync(resolved)) {
    return {
      valid: false,
      backupPath: resolved,
      exists: false,
      sizeBytes: 0,
      sha256: null,
      checksumMatched: null,
      integrityOk: false,
      foreignKeyIssues: 0,
      schemaVersion: null,
      schemaCompatible: false,
      counts: null,
      errors: [`Backup file not found: ${path.basename(resolved)}`],
    };
  }

  const stat = fs.statSync(resolved);
  if (!stat.isFile() || stat.size < 100) {
    return {
      valid: false,
      backupPath: resolved,
      exists: true,
      sizeBytes: stat.size,
      sha256: null,
      checksumMatched: null,
      integrityOk: false,
      foreignKeyIssues: 0,
      schemaVersion: null,
      schemaCompatible: false,
      counts: null,
      errors: ['Backup file is empty or truncated (smaller than minimum SQLite header size).'],
    };
  }

  // Verify SQLite magic header before opening
  const headerBuf = Buffer.alloc(16);
  const fd = fs.openSync(resolved, 'r');
  try {
    fs.readSync(fd, headerBuf, 0, 16, 0);
  } finally {
    fs.closeSync(fd);
  }
  if (!headerBuf.equals(SQLITE_HEADER_MAGIC)) {
    return {
      valid: false,
      backupPath: resolved,
      exists: true,
      sizeBytes: stat.size,
      sha256: sha256File(resolved),
      checksumMatched: null,
      integrityOk: false,
      foreignKeyIssues: 0,
      schemaVersion: null,
      schemaCompatible: false,
      counts: null,
      errors: ['Selected file is not a valid SQLite 3 database archive.'],
    };
  }

  const computedSha = sha256File(resolved);
  const metaPath = `${resolved}.meta.json`;
  let metadata: BackupMetadata | undefined;
  let checksumMatched: boolean | null = null;
  if (fs.existsSync(metaPath)) {
    try {
      metadata = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as BackupMetadata;
      checksumMatched = metadata.sha256 === computedSha;
      if (!checksumMatched) {
        errors.push('Backup SHA-256 checksum does not match metadata sidecar (file may be modified or truncated).');
      }
    } catch {
      errors.push('Backup metadata sidecar (.meta.json) is malformed JSON.');
    }
  }

  let integrityOk = false;
  let foreignKeyIssues = 0;
  let schemaVersion: string | null = null;
  let schemaCompatible = false;
  let counts: BackupTableCounts | null = null;

  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(resolved, { readOnly: true });
    const integrityRows = db.prepare('PRAGMA integrity_check').all() as { integrity_check?: string }[];
    const messages = integrityRows.map((r) => String(r.integrity_check ?? ''));
    integrityOk = messages.length === 1 && messages[0].toLowerCase() === 'ok';
    if (!integrityOk) {
      errors.push(`SQLite integrity_check failed: ${messages.slice(0, 3).join('; ')}`);
    }

    const fkIssues = db.prepare('PRAGMA foreign_key_check').all() as unknown[];
    foreignKeyIssues = fkIssues.length;
    if (foreignKeyIssues > 0) {
      errors.push(`Foreign key check reported ${foreignKeyIssues} referential integrity violation(s).`);
    }

    const tables = new Set(
      (
        db
          .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
          .all() as { name: string }[]
      ).map((r) => r.name),
    );
    const missingTables = REQUIRED_TABLES.filter((t) => !tables.has(t));
    if (missingTables.length > 0) {
      errors.push(`Backup is missing required Sentinel tables: ${missingTables.join(', ')}`);
    }

    schemaVersion = readSchemaVersion(db);
    const parsedSchemaNum = Number.parseInt(schemaVersion, 10);
    const currentSchemaNum = Number.parseInt(SENTINEL_SCHEMA_VERSION, 10);
    schemaCompatible = Number.isFinite(parsedSchemaNum) && parsedSchemaNum >= 1 && parsedSchemaNum <= currentSchemaNum;
    if (!schemaCompatible) {
      errors.push(
        `Backup schema version "${schemaVersion}" is incompatible with Sentinel schema version "${SENTINEL_SCHEMA_VERSION}".`,
      );
    }

    if (missingTables.length === 0) {
      counts = readTableCounts(db);
    }
  } catch (err) {
    errors.push(`Unable to open or validate SQLite backup: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    try {
      db?.close();
    } catch {
      // ignore close errors on corrupted DB
    }
  }

  return {
    valid: errors.length === 0 && integrityOk && schemaCompatible && foreignKeyIssues === 0,
    backupPath: resolved,
    exists: true,
    sizeBytes: stat.size,
    sha256: computedSha,
    checksumMatched,
    integrityOk,
    foreignKeyIssues,
    schemaVersion,
    schemaCompatible,
    counts,
    errors,
    metadata,
  };
}

export function createValidatedBackup(
  sourceDbPath: string,
  options?: CreateBackupOptions,
): BackupMetadata {
  if (!sourceDbPath || sourceDbPath === ':memory:') {
    throw new Error('Cannot create a file backup from an in-memory SQLite database.');
  }
  const resolvedSource = path.resolve(sourceDbPath);
  if (!fs.existsSync(resolvedSource)) {
    throw new Error(`Source SQLite database does not exist at ${resolvedSource}.`);
  }

  const backupDir = options?.backupDir
    ? path.resolve(options.backupDir)
    : resolveDefaultBackupDir(resolvedSource);
  fs.mkdirSync(backupDir, { recursive: true });

  const isRecoveryBackup = Boolean(options?.isRecoveryBackup);
  const prefix = options?.prefix || (isRecoveryBackup ? 'recovery-pre-restore' : 'sentinel-backup');
  const timestamp = formatBackupTimestamp();
  const suffix = crypto.randomBytes(3).toString('hex');
  const filename = `${prefix}-${timestamp}-${suffix}.sqlite`;
  const destinationPath = resolveSafeBackupPath(backupDir, filename);

  if (destinationPath === resolvedSource) {
    throw new Error('Backup destination path must differ from source database path.');
  }

  // WAL-safe online snapshot via SQLite VACUUM INTO (never raw file copy)
  const sourceDb = new DatabaseSync(resolvedSource);
  try {
    sourceDb.exec('PRAGMA busy_timeout = 5000');
    try {
      sourceDb.exec('PRAGMA wal_checkpoint(PASSIVE)');
    } catch {
      // Non-fatal if DB is read-only or not yet in WAL
    }
    const escapedDest = destinationPath.replace(/'/g, "''");
    sourceDb.exec(`VACUUM INTO '${escapedDest}'`);
  } finally {
    sourceDb.close();
  }

  const verification = verifyBackup(destinationPath);
  if (!verification.valid || !verification.sha256 || !verification.counts || !verification.schemaVersion) {
    try {
      fs.rmSync(destinationPath, { force: true });
    } catch {
      // ignore cleanup failure
    }
    throw new Error(`Backup integrity validation failed: ${verification.errors.join('; ')}`);
  }

  const metaPath = `${destinationPath}.meta.json`;
  const metadata: BackupMetadata = {
    filename,
    backupPath: destinationPath,
    metaPath,
    createdAt: new Date().toISOString(),
    appVersion: SENTINEL_APP_VERSION,
    schemaVersion: verification.schemaVersion,
    sourceDbName: path.basename(resolvedSource),
    sizeBytes: verification.sizeBytes,
    sha256: verification.sha256,
    integrityCheck: 'ok',
    foreignKeyIssues: verification.foreignKeyIssues,
    isRecoveryBackup,
    counts: verification.counts,
  };

  fs.writeFileSync(metaPath, JSON.stringify(metadata, null, 2), { encoding: 'utf8', mode: 0o600 });

  // Apply configurable backup retention policy (only prunes regular backups; retains recovery backups separately)
  const retention =
    options?.retentionCount ??
    (Number(process.env.SENTINEL_BACKUP_RETENTION) || DEFAULT_BACKUP_RETENTION);
  if (!isRecoveryBackup && retention > 0) {
    pruneOldBackups(backupDir, retention);
  }

  return metadata;
}

export function listBackups(backupDir: string): BackupMetadata[] {
  const resolvedDir = path.resolve(backupDir);
  if (!fs.existsSync(resolvedDir)) return [];

  const entries = fs.readdirSync(resolvedDir);
  const backups: BackupMetadata[] = [];

  for (const name of entries) {
    if (!SAFE_BACKUP_FILENAME_RE.test(name)) continue;
    const fullPath = path.join(resolvedDir, name);
    const metaPath = `${fullPath}.meta.json`;
    if (fs.existsSync(metaPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as BackupMetadata;
        backups.push({
          ...parsed,
          filename: name,
          backupPath: fullPath,
          metaPath,
        });
        continue;
      } catch {
        // Fall through to lightweight stat entry
      }
    }
    try {
      const stat = fs.statSync(fullPath);
      backups.push({
        filename: name,
        backupPath: fullPath,
        metaPath,
        createdAt: stat.mtime.toISOString(),
        appVersion: 'unknown',
        schemaVersion: 'unknown',
        sourceDbName: 'sentinel.sqlite',
        sizeBytes: stat.size,
        sha256: '',
        integrityCheck: 'ok',
        foreignKeyIssues: 0,
        isRecoveryBackup: name.startsWith('recovery-'),
        counts: { workspaces: 0, scans: 0, findings: 0, remediationHistory: 0, preferences: 0 },
      });
    } catch {
      // Skip unreadable file
    }
  }

  return backups.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function pruneOldBackups(backupDir: string, retentionCount: number): number {
  if (retentionCount <= 0) return 0;
  const regularBackups = listBackups(backupDir).filter((b) => !b.isRecoveryBackup);
  if (regularBackups.length <= retentionCount) return 0;

  let removed = 0;
  for (const old of regularBackups.slice(retentionCount)) {
    try {
      fs.rmSync(old.backupPath, { force: true });
      fs.rmSync(old.metaPath, { force: true });
      removed++;
    } catch {
      // Best-effort retention cleanup
    }
  }
  return removed;
}

export async function restoreValidatedBackup(
  backupPath: string,
  targetDbPath: string,
  options?: RestoreBackupOptions,
): Promise<RestoreBackupResult> {
  if (!targetDbPath || targetDbPath === ':memory:') {
    throw new Error('Cannot restore a file backup over an in-memory SQLite database.');
  }

  const resolvedBackup = path.resolve(backupPath);
  const resolvedTarget = path.resolve(targetDbPath);

  // 1–3. Validate backup existence, checksum, SQLite integrity, foreign keys, and schema compatibility FIRST
  const preCheck = verifyBackup(resolvedBackup);
  if (!preCheck.valid) {
    throw new Error(`Restore aborted — backup validation failed: ${preCheck.errors.join('; ')}`);
  }

  // 4. Create and verify a recovery backup of the current database BEFORE touching it
  let recoveryBackup: BackupMetadata | null = null;
  if (fs.existsSync(resolvedTarget)) {
    const backupDir = options?.backupDir
      ? path.resolve(options.backupDir)
      : resolveDefaultBackupDir(resolvedTarget);
    recoveryBackup = createValidatedBackup(resolvedTarget, {
      backupDir,
      isRecoveryBackup: true,
      prefix: 'recovery-pre-restore',
    });
    const recoveryCheck = verifyBackup(recoveryBackup.backupPath);
    if (!recoveryCheck.valid) {
      throw new Error(
        `Restore aborted — failed to verify pre-restore recovery backup: ${recoveryCheck.errors.join('; ')}`,
      );
    }
  }

  // 5. Close active DB connections cleanly and perform staged atomic replacement
  await options?.beforeReplace?.();

  const stagingPath = `${resolvedTarget}.restoring.${process.pid}.${Date.now()}`;
  let rolledBack = false;

  try {
    fs.mkdirSync(path.dirname(resolvedTarget), { recursive: true });
    fs.copyFileSync(resolvedBackup, stagingPath);

    const retryFsOp = async (op: () => void, retries = 6, delayMs = 80) => {
      for (let attempt = 0; attempt <= retries; attempt++) {
        try {
          op();
          return;
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code;
          if (attempt < retries && (code === 'EBUSY' || code === 'EPERM' || code === 'EACCES')) {
            await new Promise((r) => setTimeout(r, delayMs * (attempt + 1)));
            continue;
          }
          throw err;
        }
      }
    };

    // Clear stale WAL/SHM sidecars so SQLite never replays old WAL frames over the restored snapshot
    await retryFsOp(() => fs.rmSync(`${resolvedTarget}-wal`, { force: true }));
    await retryFsOp(() => fs.rmSync(`${resolvedTarget}-shm`, { force: true }));

    await retryFsOp(() => fs.renameSync(stagingPath, resolvedTarget));

    // 6. Verify restored database integrity and row-count parity
    const postCheck = verifyBackup(resolvedTarget);
    const countsMatch =
      !preCheck.counts ||
      !postCheck.counts ||
      (preCheck.counts.scans === postCheck.counts.scans &&
        preCheck.counts.findings === postCheck.counts.findings);

    if (!postCheck.valid || !countsMatch) {
      throw new Error(
        `Post-restore verification failed: ${postCheck.errors.join('; ') || 'restored row counts did not match backup'}`,
      );
    }

    // 7. Re-open repository and run any forward migrations cleanly
    await options?.afterReplace?.();

    return {
      restored: true,
      backupPath: resolvedBackup,
      targetDbPath: resolvedTarget,
      recoveryBackup,
      postRestoreVerification: postCheck,
      rolledBack: false,
    };
  } catch (err) {
    try {
      fs.rmSync(stagingPath, { force: true });
    } catch {
      // ignore
    }

    // Automatic rollback from verified pre-restore recovery backup
    if (recoveryBackup && fs.existsSync(recoveryBackup.backupPath)) {
      try {
        fs.rmSync(`${resolvedTarget}-wal`, { force: true });
        fs.rmSync(`${resolvedTarget}-shm`, { force: true });
        fs.copyFileSync(recoveryBackup.backupPath, resolvedTarget);
        rolledBack = true;
      } catch {
        // Rollback attempt failed
      }
    }

    try {
      await options?.afterReplace?.();
    } catch {
      // ignore reopen error while surfacing root cause
    }

    throw new Error(
      `Database restore failed${rolledBack ? ' (automatically rolled back to pre-restore recovery backup)' : ''}: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}
