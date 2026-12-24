import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import multer from 'multer';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { ALL_PERSPECTIVES, SEVERITY_ORDER } from './shared/taxonomy';
import { parseReviewState, REVIEW_REASON, compareScanFindings } from './shared/findingReview';
import {
  buildHtmlReport,
  buildJsonReportPayload,
  buildSafeReportFilename,
} from './shared/reportBuilder';
import { deriveVerification } from './shared/verificationState';
import type {
  Finding,
  LanguageSelectionMode,
  ScanMode,
  Severity,
  ThreatPerspectiveId,
  VerificationStatus,
} from './shared/types';
import {
  validateRuntimeConfig,
  type RuntimeConfigSummary,
} from './server/config/runtimeConfig';
import { enrichFindingWithGemini, isGeminiConfigured } from './server/engine/geminiExplainer';
import {
  cleanupOrphanedSentinelTempDirs,
  getNativeScannerCapabilities,
} from './server/engine/nativeScanners';
import {
  detectPythonRuntime,
  getActivePythonWorkerCount,
} from './server/engine/python/pythonAstParser';
import { generateRemediationPlan } from './server/engine/remediationIntelligence';
import { verifyRemediationWorkflow } from './server/engine/remediationVerifier';
import {
  createScanSessionManager,
  type ScanSessionManager,
  type ScanSessionManagerOptions,
} from './server/engine/scanOrchestrator';
import {
  getVulnerableFixtureFiles,
  VULNERABLE_FIXTURE_PROJECT_NAME,
} from './server/fixtures/vulnerableAppFixture';
import {
  INGESTION_LIMITS,
  ingestFileBatch,
  ingestGitHubRepository,
  ingestUploadedFolderFiles,
  ingestZipBuffer,
  type ClientFolderSkipMetadata,
  type GitHubIngestionOptions,
} from './server/ingestion/safeIngest';
import { logger } from './server/observability/logger';
import { sentinelMetrics } from './server/observability/metrics';
import {
  getSampleProjectDetail,
  listSampleProjects,
  loadSampleProjectForScan,
  SampleProjectError,
} from './server/samples/sampleRegistry';
import {
  apiOriginAndCorsGuard,
  createCsrfProtectionMiddleware,
  createSlidingWindowRateLimiter,
  deriveCsrfToken,
  ensureWorkspaceSession,
  localHostHeaderGuard,
  resolveWorkspaceId,
  type WorkspaceRequest,
} from './server/security/workspaceAuth';
import {
  SqliteScanRepository,
  type PersistedScanRecord,
  type ScanRepository,
} from './server/storage/scanRepository';
import {
  checkDatabaseIntegrity,
  createValidatedBackup,
  listBackups,
  resolveDefaultBackupDir,
  resolveSafeBackupPath,
  restoreValidatedBackup,
  SENTINEL_APP_VERSION,
  SENTINEL_SCHEMA_VERSION,
} from './server/storage/sqliteBackupManager';
import { createConfiguredRepository } from './server/storage/storageFactory';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VALID_MODES = new Set<ScanMode>(['frontend', 'backend', 'fullstack']);
const VALID_LANGUAGE_MODES = new Set<LanguageSelectionMode>([
  'auto',
  'javascript_typescript',
  'python',
]);
const VALID_PERSPECTIVES = new Set<string>(ALL_PERSPECTIVES);
const VALID_SEVERITIES = new Set<string>(SEVERITY_ORDER);
const VALID_VERIFICATION = new Set<string>([
  'Confirmed',
  'Strong Evidence',
  'Needs Review',
  'Not Tested',
]);
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FINDING_ID_REGEX = /^SNT-\d{4}$/;
const ACTIVE_SCAN_STATUSES = new Set(['queued', 'initializing', 'running', 'cancelling']);

function parseScanMode(raw: unknown): ScanMode {
  if (typeof raw === 'string' && VALID_MODES.has(raw as ScanMode)) {
    return raw as ScanMode;
  }
  return 'fullstack';
}

function parseLanguageMode(raw: unknown): LanguageSelectionMode {
  if (typeof raw === 'string' && VALID_LANGUAGE_MODES.has(raw as LanguageSelectionMode)) {
    return raw as LanguageSelectionMode;
  }
  return 'auto';
}

function parseJsonField<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export interface CreateAppOptions {
  disableFrontendStatic?: boolean;
  dbPath?: string;
  repository?: ScanRepository;
  env?: NodeJS.ProcessEnv;
  scanManagerOptions?: ScanSessionManagerOptions;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  geminiRateLimitMax?: number;
  geminiRateLimitWindowMs?: number;
  githubIngestionOptions?: GitHubIngestionOptions;
  geminiExplainFn?: (finding: Finding) => Promise<NonNullable<Finding['aiEnriched']>>;
}

export async function createApp(options?: CreateAppOptions): Promise<express.Express> {
  const app = express();
  // Express 4 ignores rejected handler promises (one storage error would crash the process):
  // forward them to the error boundary for every route registered below.
  const router = app as unknown as Record<'get' | 'post' | 'delete', (...args: unknown[]) => unknown>;
  for (const method of ['get', 'post', 'delete'] as const) {
    const register = router[method].bind(app);
    router[method] = (...args) => register(...args.map((handler) => {
      if (typeof handler !== 'function' || handler.length === 4) return handler;
      return (req: Request, res: Response, next: NextFunction) => {
        const result: unknown = handler(req, res, next);
        if (result instanceof Promise) result.catch(next);
      };
    }));
  }
  const runtimeEnv = options?.env ?? process.env;
  const runtimeConfig: RuntimeConfigSummary = validateRuntimeConfig(runtimeEnv, {
    explicitRepositoryOverride: Boolean(options?.repository),
  });
  const isProd = runtimeConfig.isProd;

  let repository: ScanRepository;
  if (options?.repository) {
    repository = options.repository;
    await repository.initialize?.();
  } else if (options?.dbPath) {
    repository = new SqliteScanRepository(options.dbPath);
  } else {
    repository = await createConfiguredRepository(runtimeConfig, {
      dbPath: options?.dbPath,
      env: runtimeEnv,
    });
  }

  const scanManager: ScanSessionManager = await createScanSessionManager(repository, {
    maxActiveScansPerWorkspace: runtimeConfig.governance.maxActiveScansPerWorkspace,
    maxGlobalActiveScans: runtimeConfig.governance.maxGlobalActiveScans,
    ...options?.scanManagerOptions,
  });
  const explainFinding = options?.geminiExplainFn ?? ((f: Finding) => enrichFindingWithGemini(f));

  if (runtimeConfig.errors.length > 0) {
    logger.error('runtime_config_invalid', {
      isProd,
      storageProvider: runtimeConfig.storageProvider,
      errors: runtimeConfig.errors,
    });
  } else if (runtimeConfig.warnings.length > 0) {
    logger.warn('runtime_config_warnings', {
      isProd,
      storageProvider: runtimeConfig.storageProvider,
      warnings: runtimeConfig.warnings,
    });
  }

  app.locals.runtimeConfig = runtimeConfig;
  app.locals.repository = repository;
  app.locals.scanManager = scanManager;
  app.locals.shutdown = () => scanManager.shutdown();

  // X-Forwarded-For is caller-controlled without a proxy: trust it only for an explicit hop count.
  app.set('trust proxy', Number(runtimeEnv.SENTINEL_TRUST_PROXY) || false);
  app.disable('x-powered-by');

  // Baseline security headers compatible with iframe preview & standalone deployment
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use('/api', localHostHeaderGuard);
  app.use('/api', apiOriginAndCorsGuard);
  app.use(express.json({ limit: '20mb' }));

  // Loopback-only, local-secret HMAC-authenticated graceful shutdown endpoint for local CLI control
  // (Critical on Windows where process.kill(pid, 'SIGTERM') calls TerminateProcess without running shutdown hooks)
  app.post('/api/local/shutdown', (req, res) => {
    const remoteIp = req.socket.remoteAddress || '';
    const isLoopback =
      remoteIp === '127.0.0.1' || remoteIp === '::1' || remoteIp === '::ffff:127.0.0.1';
    if (!isLoopback || req.headers.origin) {
      res.status(403).json({ error: 'Local control endpoint accepts direct loopback CLI requests only.' });
      return;
    }
    const secret = runtimeEnv.SENTINEL_SESSION_SECRET?.trim() || '';
    const provided = String(req.headers['x-sentinel-local-control'] || '').trim();
    if (secret.length < 32 || !provided) {
      res.status(403).json({ error: 'Missing or invalid local control signature.' });
      return;
    }
    const expected = crypto
      .createHmac('sha256', secret)
      .update('sentinel-local-shutdown-v1')
      .digest('hex');
    const a = Buffer.from(provided, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(403).json({ error: 'Invalid local control signature.' });
      return;
    }
    res.status(202).json({ status: 'shutting_down' });
    setImmediate(() => {
      const trigger = app.locals.triggerGracefulShutdown as (() => void) | undefined;
      trigger?.();
    });
  });

  app.use('/api', createCsrfProtectionMiddleware(repository));

  const scanCreationLimiter = createSlidingWindowRateLimiter({
    bucketPrefix: 'scan-create',
    repository,
    windowMs: options?.rateLimitWindowMs ?? runtimeConfig.governance.scanRateLimitWindowMs,
    maxRequests: options?.rateLimitMax ?? runtimeConfig.governance.scanRateLimitMax,
    errorMessage: (retryAfterSec) =>
      `Too many scan requests. Please wait ${retryAfterSec} seconds before starting another analysis.`,
  });

  const geminiExplainLimiter = createSlidingWindowRateLimiter({
    bucketPrefix: 'gemini-explain',
    repository,
    windowMs: options?.geminiRateLimitWindowMs ?? runtimeConfig.governance.geminiRateLimitWindowMs,
    maxRequests: options?.geminiRateLimitMax ?? runtimeConfig.governance.geminiRateLimitMax,
    errorMessage: (retryAfterSec) =>
      `AI explanation rate limit reached. Please wait ${retryAfterSec} seconds before requesting another walkthrough.`,
  });

  const zipUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: INGESTION_LIMITS.maxUploadBytes,
      files: 1,
    },
  });

  const folderUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: INGESTION_LIMITS.maxFileBytes,
      files: INGESTION_LIMITS.maxFiles,
      fieldSize: 4 * 1024 * 1024,
    },
  });

  /**
   * Validates scanId syntax, existence, and workspace ownership.
   * Never exposes another workspace's scan metadata, paths, or findings.
   */
  const authorizeScan = async (
    req: Request,
    res: Response,
    scanId: string,
  ): Promise<PersistedScanRecord | null> => {
    if (!UUID_REGEX.test(scanId)) {
      res.status(400).json({ error: 'Invalid scan identifier.' });
      return null;
    }

    let session: PersistedScanRecord | null;
    let callerWorkspaceId: string | null;
    try {
      session = await scanManager.getScanSession(scanId);
      // Express 4 does not catch async rejections: a storage error here would kill the process.
      callerWorkspaceId = await resolveWorkspaceId(req, repository);
    } catch {
      res.status(503).json({ error: 'Scan storage is temporarily unavailable.' });
      return null;
    }

    if (!session) {
      res.status(404).json({ error: 'Scan session not found or expired.' });
      return null;
    }

    if (!callerWorkspaceId || callerWorkspaceId !== session.ownerWorkspaceId) {
      res.status(403).json({
        error: 'Access denied. This scan belongs to another workspace session.',
      });
      return null;
    }

    return session;
  };

  // A scan still being ingested holds a slot but is not yet in getActiveScanCount().
  let ingestingScans = 0;
  const hasScanInFlight = () => ingestingScans > 0 || scanManager.getActiveScanCount() > 0;

  /**
   * Enforces per-workspace and global active scan concurrency governance.
   */
  const reserveScanSlot = async (
    workspaceId: string,
    res: Response,
  ): Promise<(() => void) | null> => {
    ingestingScans += 1;
    const check = await scanManager.reserveScanSlot(workspaceId);
    const { release } = check;
    if (!release) {
      ingestingScans -= 1;
      sentinelMetrics.recordConcurrencyLimitHit();
      logger.warn('scan_concurrency_rejected', { scope: check.scope });
      res.setHeader('Retry-After', '10');
      res.status(429).json({
        error: check.error || 'Too many concurrent scans active. Please retry shortly.',
      });
      return null;
    }
    return () => {
      ingestingScans -= 1;
      release();
    };
  };

  // Express 4 does not catch async rejections: a storage error must not escape these handlers.
  const attachWorkspaceSession = async (req: Request, res: Response): Promise<boolean> => {
    try {
      await ensureWorkspaceSession(req, res, repository);
      return true;
    } catch {
      res.status(503).json({ error: 'Unable to initialize workspace session storage.' });
      return false;
    }
  };

  // Liveness probe: confirms Express server is running and reports non-sensitive runtime status
  app.get('/api/health', async (_req, res) => {
    const storage = await repository.isReady();
    res.json({
      status: 'ok',
      environment: isProd ? 'production' : 'development',
      uptimeSec: Math.round(process.uptime()),
      aiAvailable: isGeminiConfigured(),
      githubTokenConfigured: runtimeConfig.githubTokenConfigured,
      storageReady: storage.ok,
      storageEngine: storage.engine,
      configValid: runtimeConfig.ok,
    });
  });

  // Readiness probe: verifies fail-closed production config, storage connectivity, and honest engine inventory
  app.get('/api/ready', async (_req, res) => {
    const storage = await repository.isReady();
    const nativeCaps = getNativeScannerCapabilities(runtimeEnv);
    const overallReady = runtimeConfig.ok && storage.ok;

    const payload = {
      status: overallReady ? 'ready' : 'degraded',
      environment: isProd ? 'production' : 'development',
      config: {
        ok: runtimeConfig.ok,
        storageProvider: runtimeConfig.storageProvider,
        sessionSecretStrength: runtimeConfig.sessionSecretStrength,
        postgresConnectionMode: runtimeConfig.postgresConnectionMode,
        errors: runtimeConfig.errors,
        warnings: runtimeConfig.warnings,
      },
      storage,
      engines: {
        'layer1-secrets-config': { status: 'available', builtIn: true },
        'layer2-ts-ast': { status: 'available', builtIn: true },
        'layer3-taint': { status: 'available', builtIn: true },
        'layer4-osv': {
          status: 'network-dependent',
          builtIn: true,
          detail: 'Queries live OSV.dev over HTTPS; gracefully degrades to partial if offline.',
        },
        'external-semgrep': {
          status: nativeCaps.semgrep.installed ? 'available' : 'unavailable',
          builtIn: false,
        },
        'external-gitleaks': {
          status: nativeCaps.gitleaks.installed ? 'available' : 'unavailable',
          builtIn: false,
        },
        'gemini-explainer': {
          status: isGeminiConfigured() ? 'configured' : 'unconfigured',
          builtIn: false,
        },
      },
    };

    res.status(overallReady ? 200 : 503).json(payload);
  });

  // Operational metrics endpoint (non-sensitive counters & latency stats only — zero PII/secrets/paths)
  app.get('/api/metrics', async (_req, res) => {
    const storage = await repository.isReady();
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      service: 'sentinel',
      environment: isProd ? 'production' : 'development',
      storage: {
        ready: storage.ok,
        engine: storage.engine,
        migrationVersion: storage.migrationVersion ?? null,
      },
      metrics: sentinelMetrics.getSnapshot(),
    });
  });

  // Local operational diagnostics (non-sensitive runtime, DB integrity, Python & engine capabilities, privacy summary)
  app.get('/api/diagnostics', async (_req, res) => {
    const storage = await repository.isReady();
    const nativeCaps = getNativeScannerCapabilities(runtimeEnv);
    const pythonRuntime = await detectPythonRuntime();
    const dbPath = repository.getDatabasePath?.();
    const isSqliteFile = Boolean(dbPath && dbPath !== ':memory:');
    let integrity: ReturnType<typeof checkDatabaseIntegrity> | null = null;
    let backupCount = 0;
    let backupDir: string | null = null;

    if (isSqliteFile && dbPath) {
      try {
        integrity = checkDatabaseIntegrity(dbPath);
      } catch {
        integrity = null;
      }
      try {
        backupDir = resolveDefaultBackupDir(dbPath);
        backupCount = listBackups(backupDir).length;
      } catch {
        backupCount = 0;
      }
    }

    const offlineMode = (runtimeEnv.SENTINEL_OFFLINE_MODE ?? process.env.SENTINEL_OFFLINE_MODE) === 'true';
    const mem = process.memoryUsage();

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      service: 'sentinel',
      appVersion: SENTINEL_APP_VERSION,
      schemaVersion: storage.migrationVersion ?? SENTINEL_SCHEMA_VERSION,
      environment: isProd ? 'production' : 'development',
      offlineMode,
      runtime: {
        nodeVersion: process.version,
        platform: process.platform,
        arch: process.arch,
        uptimeSec: Math.round(process.uptime()),
        pid: process.pid,
        rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
        heapUsedMb: Math.round((mem.heapUsed / (1024 * 1024)) * 10) / 10,
        activeScans: scanManager.getActiveScanCount(),
        activePythonWorkers: getActivePythonWorkerCount(),
      },
      python: {
        available: pythonRuntime.available,
        version: pythonRuntime.version ?? null,
        command: pythonRuntime.command ?? null,
        reason: pythonRuntime.reason ?? null,
      },
      storage: {
        ready: storage.ok,
        engine: storage.engine,
        databasePath: isSqliteFile ? dbPath : storage.location,
        backupDir,
        backupCount,
        walMode: integrity?.journalMode === 'wal',
        foreignKeysEnabled: integrity?.foreignKeysEnabled ?? false,
        integrityOk: integrity?.integrityOk ?? storage.ok,
        sizeBytes: integrity?.sizeBytes ?? 0,
        walSizeBytes: integrity?.walSizeBytes ?? 0,
        counts: integrity?.counts ?? null,
      },
      engines: {
        jsTsAstAndTaint: 'available',
        pythonAstAndTaint: pythonRuntime.available ? 'available' : 'unavailable',
        configAndSecrets: 'available',
        osvDependencyLookup: offlineMode ? 'offline-bypassed' : 'optional-online',
        semgrepCli: nativeCaps.semgrep.installed ? 'available' : 'optional-not-installed',
        gitleaksCli: nativeCaps.gitleaks.installed ? 'available' : 'optional-not-installed',
        geminiExplainer: isGeminiConfigured() ? 'optional-configured' : 'optional-not-configured',
      },
      privacy: {
        deploymentModel: 'local-single-user',
        bindsLoopbackByDefault: true,
        executesScannedCode: false,
        modifiesScannedProjects: false,
        autoScansDisk: false,
        tempDirectoryRoot: os.tmpdir(),
        optionalNetworkFeatures: [
          {
            feature: 'OSV.dev Dependency Advisory Lookup',
            destination: 'https://api.osv.dev',
            dataSent: 'Package names and exact resolved versions only (no source code)',
            enabled: !offlineMode,
          },
          {
            feature: 'GitHub Public Repository Import',
            destination: 'https://api.github.com',
            dataSent: 'User-entered public repository owner/name',
            enabled: !offlineMode,
          },
          {
            feature: 'AI Finding Walkthrough (Gemini)',
            destination: 'Google Gemini API',
            dataSent: 'User-triggered single finding metadata only when explicitly clicked',
            enabled: isGeminiConfigured() && !offlineMode,
          },
        ],
      },
    });
  });

  // Local SQLite Backup & Restore Operations (Strictly local SQLite, CSRF + Host + Origin protected)
  app.get('/api/storage/backups', async (_req, res) => {
    const dbPath = repository.getDatabasePath?.();
    if (!dbPath || dbPath === ':memory:') {
      res.json({ supported: false, backups: [], backupDir: null });
      return;
    }
    const backupDir = resolveDefaultBackupDir(dbPath);
    const backups = listBackups(backupDir);
    res.setHeader('Cache-Control', 'no-store');
    res.json({ supported: true, backupDir, backups });
  });

  app.post('/api/storage/backup', async (req, res) => {
    const dbPath = repository.getDatabasePath?.();
    if (!dbPath || dbPath === ':memory:') {
      res.status(400).json({ error: 'Local SQLite backups are only available for file-backed SQLite databases.' });
      return;
    }
    if (!(await attachWorkspaceSession(req, res))) return;
    try {
      const backupDir = resolveDefaultBackupDir(dbPath);
      const metadata = createValidatedBackup(dbPath, { backupDir });
      logger.info('local_backup_created', {
        filename: metadata.filename,
        sizeBytes: metadata.sizeBytes,
        scans: metadata.counts.scans,
      });
      res.status(201).json({ backup: metadata });
    } catch (err) {
      logger.error('local_backup_failed', {
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ error: 'Failed to create verified local database backup.' });
    }
  });

  app.post('/api/storage/restore', async (req, res) => {
    const dbPath = repository.getDatabasePath?.();
    if (!dbPath || dbPath === ':memory:') {
      res.status(400).json({ error: 'Local SQLite restore is only available for file-backed SQLite databases.' });
      return;
    }
    const filename = typeof req.body?.filename === 'string' ? req.body.filename.trim() : '';
    if (!filename) {
      res.status(400).json({ error: 'Please specify a valid backup filename to restore.' });
      return;
    }
    if (!(await attachWorkspaceSession(req, res))) return;
    if (hasScanInFlight()) {
      res.status(409).json({
        error: 'Cannot restore a database backup while a scan is actively running. Cancel or wait for active scans first.',
      });
      return;
    }
    const backupDir = resolveDefaultBackupDir(dbPath);
    let safeBackupPath: string;
    try {
      safeBackupPath = resolveSafeBackupPath(backupDir, filename);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid backup filename.' });
      return;
    }

    try {
      const restoreResult = await restoreValidatedBackup(safeBackupPath, dbPath, {
        backupDir,
        beforeReplace: async () => {
          scanManager.clearIncrementalCache();
          await repository.close();
        },
        afterReplace: async () => {
          scanManager.clearIncrementalCache();
          await repository.reopen?.();
        },
      });
      logger.info('local_backup_restored', {
        filename,
        restored: restoreResult.restored,
        scans: restoreResult.postRestoreVerification.counts?.scans ?? 0,
      });
      res.json({ restore: restoreResult });
    } catch (err) {
      await repository.reopen?.().catch(() => {});
      const msg = err instanceof Error ? err.message : 'Failed to restore backup.';
      res.status(400).json({ error: msg });
    }
  });

  app.post('/api/storage/cleanup-temp', async (req, res) => {
    if (!(await attachWorkspaceSession(req, res))) return;
    // Age 0 removes every sentinel temp dir, including the inputs of a scan still running.
    if (hasScanInFlight()) {
      res.status(409).json({ error: 'Cannot clean temporary files while a scan is actively running.' });
      return;
    }
    const result = cleanupOrphanedSentinelTempDirs(0);
    res.json({ cleaned: result });
  });

  // Ensure anonymous workspace session cookie, issue session-bound CSRF token, and return recent workspace scans
  // Only requests that would create a workspace are limited; existing sessions pass freely.
  // No repository here: with one, the limiter would create the workspace before counting.
  // shortcut: per-process buckets, move to the shared store if running multiple instances.
  const sessionCreationLimiter = createSlidingWindowRateLimiter({
    bucketPrefix: 'session-create',
    windowMs: runtimeConfig.governance.scanRateLimitWindowMs,
    maxRequests: 60,
    errorMessage: (retryAfterSec) =>
      `Too many new sessions. Please wait ${retryAfterSec} seconds before retrying.`,
  });
  const limitNewSessions = async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (await resolveWorkspaceId(req, repository)) return next();
    } catch {
      // Storage is failing: the handler answers 503.
    }
    await sessionCreationLimiter(req, res, next);
  };

  app.get('/api/session', limitNewSessions, async (req, res) => {
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      const recentScans = await repository.listScansByOwner(workspaceId, 12);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        sessionActive: true,
        sessionMode: 'anonymous-workspace-cookie',
        csrfToken: deriveCsrfToken(workspaceId),
        workspaceToken: (req as WorkspaceRequest).workspaceToken,
        recentScans,
      });
    } catch {
      res.status(503).json({ error: 'Unable to initialize workspace session storage.' });
    }
  });

  // List scans owned by the caller's workspace (strictly read-only)
  app.get('/api/scans', async (req, res) => {
    try {
      const workspaceId = await resolveWorkspaceId(req, repository);
      if (!workspaceId) {
        res.json({ scans: [] });
        return;
      }
      const scans = await repository.listScansByOwner(workspaceId, 20);
      res.json({ scans });
    } catch {
      res.status(503).json({ error: 'Unable to load scans from storage.' });
    }
  });

  // Built-in Sample Project Library (strictly allowlisted, read-only)
  app.get('/api/samples', (_req, res) => {
    try {
      const samples = listSampleProjects();
      res.json({ samples });
    } catch (err) {
      const status = err instanceof SampleProjectError ? err.statusCode : 500;
      const msg =
        err instanceof SampleProjectError
          ? err.message
          : 'Unable to load built-in sample project library.';
      res.status(status).json({ error: msg });
    }
  });

  app.get('/api/samples/:sampleId', (req, res) => {
    try {
      const detail = getSampleProjectDetail(req.params.sampleId);
      res.json(detail);
    } catch (err) {
      const status = err instanceof SampleProjectError ? err.statusCode : 500;
      const msg =
        err instanceof SampleProjectError
          ? err.message
          : 'Unable to read built-in sample project files.';
      res.status(status).json({ error: msg });
    }
  });

  // 1. ZIP Archive Scan Ingestion
  app.post('/api/scan/zip', scanCreationLimiter, (req, res) => {
    req.setTimeout(INGESTION_LIMITS.uploadTimeoutMs);
    zipUpload.single('archive')(req, res, async (uploadErr) => {
      if (uploadErr) {
        sentinelMetrics.recordUploadFailure();
        const isTooLarge =
          uploadErr instanceof multer.MulterError && uploadErr.code === 'LIMIT_FILE_SIZE';
        const msg = isTooLarge
          ? 'Uploaded ZIP exceeds the 25 MB size limit.'
          : 'Failed to read uploaded archive.';
        res.status(isTooLarge ? 413 : 400).json({ error: msg });
        return;
      }

      if (!req.file) {
        sentinelMetrics.recordUploadFailure();
        res.status(400).json({ error: 'Please select a .zip archive to analyse.' });
        return;
      }

      const mode = parseScanMode(req.body?.mode);
      const languageMode = parseLanguageMode(req.body?.languageMode);
      let releaseSlot: (() => void) | null = null;
      try {
        const workspaceId = await ensureWorkspaceSession(req, res, repository);
        releaseSlot = await reserveScanSlot(workspaceId, res);
        if (!releaseSlot) return;
        const ingestion = await ingestZipBuffer(req.file.buffer, req.file.originalname, 'zip');
        const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
          languageMode,
        });
        res.status(202).json({ scanId, mode, languageMode, projectName: ingestion.projectName });
      } catch (err) {
        sentinelMetrics.recordUploadFailure();
        const msg = err instanceof Error ? err.message : 'Unable to extract ZIP archive safely.';
        const isSizeLimit = /exceeds.*limit|ceiling/i.test(msg);
        const isStorageErr = /Storage is not configured|PostgreSQL/i.test(msg);
        res.status(isStorageErr ? 503 : isSizeLimit ? 413 : 400).json({ error: msg });
      } finally {
        releaseSlot?.();
      }
    });
  });

  // 2. Local Folder Scan Ingestion (Multipart FormData preferred, JSON fallback preserved)
  app.post('/api/scan/files', scanCreationLimiter, async (req, res) => {
    req.setTimeout(INGESTION_LIMITS.uploadTimeoutMs);
    const contentType = (req.headers['content-type'] || '').toLowerCase();

    if (contentType.includes('multipart/form-data')) {
      folderUpload.array('files', INGESTION_LIMITS.maxFiles)(req, res, async (uploadErr) => {
        if (uploadErr) {
          sentinelMetrics.recordUploadFailure();
          let status = 400;
          let msg = 'Failed to receive uploaded project folder files.';
          if (uploadErr instanceof multer.MulterError) {
            if (uploadErr.code === 'LIMIT_FILE_SIZE') {
              status = 413;
              msg = 'One or more uploaded files exceeded the 1.5 MB per-file analysis limit.';
            } else if (uploadErr.code === 'LIMIT_FILE_COUNT') {
              status = 413;
              msg = `Uploaded folder exceeded the ${INGESTION_LIMITS.maxFiles} analyzable files limit.`;
            }
          }
          res.status(status).json({ error: msg });
          return;
        }

        const uploadedFiles = (req.files as Express.Multer.File[] | undefined) || [];
        if (uploadedFiles.length === 0) {
          sentinelMetrics.recordUploadFailure();
          res.status(400).json({ error: 'No readable source files were received from the selected folder.' });
          return;
        }

        const relativePaths = parseJsonField<string[]>(req.body?.paths, []);
        const clientMeta = parseJsonField<ClientFolderSkipMetadata>(req.body?.clientMeta, {});
        const projectName =
          typeof req.body?.projectName === 'string' && req.body.projectName.trim()
            ? req.body.projectName
            : 'local-folder';
        const mode = parseScanMode(req.body?.mode);
        const languageMode = parseLanguageMode(req.body?.languageMode);

        let releaseSlot: (() => void) | null = null;
        try {
          const workspaceId = await ensureWorkspaceSession(req, res, repository);
          releaseSlot = await reserveScanSlot(workspaceId, res);
          if (!releaseSlot) return;
          const ingestion = ingestUploadedFolderFiles(
            uploadedFiles.map((f) => ({
              originalname: f.originalname,
              buffer: f.buffer,
              size: f.size,
            })),
            relativePaths,
            projectName,
            clientMeta,
          );
          if (ingestion.files.length === 0) {
            sentinelMetrics.recordUploadFailure();
            res.status(400).json({
              error:
                'The selected folder contained no analyzable text or source files (binaries, media, and node_modules are automatically excluded).',
            });
            return;
          }
          const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
            languageMode,
          });
          res.status(202).json({
            scanId,
            mode,
            languageMode,
            projectName: ingestion.projectName,
            acceptedFiles: ingestion.files.length,
            skippedFiles: ingestion.skippedFiles,
          });
        } catch (err) {
          sentinelMetrics.recordUploadFailure();
          const msg = err instanceof Error ? err.message : 'Unable to ingest local folder.';
          const isSizeLimit = /exceeds.*limit/i.test(msg);
          const isStorageErr = /Storage is not configured|PostgreSQL/i.test(msg);
          res.status(isStorageErr ? 503 : isSizeLimit ? 413 : 400).json({ error: msg });
        } finally {
          releaseSlot?.();
        }
      });
      return;
    }

    // Safe JSON fallback for direct API clients / tests
    const {
      files,
      projectName,
      mode: rawMode,
      languageMode: rawLanguageMode,
      clientMeta,
    } = (req.body || {}) as {
      files?: { path: string; content: string }[];
      projectName?: string;
      mode?: string;
      languageMode?: string;
      clientMeta?: ClientFolderSkipMetadata;
    };

    if (!Array.isArray(files) || files.length === 0) {
      sentinelMetrics.recordUploadFailure();
      res.status(400).json({ error: 'No readable source files were received from the selected folder.' });
      return;
    }

    const mode = parseScanMode(rawMode);
    const languageMode = parseLanguageMode(rawLanguageMode);
    let releaseSlot: (() => void) | null = null;
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      releaseSlot = await reserveScanSlot(workspaceId, res);
      if (!releaseSlot) return;
      const ingestion = ingestFileBatch(
        files,
        typeof projectName === 'string' ? projectName : 'local-folder',
        'folder',
        undefined,
        clientMeta,
      );
      if (ingestion.files.length === 0) {
        sentinelMetrics.recordUploadFailure();
        res.status(400).json({
          error:
            'The selected folder contained no analyzable text or source files (binaries and node_modules are automatically excluded).',
        });
        return;
      }
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
        languageMode,
      });
      res.status(202).json({
        scanId,
        mode,
        languageMode,
        projectName: ingestion.projectName,
        acceptedFiles: ingestion.files.length,
        skippedFiles: ingestion.skippedFiles,
      });
    } catch (err) {
      sentinelMetrics.recordUploadFailure();
      const msg = err instanceof Error ? err.message : 'Unable to ingest local folder.';
      const isSizeLimit = /exceeds.*limit/i.test(msg);
      const isStorageErr = /Storage is not configured|PostgreSQL/i.test(msg);
      res.status(isStorageErr ? 503 : isSizeLimit ? 413 : 400).json({ error: msg });
    } finally {
      releaseSlot?.();
    }
  });

  // 3. GitHub Public Repository Scan Ingestion
  app.post('/api/scan/github', scanCreationLimiter, async (req, res) => {
    if ((runtimeEnv.SENTINEL_OFFLINE_MODE ?? process.env.SENTINEL_OFFLINE_MODE) === 'true') {
      res.status(503).json({
        error:
          'GitHub repository import is disabled while Sentinel is running in Offline Mode (SENTINEL_OFFLINE_MODE=true). Use Local Folder, ZIP upload, or Built-in Sample scanning instead.',
      });
      return;
    }
    const {
      repoUrl,
      mode: rawMode,
      languageMode: rawLanguageMode,
    } = (req.body || {}) as { repoUrl?: string; mode?: string; languageMode?: string };
    if (typeof repoUrl !== 'string' || !repoUrl.trim()) {
      res.status(400).json({ error: 'Please enter a GitHub repository URL.' });
      return;
    }

    const mode = parseScanMode(rawMode);
    const languageMode = parseLanguageMode(rawLanguageMode);
    let releaseSlot: (() => void) | null = null;
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      releaseSlot = await reserveScanSlot(workspaceId, res);
      if (!releaseSlot) return;
      const ingestion = await ingestGitHubRepository(repoUrl, options?.githubIngestionOptions);
      if (ingestion.files.length === 0) {
        res.status(400).json({
          error:
            'The GitHub repository contained no analyzable text or source files within Sentinel V1 limits.',
        });
        return;
      }
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
        languageMode,
      });
      res.status(202).json({ scanId, mode, languageMode, projectName: ingestion.projectName });
    } catch (err) {
      sentinelMetrics.recordUploadFailure();
      const rawMsg = err instanceof Error ? err.message : 'Failed to fetch GitHub repository.';
      const token = process.env.GITHUB_TOKEN?.trim();
      const safeMsg = token ? rawMsg.split(token).join('[REDACTED]') : rawMsg;
      const isStorageErr = /Storage is not configured|PostgreSQL/i.test(safeMsg);
      res.status(isStorageErr ? 503 : 400).json({ error: safeMsg });
    } finally {
      releaseSlot?.();
    }
  });

  // 4. Built-in Vulnerable Test Fixture Real Scan
  app.post('/api/scan/fixture', scanCreationLimiter, async (req, res) => {
    const mode = parseScanMode(req.body?.mode);
    const languageMode = parseLanguageMode(req.body?.languageMode);
    let releaseSlot: (() => void) | null = null;
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      releaseSlot = await reserveScanSlot(workspaceId, res);
      if (!releaseSlot) return;
      const files = getVulnerableFixtureFiles();
      const ingestion = ingestFileBatch(
        files.map((f) => ({ path: f.path, content: f.content })),
        VULNERABLE_FIXTURE_PROJECT_NAME,
        'fixture',
        'Built-in Sentinel V1 Test Fixture (nova-commerce-fixture)',
      );
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
        languageMode,
      });
      res.status(202).json({ scanId, mode, languageMode, projectName: ingestion.projectName });
    } catch {
      res.status(503).json({ error: 'Unable to persist scan session. Please retry.' });
    } finally {
      releaseSlot?.();
    }
  });

  // 4b. Built-in Sample Project Library Real Scan (Allowlisted, Server-Side Direct Load)
  app.post('/api/scan/sample', scanCreationLimiter, async (req, res) => {
    const {
      sampleId,
      mode: rawMode,
      languageMode: rawLanguageMode,
    } = (req.body || {}) as { sampleId?: unknown; mode?: unknown; languageMode?: unknown };

    if (typeof sampleId !== 'string' || !sampleId.trim()) {
      res.status(400).json({ error: 'Please select a valid built-in sample project.' });
      return;
    }

    const mode = parseScanMode(rawMode);
    const languageMode = parseLanguageMode(rawLanguageMode);

    let releaseSlot: (() => void) | null = null;
    try {
      const ingestion = loadSampleProjectForScan(sampleId.trim());
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      releaseSlot = await reserveScanSlot(workspaceId, res);
      if (!releaseSlot) return;
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId, {
        languageMode,
      });
      res.status(202).json({
        scanId,
        sampleId: sampleId.trim(),
        mode,
        languageMode,
        projectName: ingestion.projectName,
      });
    } catch (err) {
      if (err instanceof SampleProjectError) {
        res.status(err.statusCode).json({ error: err.message });
        return;
      }
      const msg = err instanceof Error ? err.message : 'Unable to start sample project scan.';
      const isStorageErr = /Storage is not configured|PostgreSQL/i.test(msg);
      res.status(isStorageErr ? 503 : 400).json({ error: msg });
    } finally {
      releaseSlot?.();
    }
  });

  // 5. Fetch Scan Result / Status (Ownership Enforced)
  app.get('/api/scan/:scanId', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    res.json({
      scanId: session.scanId,
      projectName: session.projectName,
      sourceType: session.sourceType,
      mode: session.mode,
      status: session.status,
      createdAt: session.createdAt,
      completedAt: session.completedAt,
      stages: session.stages,
      telemetry: scanManager.getLiveTelemetry(session.scanId),
      result: session.result,
      error: session.error,
      verification: deriveVerification(session),
    });
  });

  // 5a. Cancel Running Scan (Ownership + CSRF Enforced)
  app.post('/api/scan/:scanId/cancel', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    if (!ACTIVE_SCAN_STATUSES.has(session.status) && !scanManager.isScanActive(session.scanId)) {
      res.status(409).json({
        cancelled: false,
        scanId: session.scanId,
        status: session.status,
        error: `Scan is already in "${session.status}" state and cannot be cancelled.`,
      });
      return;
    }

    const cancelled = await scanManager.cancelScanSession(
      session.scanId,
      'Scan cancelled by user.',
    );
    res.json({
      cancelled: cancelled.cancelled,
      scanId: session.scanId,
      status: cancelled.status,
      stages: cancelled.stages,
    });
  });

  // 5a-2. Clean Re-Run for Interrupted / Failed / Cancelled Scans (Never fakes mid-stream resume)
  app.post('/api/scan/:scanId/rerun', scanCreationLimiter, async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    if (ACTIVE_SCAN_STATUSES.has(session.status) || scanManager.isScanActive(session.scanId)) {
      res.status(409).json({
        error: 'This scan is still active. Wait for completion or cancel it before starting a clean re-run.',
      });
      return;
    }

    let snapshot = scanManager.getIngestionSnapshot(session.scanId);
    if (!snapshot && session.sourceType === 'sample') {
      const matchedSample = listSampleProjects().find(
        (sample) => sample.name === session.projectName || session.projectName.includes(sample.id),
      );
      if (matchedSample) {
        try {
          snapshot = loadSampleProjectForScan(matchedSample.id);
        } catch {
          snapshot = undefined;
        }
      }
    } else if (!snapshot && session.sourceType === 'fixture') {
      const files = getVulnerableFixtureFiles();
      snapshot = ingestFileBatch(
        files.map((f) => ({ path: f.path, content: f.content })),
        VULNERABLE_FIXTURE_PROJECT_NAME,
        'fixture',
        'Built-in Sentinel V1 Test Fixture (nova-commerce-fixture)',
      );
    }

    if (!snapshot) {
      res.status(409).json({
        error:
          'Original uploaded source files are not retained across server restarts for privacy. Please re-select the local folder or ZIP archive to run a fresh scan.',
      });
      return;
    }

    const workspaceId = session.ownerWorkspaceId;
    let releaseSlot: (() => void) | null = null;
    try {
      releaseSlot = await reserveScanSlot(workspaceId, res);
      if (!releaseSlot) return;
      const languageMode = parseLanguageMode(req.body?.languageMode ?? session.result?.languageMode);
      const newScanId = await scanManager.startAsyncScanSession(snapshot, session.mode, workspaceId, {
        languageMode,
      });
      res.status(202).json({
        scanId: newScanId,
        previousScanId: session.scanId,
        mode: session.mode,
        languageMode,
        projectName: snapshot.projectName,
        rerunMode: 'clean-restart',
      });
    } catch {
      res.status(503).json({ error: 'Unable to persist scan session. Please retry.' });
    } finally {
      releaseSlot?.();
    }
  });

  // 5b. Delete Scan (Ownership + CSRF Enforced; protects actively running scans)
  app.delete('/api/scan/:scanId', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    if (ACTIVE_SCAN_STATUSES.has(session.status) || scanManager.isScanActive(session.scanId)) {
      res.status(409).json({
        error: 'Cannot delete a scan while analysis is actively running.',
      });
      return;
    }

    const deleted = await repository.deleteScan(session.scanId);
    scanManager.deleteIngestionSnapshot(session.scanId, session.ownerWorkspaceId);
    logger.info('scan_deleted', { scanId: session.scanId, deleted });
    res.json({ deleted, scanId: session.scanId });
  });

  // 6. Real-Time SSE Scan Progress Stream (Ownership Enforced)
  app.get('/api/scan/:scanId/events', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;
    const { scanId } = session;

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    let closed = false;
    const sendEvent = (payload: unknown) => {
      if (closed || res.writableEnded) return;
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    if (session.status === 'completed' || session.status === 'partial') {
      sendEvent({
        type: 'complete',
        scanId,
        status: session.status,
        stages: session.stages,
        result: session.result,
      });
      res.end();
      return;
    }
    if (session.status === 'cancelled') {
      sendEvent({
        type: 'cancelled',
        scanId,
        status: 'cancelled',
        stages: session.stages,
        error: session.error || 'Scan cancelled by user.',
      });
      res.end();
      return;
    }
    if (session.status === 'failed' || session.status === 'interrupted') {
      sendEvent({
        type: 'error',
        scanId,
        status: session.status,
        stages: session.stages,
        error:
          session.error ||
          (session.status === 'interrupted'
            ? 'Analysis was interrupted before completion.'
            : 'Security analysis failed unexpectedly.'),
      });
      res.end();
      return;
    }

    sendEvent({
      type: 'stage',
      scanId,
      status: session.status,
      stages: session.stages,
      telemetry: scanManager.getLiveTelemetry(scanId),
    });

    // The client may already have gone while authorization was awaiting storage.
    if (res.destroyed) return;

    const keepalive = setInterval(() => {
      if (!closed && !res.writableEnded) {
        res.write(': keepalive\n\n');
      }
    }, 15_000);
    keepalive.unref?.();

    let unsubscribe: (() => void) | null = null;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearInterval(keepalive);
      unsubscribe?.();
    };

    // Listen before awaiting: a disconnect during the subscription would otherwise be missed.
    res.on('close', cleanup);
    req.on('error', cleanup);

    try {
      const off = await scanManager.subscribeToScanSession(scanId, (update) => {
        sendEvent(update);
        if (update.type === 'complete' || update.type === 'error' || update.type === 'cancelled') {
          cleanup();
          if (!res.writableEnded) res.end();
        }
      });
      if (closed) off?.();
      else unsubscribe = off;
    } catch {
      cleanup();
      if (!res.writableEnded) res.end();
    }
  });

  // 7. Retrieve Findings with Optional Classification / Severity / Verification Filters
  app.get('/api/scan/:scanId/findings', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    const perspectiveRaw = typeof req.query.perspective === 'string' ? req.query.perspective.trim() : '';
    const severityRaw = typeof req.query.severity === 'string' ? req.query.severity.trim() : '';
    const verificationRaw =
      typeof req.query.verificationStatus === 'string' ? req.query.verificationStatus.trim() : '';

    if (perspectiveRaw && !VALID_PERSPECTIVES.has(perspectiveRaw)) {
      res.status(400).json({ error: 'Invalid threat perspective filter.' });
      return;
    }
    if (severityRaw && !VALID_SEVERITIES.has(severityRaw)) {
      res.status(400).json({ error: 'Invalid severity filter.' });
      return;
    }
    if (verificationRaw && !VALID_VERIFICATION.has(verificationRaw)) {
      res.status(400).json({ error: 'Invalid verification status filter.' });
      return;
    }

    const findings = await repository.getScanFindings(session.scanId, {
      perspective: perspectiveRaw ? (perspectiveRaw as ThreatPerspectiveId) : undefined,
      severity: severityRaw ? (severityRaw as Severity) : undefined,
      verificationStatus: verificationRaw ? (verificationRaw as VerificationStatus) : undefined,
    });

    res.json({
      scanId: session.scanId,
      status: session.status,
      total: findings.length,
      findings,
    });
  });

  // 7b. Retrieve Single Finding by ID
  app.get('/api/scan/:scanId/findings/:findingId', async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!FINDING_ID_REGEX.test(findingId)) {
      res.status(400).json({ error: 'Invalid finding identifier.' });
      return;
    }
    const session = await authorizeScan(req, res, scanId);
    if (!session) return;

    const finding = await repository.getFinding(session.scanId, findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found in this scan.' });
      return;
    }
    res.json({ scanId: session.scanId, finding });
  });

  // Advisory review state; authorization and CSRF are enforced by the existing API middleware.
  app.post('/api/scan/:scanId/findings/:findingId/review', async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!FINDING_ID_REGEX.test(findingId)) { res.status(400).json({ error: 'Invalid finding identifier.' }); return; }
    const session = await authorizeScan(req, res, scanId);
    if (!session) return;
    if (!session.result || !['completed', 'partial'].includes(session.status)) { res.status(409).json({ error: 'Review requires a finished scan.' }); return; }
    const state = parseReviewState(req.body?.state);
    if (!state) { res.status(400).json({ error: 'Invalid review state.' }); return; }
    if (!repository.updateFindingReview) { res.status(501).json({ error: 'Finding review is not available for this storage backend.' }); return; }
    const review = { state, reason: REVIEW_REASON[state], reviewedAt: new Date().toISOString() };
    try {
      if (!await repository.updateFindingReview(session.scanId, findingId, review)) { res.status(404).json({ error: 'Finding not found.' }); return; }
    } catch (err) {
      if (err instanceof Error && err.message === 'Review history capacity reached.') { res.status(409).json({ error: 'Review history capacity reached.' }); return; }
      throw err;
    }
    const saved = await repository.getFinding(session.scanId, findingId);
    res.json({ review: saved?.review, reviewHistory: saved?.reviewHistory });
  });

  // Compare only explicitly selected, authorized scan records.
  app.get('/api/scan/:scanId/compare/:baselineId', async (req, res) => {
    const current = await authorizeScan(req, res, req.params.scanId);
    if (!current) return;
    const baseline = await authorizeScan(req, res, req.params.baselineId);
    if (!baseline) return;
    const comparison = current.result && baseline.result ? compareScanFindings(current.result, baseline.result) : null;
    if (!comparison) { res.status(409).json({ error: 'Select a comparable finished scan of the same project, source type, and analysis mode.' }); return; }
    res.json({ comparison });
  });

  // 7c. Retrieve Scan Coverage Summary
  app.get('/api/scan/:scanId/coverage', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    const coverage = await repository.getScanCoverage(session.scanId);
    if (!coverage) {
      res.status(409).json({ error: 'Coverage summary is not available for this scan state.' });
      return;
    }
    res.json({ scanId: session.scanId, status: session.status, coverage });
  });

  // 8. Authoritative Report Exports (JSON & Hardened HTML, Ownership Enforced)
  app.get('/api/scan/:scanId/report.json', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;
    if (!session.result) {
      res.status(409).json({
        error: 'Report export is unavailable until analysis produces a result.',
      });
      return;
    }

    const filename = buildSafeReportFilename(session.result, 'json');
    const json = buildJsonReportPayload(session.result);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(json);
  });

  app.get('/api/scan/:scanId/report.html', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;
    if (!session.result) {
      res.status(409).json({
        error: 'Report export is unavailable until analysis produces a result.',
      });
      return;
    }

    const filename = buildSafeReportFilename(session.result, 'html');
    const html = buildHtmlReport(session.result);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline';");
    res.setHeader('Cache-Control', 'no-store');
    res.send(html);
  });

  // 9. Optional Server-Side Gemini Explanation Enrichment (Ownership + CSRF + Rate Limit Enforced)
  app.post('/api/scan/:scanId/findings/:findingId/explain', geminiExplainLimiter, async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!UUID_REGEX.test(scanId) || !FINDING_ID_REGEX.test(findingId)) {
      res.status(400).json({ error: 'Invalid scan or finding identifier.' });
      return;
    }
    const session = await authorizeScan(req, res, scanId);
    if (!session) return;
    if (!session.result) {
      res.status(409).json({ error: 'Scan results are not ready for explanation enrichment.' });
      return;
    }

    const finding = await repository.getFinding(session.scanId, findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found in this scan.' });
      return;
    }

    if (finding.aiEnriched) {
      res.json({ aiEnriched: finding.aiEnriched });
      return;
    }

    try {
      const enriched = await explainFinding(finding);
      await repository.updateFindingAiEnrichment(session.scanId, findingId, enriched);
      sentinelMetrics.recordGeminiExplain(true);
      res.json({ aiEnriched: enriched });
    } catch (err) {
      sentinelMetrics.recordGeminiExplain(false);
      const rawMessage =
        err instanceof Error
          ? err.message
          : 'Gemini explanation service failed. Deterministic guidance remains available.';
      const isTimeout = /timed out|timeout/i.test(rawMessage);
      const safeMessage =
        isProd && !/Gemini|Deterministic|configured|timed out|malformed|invalid|missing|empty/i.test(rawMessage)
          ? 'Gemini explanation service is currently unavailable. Deterministic guidance remains available.'
          : rawMessage;
      res.status(isTimeout ? 504 : 503).json({ error: safeMessage });
    }
  });

  // Helper: Resolve in-memory scan file snapshot for remediation & rescan verification
  // (Reloads allowlisted built-in sample or fixture deterministically if evicted from LRU cache.)
  function resolveScanIngestionSnapshot(
    scanId: string,
    scanResult: NonNullable<Awaited<ReturnType<typeof authorizeScan>>>['result'],
  ) {
    const cached = scanManager.getIngestionSnapshot(scanId);
    if (cached) return cached;
    if (!scanResult) return null;

    if (scanResult.project.sourceType === 'sample') {
      const matchedSample = listSampleProjects().find(
        (sample) =>
          sample.name === scanResult.project.projectName ||
          scanResult.project.sourceLabel.includes(sample.id) ||
          scanResult.project.sourceLabel.includes(sample.name),
      );
      if (matchedSample) {
        try {
          const reloaded = loadSampleProjectForScan(matchedSample.id);
          scanManager.cacheIngestionSnapshot(scanId, reloaded);
          return reloaded;
        } catch {
          return null;
        }
      }
    } else if (scanResult.project.sourceType === 'fixture') {
      const files = getVulnerableFixtureFiles();
      const reloaded = ingestFileBatch(
        files.map((f) => ({ path: f.path, content: f.content })),
        VULNERABLE_FIXTURE_PROJECT_NAME,
        'fixture',
        'Built-in Sentinel V1 Test Fixture (nova-commerce-fixture)',
      );
      scanManager.cacheIngestionSnapshot(scanId, reloaded);
      return reloaded;
    }

    return null;
  }

  // 10. Evidence-Backed Remediation Intelligence Plan (Read-only, Ownership Enforced)
  app.get('/api/scan/:scanId/findings/:findingId/remediation', async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!UUID_REGEX.test(scanId) || !FINDING_ID_REGEX.test(findingId)) {
      res.status(400).json({ error: 'Invalid scan or finding identifier.' });
      return;
    }
    const session = await authorizeScan(req, res, scanId);
    if (!session) return;
    if (!session.result) {
      res.status(409).json({ error: 'Scan results are not ready for remediation analysis.' });
      return;
    }

    const finding = await repository.getFinding(session.scanId, findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found in this scan.' });
      return;
    }

    const snapshot = resolveScanIngestionSnapshot(session.scanId, session.result);
    const remediationPlan = generateRemediationPlan(finding, snapshot?.files ?? []);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      remediationPlan,
      snapshotAvailable: Boolean(snapshot),
    });
  });

  // 11. Approval-Gated Verified Remediation Workflow (Ownership + CSRF + Explicit Approval Required)
  // Applies patches strictly to an in-memory copy of the scan snapshot — NEVER mutates files on disk.
  app.post('/api/scan/:scanId/findings/:findingId/remediation/apply-and-verify', async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!UUID_REGEX.test(scanId) || !FINDING_ID_REGEX.test(findingId)) {
      res.status(400).json({ error: 'Invalid scan or finding identifier.' });
      return;
    }
    const session = await authorizeScan(req, res, scanId);
    if (!session) return;
    if (!session.result) {
      res.status(409).json({ error: 'Scan results are not ready for remediation verification.' });
      return;
    }

    const finding = await repository.getFinding(session.scanId, findingId);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found in this scan.' });
      return;
    }

    const body = (req.body || {}) as {
      approved?: unknown;
      patches?: unknown;
    };

    const approved = body.approved === true;
    const snapshot = resolveScanIngestionSnapshot(session.scanId, session.result);

    if (!snapshot) {
      res.status(409).json({
        error:
          'In-memory source snapshot for this scan is no longer cached. Re-run the scan to execute live remediation verification.',
      });
      return;
    }

    // Build proposed patches either from explicit validated request patches or deterministic plan
    let patches: { file: string; proposedCode: string }[] = [];
    if (Array.isArray(body.patches) && body.patches.length > 0) {
      if (body.patches.length > 10) {
        res.status(400).json({ error: 'Remediation verification accepts at most 10 file patches per request.' });
        return;
      }
      for (const rawPatch of body.patches) {
        if (
          !rawPatch ||
          typeof rawPatch !== 'object' ||
          typeof (rawPatch as { file?: unknown }).file !== 'string' ||
          typeof (rawPatch as { proposedCode?: unknown }).proposedCode !== 'string'
        ) {
          res.status(400).json({ error: 'Each patch must include string "file" and "proposedCode" fields.' });
          return;
        }
        const patchFile = (rawPatch as { file: string }).file.trim();
        const proposedCode = (rawPatch as { proposedCode: string }).proposedCode;
        if (!patchFile || patchFile.includes('..') || path.isAbsolute(patchFile)) {
          res.status(400).json({ error: 'Patch file path must be a safe relative project path.' });
          return;
        }
        if (Buffer.byteLength(proposedCode, 'utf8') > 512 * 1024) {
          res.status(400).json({ error: 'Patched file content exceeds the 512 KB safety limit.' });
          return;
        }
        patches.push({ file: patchFile, proposedCode });
      }
    } else {
      const plan = generateRemediationPlan(finding, snapshot.files);
      if (plan.patchProposal?.canAutoPatch) {
        patches = [
          {
            file: plan.patchProposal.file,
            proposedCode: plan.patchProposal.proposedCode,
          },
        ];
      }
    }

    try {
      const verification = await verifyRemediationWorkflow({
        scanFiles: snapshot,
        originalResult: session.result,
        targetFinding: finding,
        approved,
        patches,
        mode: session.result.mode,
        languageMode: session.result.languageMode ?? 'auto',
      });
      await repository
        .saveRemediationVerification?.(session.scanId, findingId, verification)
        .catch(() => {});
      res.setHeader('Cache-Control', 'no-store');
      res.json({ verification });
    } catch (err) {
      logger.error('remediation.verify.error', {
        scanId: session.scanId,
        findingId,
        error: err instanceof Error ? err.message : String(err),
      });
      res.status(500).json({ error: 'Remediation verification encountered an unexpected error.' });
    }
  });

  // 11b. Persisted Remediation Verification History (Ownership Enforced)
  app.get('/api/scan/:scanId/remediation/history', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;
    const findingId = typeof req.query.findingId === 'string' ? req.query.findingId.trim() : undefined;
    if (findingId && !FINDING_ID_REGEX.test(findingId)) {
      res.status(400).json({ error: 'Invalid finding identifier filter.' });
      return;
    }
    const history = (await repository.getRemediationHistory?.(session.scanId, findingId)) ?? [];
    res.setHeader('Cache-Control', 'no-store');
    res.json({ scanId: session.scanId, history });
  });

  // Ensure unknown /api/* routes ALWAYS return JSON 404 and are never swallowed by SPA fallback
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Express error boundary: never leak internal stack traces or filesystem paths
  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const status =
      typeof err === 'object' && err !== null && 'status' in err && typeof (err as { status: unknown }).status === 'number'
        ? (err as { status: number }).status
        : 500;
    const isBodyTooLarge =
      typeof err === 'object' && err !== null && 'type' in err && (err as { type: unknown }).type === 'entity.too.large';

    if (req.path.startsWith('/api/')) {
      if (isBodyTooLarge) {
        res.status(413).json({ error: 'Request payload exceeds the 20 MB limit.' });
        return;
      }
      if (status === 400) {
        res.status(400).json({ error: 'Malformed JSON request payload.' });
        return;
      }
      logger.error('api_unhandled_error', { path: req.path, status });
      res.status(status >= 400 && status < 600 ? status : 500).json({
        error: 'An unexpected server error occurred. Please retry.',
      });
      return;
    }

    res.status(status >= 400 && status < 600 ? status : 500).send('Internal server error.');
  });

  if (!options?.disableFrontendStatic) {
    // Mount Vite dev middleware strictly in development; serve compiled static assets in production
    const hasDevSource = fs.existsSync(path.join(__dirname, 'src', 'main.tsx'));
    if (!isProd && hasDevSource) {
      const { createServer: createViteServer } = await import('vite');
      const hmrDisabled = process.env.DISABLE_HMR === 'true';
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          allowedHosts: true,
          hmr: !hmrDisabled,
          watch: hmrDisabled ? null : undefined,
        },
        appType: 'spa',
      });
      app.locals.viteServer = vite;
      // Vite serves the project root (including data/*.sqlite): keep DNS-rebound pages out.
      app.use(localHostHeaderGuard);
      app.use(vite.middlewares);
    } else {
      const distDir =
        fs.existsSync(path.join(__dirname, 'index.html')) && !hasDevSource
          ? __dirname
          : path.join(__dirname, 'dist');

      if (!fs.existsSync(path.join(distDir, 'index.html'))) {
        throw new Error(`Production frontend bundle not found at ${distDir}. Run "npm run build" first.`);
      }

      app.use(
        express.static(distDir, {
          index: false,
          maxAge: '1h',
        }),
      );
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  return app;
}

function resolveCliFlag(flagName: string): string | undefined {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === flagName && args[i + 1] && !args[i + 1].startsWith('-')) {
      return args[i + 1];
    }
    if (arg.startsWith(`${flagName}=`)) {
      return arg.slice(flagName.length + 1);
    }
  }
  return undefined;
}

export function resolveListenConfig(
  env: NodeJS.ProcessEnv = process.env,
  argv: string[] = process.argv.slice(2),
): { port: number; host: string } {
  const getArgFlag = (flagName: string): string | undefined => {
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      if (arg === flagName && argv[i + 1] && !argv[i + 1].startsWith('-')) {
        return argv[i + 1];
      }
      if (arg.startsWith(`${flagName}=`)) {
        return arg.slice(flagName.length + 1);
      }
    }
    return undefined;
  };
  const cliPort = Number(getArgFlag('--port'));
  const envPort = Number(env.PORT);
  const nginxPort = Number(env.NGINX_PORT);
  const defaultAppPort = Number(env.DEFAULT_APP_PORT) || 3000;

  let port = defaultAppPort;
  if (Number.isInteger(cliPort) && cliPort > 0) {
    port = cliPort;
  } else if (Number.isInteger(envPort) && envPort > 0) {
    // Avoid colliding with the reverse proxy's NGINX_PORT if inherited in dev
    port = nginxPort > 0 && envPort === nginxPort && env.NODE_ENV !== 'production'
      ? defaultAppPort
      : envPort;
  }

  // Default strictly to localhost (127.0.0.1) for local desktop security.
  // Explicit --host or HOST env var can opt in to another interface when needed.
  const host = getArgFlag('--host') || env.HOST || '127.0.0.1';
  return { port, host };
}

function checkIsDirectEntry(): boolean {
  if (typeof process.argv[1] !== 'string') return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(__filename);
  }
}

if (checkIsDirectEntry()) {
  const { port, host } = resolveListenConfig();
  createApp()
    .then((app) => {
      const server = app.listen(port, host, () => {
        logger.info('server_listening', {
          host,
          port,
          environment: process.env.NODE_ENV === 'production' ? 'production' : 'development',
          storageProvider: (app.locals.runtimeConfig as RuntimeConfigSummary | undefined)?.storageProvider,
        });
      });

      server.on('error', async (err) => {
        logger.error('server_listen_error', { host, port, error: err instanceof Error ? err.message : String(err) });
        const shutdown = app.locals.shutdown as (() => Promise<void>) | undefined;
        await shutdown?.();
        process.exit(1);
      });

      let shuttingDown = false;
      const handleShutdown = () => {
        if (shuttingDown) return;
        shuttingDown = true;

        const forceExitTimer = setTimeout(() => {
          process.exit(0);
        }, 2500);
        forceExitTimer.unref();

        const finalize = async () => {
          try {
            const viteServer = app.locals.viteServer as { close?: () => Promise<void> } | undefined;
            await viteServer?.close?.();
          } catch {
            // Ignore Vite close errors during shutdown
          }
          const shutdown = app.locals.shutdown as (() => Promise<void>) | undefined;
          await shutdown?.();
          process.exit(0);
        };

        server.close(() => {
          void finalize();
        });
        // Immediately close keep-alive and SSE sockets so restart never hangs on port 3000
        server.closeAllConnections?.();
      };

      app.locals.triggerGracefulShutdown = handleShutdown;
      process.on('SIGTERM', handleShutdown);
      process.on('SIGINT', handleShutdown);
    })
    .catch((err) => {
      logger.error('server_startup_failed', {
        error: err instanceof Error ? err.message : String(err),
      });
      process.exit(1);
    });
}
