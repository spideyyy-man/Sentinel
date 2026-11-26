import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import { ALL_PERSPECTIVES, SEVERITY_ORDER } from './shared/taxonomy';
import {
  buildHtmlReport,
  buildJsonReportPayload,
  buildSafeReportFilename,
} from './shared/reportBuilder';
import type {
  Finding,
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
import { getNativeScannerCapabilities } from './server/engine/nativeScanners';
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
  apiOriginAndCorsGuard,
  createCsrfProtectionMiddleware,
  createSlidingWindowRateLimiter,
  deriveCsrfToken,
  ensureWorkspaceSession,
  resolveWorkspaceId,
} from './server/security/workspaceAuth';
import {
  SqliteScanRepository,
  type PersistedScanRecord,
  type ScanRepository,
} from './server/storage/scanRepository';
import { createConfiguredRepository } from './server/storage/storageFactory';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VALID_MODES = new Set<ScanMode>(['frontend', 'backend', 'fullstack']);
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

function parseScanMode(raw: unknown): ScanMode {
  if (typeof raw === 'string' && VALID_MODES.has(raw as ScanMode)) {
    return raw as ScanMode;
  }
  return 'fullstack';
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

  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  // Baseline security headers compatible with iframe preview & standalone deployment
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use('/api', apiOriginAndCorsGuard);
  app.use(express.json({ limit: '20mb' }));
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
    try {
      session = await scanManager.getScanSession(scanId);
    } catch {
      res.status(503).json({ error: 'Scan storage is temporarily unavailable.' });
      return null;
    }

    if (!session) {
      res.status(404).json({ error: 'Scan session not found or expired.' });
      return null;
    }

    const callerWorkspaceId = await resolveWorkspaceId(req, repository);
    if (!callerWorkspaceId || callerWorkspaceId !== session.ownerWorkspaceId) {
      res.status(403).json({
        error: 'Access denied. This scan belongs to another workspace session.',
      });
      return null;
    }

    return session;
  };

  /**
   * Enforces per-workspace and global active scan concurrency governance.
   */
  const enforceScanConcurrency = async (
    workspaceId: string,
    res: Response,
  ): Promise<boolean> => {
    const check = await scanManager.checkConcurrencyAllowance(workspaceId);
    if (!check.allowed) {
      sentinelMetrics.recordConcurrencyLimitHit();
      logger.warn('scan_concurrency_rejected', { scope: check.scope });
      res.setHeader('Retry-After', '10');
      res.status(429).json({
        error: check.error || 'Too many concurrent scans active. Please retry shortly.',
      });
      return false;
    }
    return true;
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

  // Ensure anonymous workspace session cookie, issue session-bound CSRF token, and return recent workspace scans
  app.get('/api/session', async (req, res) => {
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      const recentScans = await repository.listScansByOwner(workspaceId, 12);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        sessionActive: true,
        sessionMode: 'anonymous-workspace-cookie',
        csrfToken: deriveCsrfToken(workspaceId),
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
      try {
        const workspaceId = await ensureWorkspaceSession(req, res, repository);
        if (!(await enforceScanConcurrency(workspaceId, res))) return;
        const ingestion = await ingestZipBuffer(req.file.buffer, req.file.originalname, 'zip');
        const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId);
        res.status(202).json({ scanId, mode, projectName: ingestion.projectName });
      } catch (err) {
        sentinelMetrics.recordUploadFailure();
        const msg = err instanceof Error ? err.message : 'Unable to extract ZIP archive safely.';
        const isSizeLimit = /exceeds.*limit|ceiling/i.test(msg);
        const isStorageErr = /Storage is not configured|PostgreSQL/i.test(msg);
        res.status(isStorageErr ? 503 : isSizeLimit ? 413 : 400).json({ error: msg });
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

        try {
          const workspaceId = await ensureWorkspaceSession(req, res, repository);
          if (!(await enforceScanConcurrency(workspaceId, res))) return;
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
          const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId);
          res.status(202).json({
            scanId,
            mode,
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
        }
      });
      return;
    }

    // Safe JSON fallback for direct API clients / tests
    const { files, projectName, mode: rawMode, clientMeta } = (req.body || {}) as {
      files?: { path: string; content: string }[];
      projectName?: string;
      mode?: string;
      clientMeta?: ClientFolderSkipMetadata;
    };

    if (!Array.isArray(files) || files.length === 0) {
      sentinelMetrics.recordUploadFailure();
      res.status(400).json({ error: 'No readable source files were received from the selected folder.' });
      return;
    }

    const mode = parseScanMode(rawMode);
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      if (!(await enforceScanConcurrency(workspaceId, res))) return;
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
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId);
      res.status(202).json({
        scanId,
        mode,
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
    }
  });

  // 3. GitHub Public Repository Scan Ingestion
  app.post('/api/scan/github', scanCreationLimiter, async (req, res) => {
    const { repoUrl, mode: rawMode } = (req.body || {}) as { repoUrl?: string; mode?: string };
    if (typeof repoUrl !== 'string' || !repoUrl.trim()) {
      res.status(400).json({ error: 'Please enter a GitHub repository URL.' });
      return;
    }

    const mode = parseScanMode(rawMode);
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      if (!(await enforceScanConcurrency(workspaceId, res))) return;
      const ingestion = await ingestGitHubRepository(repoUrl, options?.githubIngestionOptions);
      if (ingestion.files.length === 0) {
        res.status(400).json({
          error:
            'The GitHub repository contained no analyzable text or source files within Sentinel V1 limits.',
        });
        return;
      }
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId);
      res.status(202).json({ scanId, mode, projectName: ingestion.projectName });
    } catch (err) {
      sentinelMetrics.recordUploadFailure();
      const rawMsg = err instanceof Error ? err.message : 'Failed to fetch GitHub repository.';
      const token = process.env.GITHUB_TOKEN?.trim();
      const safeMsg = token ? rawMsg.split(token).join('[REDACTED]') : rawMsg;
      const isStorageErr = /Storage is not configured|PostgreSQL/i.test(safeMsg);
      res.status(isStorageErr ? 503 : 400).json({ error: safeMsg });
    }
  });

  // 4. Built-in Vulnerable Test Fixture Real Scan
  app.post('/api/scan/fixture', scanCreationLimiter, async (req, res) => {
    const mode = parseScanMode(req.body?.mode);
    try {
      const workspaceId = await ensureWorkspaceSession(req, res, repository);
      if (!(await enforceScanConcurrency(workspaceId, res))) return;
      const files = getVulnerableFixtureFiles();
      const ingestion = ingestFileBatch(
        files.map((f) => ({ path: f.path, content: f.content })),
        VULNERABLE_FIXTURE_PROJECT_NAME,
        'fixture',
        'Built-in Sentinel V1 Test Fixture (nova-commerce-fixture)',
      );
      const scanId = await scanManager.startAsyncScanSession(ingestion, mode, workspaceId);
      res.status(202).json({ scanId, mode, projectName: ingestion.projectName });
    } catch {
      res.status(503).json({ error: 'Unable to persist scan session. Please retry.' });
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
      result: session.result,
      error: session.error,
    });
  });

  // 5b. Delete Scan (Ownership + CSRF Enforced; protects actively running scans)
  app.delete('/api/scan/:scanId', async (req, res) => {
    const session = await authorizeScan(req, res, req.params.scanId);
    if (!session) return;

    if (session.status === 'running' || scanManager.isScanActive(session.scanId)) {
      res.status(409).json({
        error: 'Cannot delete a scan while analysis is actively running.',
      });
      return;
    }

    const deleted = await repository.deleteScan(session.scanId);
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

    sendEvent({ type: 'stage', scanId, status: session.status, stages: session.stages });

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

    unsubscribe = await scanManager.subscribeToScanSession(scanId, (update) => {
      sendEvent(update);
      if (update.type === 'complete' || update.type === 'error') {
        cleanup();
        if (!res.writableEnded) res.end();
      }
    });

    req.on('close', cleanup);
    req.on('error', cleanup);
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
          hmr: !hmrDisabled,
          watch: hmrDisabled ? null : undefined,
        },
        appType: 'spa',
      });
      app.locals.viteServer = vite;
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

function resolveListenConfig(): { port: number; host: string } {
  const cliPort = Number(resolveCliFlag('--port'));
  const envPort = Number(process.env.PORT);
  const nginxPort = Number(process.env.NGINX_PORT);
  const defaultAppPort = Number(process.env.DEFAULT_APP_PORT) || 3000;

  let port = defaultAppPort;
  if (Number.isInteger(cliPort) && cliPort > 0) {
    port = cliPort;
  } else if (Number.isInteger(envPort) && envPort > 0) {
    // Avoid colliding with the reverse proxy's NGINX_PORT if inherited in dev
    port = nginxPort > 0 && envPort === nginxPort && process.env.NODE_ENV !== 'production'
      ? defaultAppPort
      : envPort;
  }

  const host = resolveCliFlag('--host') || process.env.HOST || '0.0.0.0';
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
