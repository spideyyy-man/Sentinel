import crypto from 'crypto';
import { ALL_PERSPECTIVES, THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type {
  ClassificationCoverageEntry,
  CoverageSummary,
  EngineExecutionRecord,
  IngestionResult,
  ScanMode,
  ScanResult,
  ScanStageId,
  ScanStageState,
} from '../../shared/types';
import { runAppSecurityContextAnalysis } from './appSecurityContext';
import { isGeminiConfigured } from './geminiExplainer';
import { runLayer1ConfigAndSecrets } from './layer1ConfigSecrets';
import { runLayer2AstAnalysis } from './layer2AstAnalyzer';
import { runLayer3SourceToSink } from './layer3SourceToSink';
import { runLayer4Dependencies, type OsvQueryOptions } from './layer4Dependencies';
import {
  computePerspectiveSummaries,
  computeSeverityTotals,
  computeVerificationTotals,
  correlateFindings,
} from './layer5Correlator';
import { analyzeProjectStructure } from './projectUnderstanding';
import {
  SqliteScanRepository,
  type PersistedScanRecord,
  type ScanRepository,
} from '../storage/scanRepository';

export interface ScanProgressUpdate {
  type: 'stage' | 'complete' | 'error';
  scanId: string;
  status?: PersistedScanRecord['status'];
  stages: ScanStageState[];
  result?: ScanResult;
  error?: string;
}

function createInitialStages(mode: ScanMode): ScanStageState[] {
  return [
    { id: 'ingestion', label: 'Project ingestion', status: 'pending', detail: 'Validating archive structure and file boundaries' },
    { id: 'technology_detection', label: 'Technology detection', status: 'pending', detail: 'Identifying frameworks, languages, and databases' },
    { id: 'structure_analysis', label: 'Application structure analysis', status: 'pending', detail: 'Mapping routes, middleware, auth, and file sinks' },
    {
      id: 'frontend_analysis',
      label: 'Frontend analysis',
      status: mode === 'backend' ? 'skipped' : 'pending',
      detail: mode === 'backend' ? 'Skipped in Backend-only scan mode' : 'Checking DOM sinks, token storage, and client config',
    },
    {
      id: 'backend_analysis',
      label: 'Backend analysis',
      status: mode === 'frontend' ? 'skipped' : 'pending',
      detail: mode === 'frontend' ? 'Skipped in Frontend-only scan mode' : 'Running AST rules and source-to-sink taint tracing',
    },
    { id: 'dependency_config', label: 'Dependency & configuration analysis', status: 'pending', detail: 'Checking secrets, container config, and OSV advisories' },
    { id: 'threat_classification', label: 'Threat classification', status: 'pending', detail: 'Correlating unique findings across 6 threat perspectives' },
    { id: 'report_generation', label: 'Report generation', status: 'pending', detail: 'Assembling evidence registry and coverage boundaries' },
  ];
}

function yieldEventLoop(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 25));
}

export async function runScanPipeline(
  ingestion: IngestionResult,
  mode: ScanMode,
  options?: {
    scanId?: string;
    onStageUpdate?: (stages: ScanStageState[]) => void;
    fastMode?: boolean;
    osvOptions?: OsvQueryOptions;
  },
): Promise<ScanResult> {
  const scanId = options?.scanId || crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const startMs = Date.now();
  const stages = createInitialStages(mode);
  const engines: EngineExecutionRecord[] = [];
  const limitations: string[] = [];

  const emitStage = async (
    id: ScanStageId,
    status: ScanStageState['status'],
    detail: string,
  ) => {
    const stage = stages.find((s) => s.id === id);
    if (stage) {
      stage.status = status;
      stage.detail = detail;
      if (status === 'running') stage.startedAt = Date.now();
      if (status === 'completed' || status === 'partial' || status === 'failed' || status === 'skipped') {
        stage.completedAt = Date.now();
      }
    }
    options?.onStageUpdate?.(stages.map((s) => ({ ...s })));
    if (!options?.fastMode) {
      await yieldEventLoop();
    }
  };

  // Stage 1: Project ingestion (already validated safely before orchestrator invocation)
  await emitStage(
    'ingestion',
    'completed',
    `Ingested ${ingestion.files.length} analyzable files (${ingestion.skippedFiles} skipped safely)`,
  );

  // Stage 2 & 3: Technology detection & Application structure analysis
  await emitStage('technology_detection', 'running', 'Inspecting manifests, lockfiles, and source files');
  const tStructStart = Date.now();
  const project = analyzeProjectStructure(ingestion);
  await emitStage(
    'technology_detection',
    'completed',
    `Detected ${project.languages.map((l) => l.name).slice(0, 3).join(', ') || 'no supported code languages'}${project.frameworks.length > 0 ? ` · ${project.frameworks.map((f) => f.name).join(', ')}` : ''}`,
  );

  await emitStage('structure_analysis', 'running', 'Mapping API routes, auth handlers, and database indicators');
  await emitStage(
    'structure_analysis',
    'completed',
    `Mapped ${project.routes.length} routes, ${project.databases.length} database indicator(s), and ${project.configFiles.length} config files (${Date.now() - tStructStart}ms)`,
  );

  // Stage 4 & 5: AST Analysis + Source-to-Sink Taint Tracking
  if (mode !== 'backend') {
    await emitStage('frontend_analysis', 'running', 'Analyzing React/JS/TS AST patterns and client trust boundaries');
  }
  if (mode !== 'frontend') {
    await emitStage('backend_analysis', 'running', 'Analyzing Express/Node AST rules and source-to-sink data flows');
  }

  const tAstStart = Date.now();
  const astResult = runLayer2AstAnalysis(ingestion.files, mode);
  const appCtxResult = runAppSecurityContextAnalysis(ingestion.files, mode);
  const astDuration = Date.now() - tAstStart;

  const tTaintStart = Date.now();
  const taintResult = runLayer3SourceToSink(ingestion.files, mode);
  const taintDuration = Date.now() - tTaintStart;

  if (mode !== 'backend') {
    await emitStage(
      'frontend_analysis',
      'completed',
      `Inspected ${astResult.frontendFilesAnalyzed} frontend/shared JS/TS file(s) and collected ${astResult.codeQualitySignals.length} separate maintainability signal(s)`,
    );
  }
  if (mode !== 'frontend') {
    await emitStage(
      'backend_analysis',
      'completed',
      `Inspected ${astResult.backendFilesAnalyzed} backend/shared JS/TS file(s) with AST, app-context (CSRF/headers), and bounded inter-procedural taint tracing`,
    );
  }

  const layer2CombinedDetections = [...astResult.detections, ...appCtxResult.detections];
  const layer2FilesAnalyzed = astResult.frontendFilesAnalyzed + astResult.backendFilesAnalyzed;

  engines.push({
    id: 'layer2-ts-ast',
    name: 'Babel TypeScript/JSX AST & App-Context Analyzer',
    layer: 'Layer 2 — AST Analysis',
    status: layer2FilesAnalyzed > 0 || appCtxResult.filesAnalyzed > 0 ? 'executed' : 'skipped',
    filesAnalyzed: Math.max(layer2FilesAnalyzed, appCtxResult.filesAnalyzed),
    findingsProduced: layer2CombinedDetections.length,
    durationMs: astDuration,
    notes:
      layer2FilesAnalyzed > 0 || appCtxResult.filesAnalyzed > 0
        ? `Executed deterministic AST and application-context rules (NoSQL, deserialization, dynamic execution, DOM XSS, CSRF, security headers, auth/JWT/CORS) for ${mode} mode.`
        : 'No JS/TS files matched the selected scan scope.',
  });

  engines.push({
    id: 'layer3-taint',
    name: 'Bounded Inter-Procedural Source-to-Sink Engine',
    layer: 'Layer 3 — Data-Flow Tracing',
    status: taintResult.filesAnalyzed > 0 ? 'executed' : 'skipped',
    filesAnalyzed: taintResult.filesAnalyzed,
    findingsProduced: taintResult.detections.length,
    durationMs: taintDuration,
    notes:
      'Traces untrusted HTTP and DOM sources through assignments, object properties, destructuring, and statically resolvable local function/module calls (max depth 4) with context-sensitive sanitizers into SQL, NoSQL, shell, dynamic execution, deserialization, filesystem, SSRF, DOM XSS, and redirect sinks. Dynamic dispatch and third-party packages are not traced.',
  });

  // Stage 6: Config, Secrets & Dependencies
  await emitStage('dependency_config', 'running', 'Inspecting secrets, container config, and OSV dependency advisories');
  const tL1Start = Date.now();
  const layer1 = runLayer1ConfigAndSecrets(ingestion.files, mode);
  const l1Duration = Date.now() - tL1Start;

  const tL4Start = Date.now();
  const layer4 = await runLayer4Dependencies(ingestion.files, mode, options?.osvOptions);
  const l4Duration = Date.now() - tL4Start;

  engines.push({
    id: 'layer1-secrets-config',
    name: 'Config, Secret & Container Analyzer',
    layer: 'Layer 1 — File & Config',
    status: layer1.filesAnalyzed > 0 ? 'executed' : 'skipped',
    filesAnalyzed: layer1.filesAnalyzed,
    findingsProduced: layer1.detections.length,
    durationMs: l1Duration,
    notes: 'Deterministic secret pattern scanner (Gitleaks CLI fallback), dotenv, TLS, Dockerfile, and npm lifecycle checks.',
  });

  engines.push({
    id: 'layer4-osv',
    name: 'OSV.dev Dependency Intelligence',
    layer: 'Layer 4 — Dependencies',
    status: layer4.osvStatus,
    filesAnalyzed: layer4.filesAnalyzed,
    findingsProduced: layer4.detections.length,
    durationMs: l4Duration,
    notes: layer4.osvNote,
  });

  // Honest disclosure of unavailable external binaries in this container runtime
  engines.push({
    id: 'external-semgrep-gitleaks',
    name: 'External Semgrep / Gitleaks CLI Binaries',
    layer: 'Layer 4 — External CLI Tools',
    status: 'unavailable',
    filesAnalyzed: 0,
    findingsProduced: 0,
    durationMs: 0,
    notes:
      'Semgrep and Gitleaks native binaries are not installed in this runtime environment. Sentinel executed its built-in @babel/parser TypeScript/JSX AST engine, intra-procedural taint tracker, and deterministic secret rules instead.',
  });

  await emitStage(
    'dependency_config',
    layer4.osvStatus === 'partial' || layer4.osvStatus === 'failed' ? 'partial' : 'completed',
    layer4.osvStatus === 'partial' || layer4.osvStatus === 'failed'
      ? `Config & secret checks completed; dependency intelligence partial (${layer4.osvNote})`
      : `Scanned ${layer1.filesAnalyzed} config/source files and ${layer4.filesAnalyzed} manifest/lockfile(s)`,
  );

  // Stage 7: Correlation & Threat Classification
  await emitStage('threat_classification', 'running', 'Deduplicating overlapping detections and mapping to 6 threat perspectives');
  const allRaw = [
    ...layer1.detections,
    ...layer2CombinedDetections,
    ...taintResult.detections,
    ...layer4.detections,
  ];
  const uniqueFindings = correlateFindings(allRaw);
  const severityTotals = computeSeverityTotals(uniqueFindings);
  const verificationTotals = computeVerificationTotals(uniqueFindings);
  const perspectives = computePerspectiveSummaries(uniqueFindings, mode);

  await emitStage(
    'threat_classification',
    'completed',
    `Correlated ${allRaw.length} raw detection(s) into ${uniqueFindings.length} unique global finding(s)`,
  );

  // Stage 8: Report Generation
  await emitStage('report_generation', 'running', 'Finalizing coverage boundaries and exportable report model');

  // Honest limitations list
  limitations.push(
    'Static analysis only: Sentinel never executes uploaded project code, install scripts, or dynamic exploit probes against your app.',
  );
  limitations.push(
    'External CLI scanners (Semgrep, Gitleaks) are unavailable in this runtime; detection relies on Sentinel’s @babel/parser TypeScript/JSX AST engine, bounded inter-procedural source-to-sink tracer (max call depth 4), and deterministic rules.',
  );
  if (layer4.osvStatus === 'partial' || layer4.osvStatus === 'failed') {
    limitations.push(layer4.osvNote);
  }
  if (mode === 'frontend') {
    limitations.push('Frontend-only scan mode: backend routes, SQL/NoSQL/command injection sinks, CSRF/header checks, and Dockerfile checks were intentionally skipped.');
  } else if (mode === 'backend') {
    limitations.push('Backend-only scan mode: client-side DOM/XSS checks and frontend code quality signals were intentionally skipped.');
  }
  limitations.push(
    'Infrastructure, Data, and Supply Chain perspectives reflect V1 static file-based checks only; live cloud IAM, reverse-proxy/CDN headers outside scanned files, network firewalls, and runtime database controls are not tested.',
  );
  if (project.unsupportedEcosystemWarnings.length > 0) {
    limitations.push(...project.unsupportedEcosystemWarnings);
  }

  const testedAreas: string[] = [];
  const untestedOrLimitedAreas: string[] = [
    'Dynamic runtime exploit verification (DAST)',
    'Whole-program taint across dynamic dispatch, higher-order callbacks, or third-party node_modules (bounded static depth 4 only)',
    'Live cloud infrastructure, external CDN/reverse-proxy headers, IAM, and TLS handshakes',
  ];

  if (mode === 'frontend' || mode === 'fullstack') {
    testedAreas.push('Client-side DOM XSS (innerHTML/outerHTML/insertAdjacentHTML/document.write/dangerouslySetInnerHTML), open redirect, token storage, and exposed frontend secrets');
    testedAreas.push('Frontend maintainability & code quality signals (tracked separately from vulnerabilities)');
  } else {
    untestedOrLimitedAreas.push('Frontend DOM security checks (skipped in Backend mode)');
  }

  if (mode === 'backend' || mode === 'fullstack') {
    testedAreas.push('Backend AST, app-context & bounded inter-procedural taint analysis (SQLi, NoSQLi, Command Injection, Dynamic Code Execution, Unsafe Deserialization, Path Traversal, SSRF, CSRF, Security Headers, BOLA/IDOR, JWT, Hashing, CORS, Uploads)');
    testedAreas.push('Container (Dockerfile) and server configuration exposure');
  } else {
    untestedOrLimitedAreas.push('Backend API, SQL/NoSQL/command injection, CSRF/headers, and Dockerfile checks (skipped in Frontend mode)');
  }

  testedAreas.push('Exposed credentials, committed .env files, and package lifecycle scripts');
  testedAreas.push(
    layer4.osvStatus === 'executed'
      ? `Resolved npm dependencies (${layer4.resolvedPackageCount} package(s)) via live OSV.dev`
      : `Dependency analysis (${layer4.osvStatus}): ${layer4.osvNote}`,
  );

  // Dimension A: File Processing
  const unsupportedFiles = project.languages
    .filter((l) => l.supported === 'unsupported')
    .reduce((sum, l) => sum + l.fileCount, 0);

  // Dimension B: Engine Execution
  const executedEngines = engines.filter((e) => e.status === 'executed').length;
  const partialEngines = engines.filter((e) => e.status === 'partial').length;
  const unavailableEngines = engines.filter((e) => e.status === 'unavailable').length;
  const skippedEngines = engines.filter((e) => e.status === 'skipped').length;
  const failedEngines = engines.filter((e) => e.status === 'failed').length;
  const availableEngines = engines.length - unavailableEngines;

  // Dimension C & D: Security Check Coverage + Threat Classification Coverage
  const triggeredCategoryCodes = new Set<string>();
  for (const f of uniqueFindings) {
    for (const m of f.perspectives) {
      triggeredCategoryCodes.add(`${m.perspective}:${m.categoryCode}`);
    }
  }

  let applicableChecks = 0;
  let executedChecks = 0;
  let unsupportedChecks = 0;
  const classificationCoverage: ClassificationCoverageEntry[] = [];

  for (const pId of ALL_PERSPECTIVES) {
    const def = THREAT_PERSPECTIVES[pId];
    const summary = perspectives[pId];
    const totalCats = def.subcategories.length;
    const implementedCats = def.subcategories.filter((s) => s.v1Implemented).length;
    const notImplementedCats = totalCats - implementedCats;

    applicableChecks += totalCats;
    unsupportedChecks += notImplementedCats;

    let activeInMode = implementedCats;
    if (summary.coverageStatus === 'Skipped for Mode' || summary.coverageStatus === 'Not Tested') {
      activeInMode = 0;
    } else if (mode === 'frontend' && pId === 'infrastructure') {
      // Only client transport / committed env checks run in frontend mode (1 of 2 implemented infra categories)
      activeInMode = Math.min(implementedCats, 1);
    }
    executedChecks += activeInMode;

    classificationCoverage.push({
      perspectiveId: pId,
      name: def.name,
      tier: def.tier,
      status: summary.coverageStatus,
      implementedCategories: activeInMode,
      totalCategories: totalCats,
      notTestedCategories: totalCats - activeInMode,
    });
  }

  const triggeredChecks = Math.min(executedChecks, triggeredCategoryCodes.size);
  const passedChecks = Math.max(0, executedChecks - triggeredChecks);
  const notTestedChecks = Math.max(0, applicableChecks - executedChecks);

  const coverage: CoverageSummary = {
    mode,
    analyzableFilesScanned: ingestion.files.length,
    totalFilesIngested: ingestion.totalFilesSeen,
    enginesExecuted: executedEngines,
    enginesTotal: engines.length,
    enginesPartialOrUnavailable: partialEngines + unavailableEngines + failedEngines,
    testedAreas,
    untestedOrLimitedAreas,
    fileProcessing: {
      totalFilesSeen: ingestion.totalFilesSeen,
      supportedFilesAnalyzed: ingestion.files.length,
      skippedFiles: ingestion.skippedFiles,
      unsupportedFiles,
      skippedReasons: ingestion.skippedReasons,
    },
    engineExecution: {
      totalEngines: engines.length,
      availableEngines,
      executedEngines,
      partialEngines,
      unavailableEngines,
      skippedEngines,
      failedEngines,
    },
    securityChecks: {
      applicableChecks,
      executedChecks,
      triggeredChecks,
      passedChecks,
      notTestedChecks,
      unsupportedChecks,
      denominatorLabel: `${executedChecks} of ${applicableChecks} taxonomy categories evaluated in ${mode === 'fullstack' ? 'Full Stack' : mode} mode (V1 static scope)`,
    },
    classificationCoverage,
  };

  // Honest overall scan status: any unavailable/partial/failed engine or unsupported ecosystem marks scan as 'partial'
  const hasPartial =
    unavailableEngines > 0 ||
    partialEngines > 0 ||
    failedEngines > 0 ||
    project.unsupportedEcosystemWarnings.length > 0 ||
    layer4.unresolvedRangeCount > 0 ||
    layer4.lockfileIssues.length > 0;

  const result: ScanResult = {
    scanId,
    createdAt,
    completedAt: new Date().toISOString(),
    durationMs: Math.max(1, Date.now() - startMs),
    status: hasPartial ? 'partial' : 'completed',
    mode,
    project,
    findings: uniqueFindings,
    codeQualitySignals: mode === 'backend' ? [] : astResult.codeQualitySignals,
    severityTotals,
    verificationTotals,
    perspectives,
    engines,
    stages: stages.map((s) => ({ ...s })),
    coverage,
    limitations,
    aiAvailable: isGeminiConfigured(),
  };

  await emitStage('report_generation', 'completed', `Report ready (${result.durationMs}ms)`);
  result.stages = stages.map((s) => ({ ...s }));

  return result;
}

export interface ScanSessionManagerOptions {
  retentionMs?: number;
  maxStoredScans?: number;
  scanTimeoutMs?: number;
  fastMode?: boolean;
  osvOptions?: OsvQueryOptions;
}

export class ScanSessionManager {
  readonly repository: ScanRepository;
  private readonly listeners = new Map<string, Set<(update: ScanProgressUpdate) => void>>();
  private readonly activeScanIds = new Set<string>();
  private readonly retentionMs: number;
  private readonly maxStoredScans: number;
  private readonly scanTimeoutMs: number;
  private readonly fastMode: boolean;
  private readonly osvOptions?: OsvQueryOptions;
  private cleanupTimer: NodeJS.Timeout | null = null;

  constructor(repository: ScanRepository, options?: ScanSessionManagerOptions) {
    this.repository = repository;
    const retentionHours = Number(process.env.SENTINEL_SCAN_RETENTION_HOURS) || 168; // 7 days default
    this.retentionMs = options?.retentionMs ?? Math.max(60_000, retentionHours * 60 * 60 * 1000);
    this.maxStoredScans =
      options?.maxStoredScans ?? (Number(process.env.SENTINEL_MAX_STORED_SCANS) || 200);
    this.scanTimeoutMs =
      options?.scanTimeoutMs ?? (Number(process.env.SENTINEL_SCAN_TIMEOUT_MS) || 120_000);
    this.fastMode = options?.fastMode ?? false;
    this.osvOptions = options?.osvOptions;

    // On boot, mark any previously in-flight scans as interrupted (never silently completed)
    this.repository.markInFlightScansInterrupted();
    this.runRetentionCleanup();

    this.cleanupTimer = setInterval(() => {
      this.runRetentionCleanup();
    }, 15 * 60 * 1000);
    this.cleanupTimer.unref();
  }

  runRetentionCleanup(): number {
    try {
      return this.repository.deleteExpiredScans(this.retentionMs, this.maxStoredScans);
    } catch {
      return 0;
    }
  }

  private broadcast(scanId: string, update: ScanProgressUpdate): void {
    const subs = this.listeners.get(scanId);
    if (!subs) return;
    for (const listener of subs) {
      try {
        listener(update);
      } catch {
        // Isolate subscriber callback failures
      }
    }
  }

  startAsyncScanSession(
    ingestion: IngestionResult,
    mode: ScanMode,
    ownerWorkspaceId: string,
    overrideOptions?: { fastMode?: boolean; osvOptions?: OsvQueryOptions },
  ): string {
    const scanId = crypto.randomUUID();
    const initialStages = createInitialStages(mode);

    // Persist scan creation BEFORE long-running analysis starts
    this.repository.createScan({
      scanId,
      ownerWorkspaceId,
      projectName: ingestion.projectName,
      sourceType: ingestion.sourceType,
      mode,
      stages: initialStages,
    });

    this.activeScanIds.add(scanId);

    // Run asynchronously so client can connect to SSE /api/scan/:id/events immediately
    const delayMs = overrideOptions?.fastMode || this.fastMode ? 10 : 50;
    setTimeout(async () => {
      let latestStages = initialStages;
      let timedOut = false;

      const timeoutHandle = setTimeout(() => {
        timedOut = true;
        const message = `Scan exceeded the ${Math.round(this.scanTimeoutMs / 1000)}s execution timeout.`;
        const failedStages = latestStages.map((s) =>
          s.status === 'running' ? { ...s, status: 'failed' as const, detail: message } : s,
        );
        try {
          this.repository.saveScanFailure(scanId, 'failed', message, failedStages);
        } catch {
          // Best-effort persistence on timeout
        }
        this.broadcast(scanId, {
          type: 'error',
          scanId,
          status: 'failed',
          stages: failedStages,
          error: message,
        });
        this.listeners.delete(scanId);
        this.activeScanIds.delete(scanId);
      }, this.scanTimeoutMs);
      timeoutHandle.unref?.();

      try {
        const result = await runScanPipeline(ingestion, mode, {
          scanId,
          fastMode: overrideOptions?.fastMode ?? this.fastMode,
          osvOptions: overrideOptions?.osvOptions ?? this.osvOptions,
          onStageUpdate: (stages) => {
            if (timedOut) return;
            latestStages = stages;
            try {
              this.repository.updateScanProgress(scanId, stages);
            } catch {
              // Keep SSE streaming even if an intermediate stage write fails
            }
            this.broadcast(scanId, { type: 'stage', scanId, status: 'running', stages });
          },
        });

        clearTimeout(timeoutHandle);
        if (timedOut) return;

        this.repository.saveScanResult(scanId, result);
        this.broadcast(scanId, {
          type: 'complete',
          scanId,
          status: result.status,
          stages: result.stages,
          result,
        });
      } catch (err) {
        clearTimeout(timeoutHandle);
        if (timedOut) return;

        const message = err instanceof Error ? err.message : 'Scan execution failed unexpectedly.';
        const failedStages = latestStages.map((s) =>
          s.status === 'running' ? { ...s, status: 'failed' as const, detail: message } : s,
        );
        try {
          this.repository.saveScanFailure(scanId, 'failed', message, failedStages);
        } catch {
          // Best-effort persistence on error
        }
        this.broadcast(scanId, {
          type: 'error',
          scanId,
          status: 'failed',
          stages: failedStages,
          error: message,
        });
      } finally {
        this.listeners.delete(scanId);
        this.activeScanIds.delete(scanId);
        this.runRetentionCleanup();
      }
    }, delayMs);

    return scanId;
  }

  getScanSession(scanId: string): PersistedScanRecord | null {
    return this.repository.getScan(scanId);
  }

  subscribeToScanSession(
    scanId: string,
    listener: (update: ScanProgressUpdate) => void,
  ): (() => void) | null {
    const existing = this.repository.getScan(scanId);
    if (!existing) return null;
    let set = this.listeners.get(scanId);
    if (!set) {
      set = new Set();
      this.listeners.set(scanId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.listeners.delete(scanId);
      }
    };
  }

  isScanActive(scanId: string): boolean {
    return this.activeScanIds.has(scanId);
  }

  shutdown(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    if (this.activeScanIds.size > 0) {
      try {
        this.repository.markInFlightScansInterrupted(
          'Analysis was interrupted during server shutdown before completion.',
        );
      } catch {
        // Ignore shutdown errors
      }
      this.activeScanIds.clear();
    }
    this.listeners.clear();
    this.repository.close();
  }
}

let defaultManager: ScanSessionManager | null = null;

function getDefaultManager(): ScanSessionManager {
  if (!defaultManager) {
    defaultManager = new ScanSessionManager(new SqliteScanRepository());
  }
  return defaultManager;
}

export function createScanSessionManager(
  repository: ScanRepository,
  options?: ScanSessionManagerOptions,
): ScanSessionManager {
  return new ScanSessionManager(repository, options);
}

export function startAsyncScanSession(
  ingestion: IngestionResult,
  mode: ScanMode,
  ownerWorkspaceId = 'default-local-workspace',
): string {
  return getDefaultManager().startAsyncScanSession(ingestion, mode, ownerWorkspaceId);
}

export function getScanSession(scanId: string): PersistedScanRecord | null {
  return getDefaultManager().getScanSession(scanId);
}

export function subscribeToScanSession(
  scanId: string,
  listener: (update: ScanProgressUpdate) => void,
): (() => void) | null {
  return getDefaultManager().subscribeToScanSession(scanId, listener);
}
