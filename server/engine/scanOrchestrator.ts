import crypto from 'crypto';
import { findOpenAppFiles } from './openApps';
import { identifyIngestedSnapshot } from '../storage/snapshotIdentity';
import { IncrementalParseCache, withIncrementalParseCache } from './incrementalParseCache';
import { identifyMonitorContent } from '../storage/monitorContentIdentity';
import { performance } from 'node:perf_hooks';
import { ALL_PERSPECTIVES, THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import { SCANNER_VERSION } from '../../shared/verificationState';
import type {
  AnalysisCompleteness,
  ClassificationCoverageEntry,
  CoverageSummary,
  EngineExecutionRecord,
  IngestionResult,
  LanguageCompletenessReport,
  LanguageSelectionMode,
  LanguageSelectionSummary,
  ScanLiveTelemetry,
  ScanMode,
  ScanResult,
  ScanStageId,
  ScanStageState,
} from '../../shared/types';
import { logger } from '../observability/logger';
import { sentinelMetrics } from '../observability/metrics';
import { buildJsTsCompletenessReport, selectJsTsFiles } from './adapters/jsTsLanguageAdapter';
import {
  LanguageAdapterRegistry,
  type LanguageAdapterRunResult,
} from './adapters/languageAdapter';
import {
  PYTHON_ADAPTER_CAPABILITIES,
  PythonLanguageAdapter,
} from './adapters/pythonLanguageAdapter';
import { runAppSecurityContextAnalysis } from './appSecurityContext';
import { isGeminiConfigured } from './geminiExplainer';
import {
  detectProjectLanguagesAndPlan,
  formatLanguageModeLabel,
} from './languageDetector';
import { runLayer1ConfigAndSecrets } from './layer1ConfigSecrets';
import { scopeDetections } from './findingScope';
import { recordOwners } from './recordOwners';
import { unloadedControllers } from './unloadedControllers';
import { runJsSecurityRules } from './jsSecurityRules';
import { runLayer2AstAnalysis } from './layer2AstAnalyzer';
import { runLayer3SourceToSink } from './layer3SourceToSink';
import { runLayer4Dependencies, type OsvQueryOptions } from './layer4Dependencies';
import {
  computePerspectiveSummaries,
  computeSeverityTotals,
  computeVerificationTotals,
  correlateFindings,
} from './layer5Correlator';
import { foldRepeats } from './repeatedFindings';
import {
  cleanupOrphanedSentinelTempDirs,
  runOptionalNativeScanners,
} from './nativeScanners';
import { analyzeProjectStructure } from './projectUnderstanding';
import {
  coordinateConfigDetections,
  runSecurityConfigAnalysis,
} from './securityConfigAnalyzer';
import {
  SqliteScanRepository,
  type PersistedScanRecord,
  type ScanRepository,
} from '../storage/scanRepository';

export class ScanCancelledError extends Error {
  constructor(message = 'Scan cancelled by user.') {
    super(message);
    this.name = 'ScanCancelledError';
  }
}

export interface ScanProgressUpdate {
  type: 'stage' | 'complete' | 'error' | 'cancelled';
  scanId: string;
  status?: PersistedScanRecord['status'];
  stages: ScanStageState[];
  telemetry?: ScanLiveTelemetry;
  result?: ScanResult;
  error?: string;
}

export interface ConcurrencyCheckResult {
  allowed: boolean;
  scope?: 'workspace' | 'global';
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
    parseCache?: {cache:IncrementalParseCache;workspace:string};
    onStageUpdate?: (stages: ScanStageState[], telemetry: ScanLiveTelemetry) => void;
    fastMode?: boolean;
    osvOptions?: OsvQueryOptions;
    languageMode?: LanguageSelectionMode;
    /** Opt-in online PyPI OSV.dev lookup for exact resolved Python dependencies (default: false / offline). */
    onlinePyPiOsvLookup?: boolean;
    /** Abort signal to stop analysis promptly when a user cancels a scan. */
    signal?: AbortSignal;
  },
): Promise<ScanResult> {
  const scanId = options?.scanId || crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const startMs = Date.now();
  const startPerf = performance.now();
  const languageMode: LanguageSelectionMode = options?.languageMode ?? 'auto';
  const stages = createInitialStages(mode);
  const engines: EngineExecutionRecord[] = [];
  const limitations: string[] = [];

  const telemetry: ScanLiveTelemetry = {
    filesDiscovered: ingestion.totalFilesSeen,
    filesAnalyzed: 0,
    filesSkipped: ingestion.skippedFiles,
    detectedLanguages: [],
    activeEngines: [],
    startedAtMs: startMs,
    warnings: [],
  };

  const checkCancelled = () => {
    if (options?.signal?.aborted) {
      throw new ScanCancelledError('Scan cancelled by user before completion.');
    }
  };

  const emitStage = async (
    id: ScanStageId,
    status: ScanStageState['status'],
    detail: string,
  ) => {
    checkCancelled();
    const stage = stages.find((s) => s.id === id);
    if (stage) {
      stage.status = status;
      stage.detail = detail;
      if (status === 'running') stage.startedAt = Date.now();
      if (
        status === 'completed' ||
        status === 'partial' ||
        status === 'failed' ||
        status === 'skipped' ||
        status === 'cancelled'
      ) {
        stage.completedAt = Date.now();
      }
    }
    options?.onStageUpdate?.(
      stages.map((s) => ({ ...s })),
      {
        ...telemetry,
        detectedLanguages: [...telemetry.detectedLanguages],
        activeEngines: [...telemetry.activeEngines],
        warnings: [...telemetry.warnings],
      },
    );
    if (!options?.fastMode) {
      await yieldEventLoop();
      checkCancelled();
    }
  };

  // Stage 1: Project ingestion (already validated safely before orchestrator invocation)
  await emitStage(
    'ingestion',
    'completed',
    `Ingested ${ingestion.files.length} analyzable files (${ingestion.skippedFiles} skipped safely)`,
  );

  // Stage 2 & 3: Technology detection & Application structure analysis
  await emitStage(
    'technology_detection',
    'running',
    `Inspecting manifests and source files (Language mode: ${formatLanguageModeLabel(languageMode)})`,
  );
  const tStructStart = Date.now();
  const languagePlan = detectProjectLanguagesAndPlan(ingestion.files, languageMode);
  const project = analyzeProjectStructure(ingestion);
  telemetry.detectedLanguages =
    languagePlan.detectedLanguages.length > 0
      ? languagePlan.detectedLanguages.map((l) => l.label)
      : project.languages.map((l) => l.name).slice(0, 4);
  telemetry.activeEngines = [...languagePlan.activeAdapters];
  telemetry.filesSkipped = ingestion.skippedFiles + languagePlan.excludedByLanguageSelection.count;
  if (languagePlan.excludedByLanguageSelection.count > 0) {
    telemetry.warnings.push(languagePlan.excludedByLanguageSelection.note);
  }
  if (project.unsupportedEcosystemWarnings.length > 0) {
    telemetry.warnings.push(...project.unsupportedEcosystemWarnings.slice(0, 2));
  }
  const detectedLangLabels =
    languagePlan.detectedLanguages.map((l) => l.label).join(', ') ||
    project.languages.map((l) => l.name).slice(0, 3).join(', ') ||
    'no supported code languages';
  const activeAdapterLabel =
    languagePlan.activeAdapters.length > 0 ? languagePlan.activeAdapters.join(', ') : 'none';
  await emitStage(
    'technology_detection',
    'completed',
    `Mode: ${formatLanguageModeLabel(languageMode)} · Detected: ${detectedLangLabels} · Active adapters: ${activeAdapterLabel}${project.frameworks.length > 0 ? ` · ${project.frameworks.map((f) => f.name).join(', ')}` : ''}`,
  );

  await emitStage('structure_analysis', 'running', 'Mapping API routes, auth handlers, and database indicators');
  await emitStage(
    'structure_analysis',
    'completed',
    `Mapped ${project.routes.length} routes, ${project.databases.length} database indicator(s), and ${project.configFiles.length} config files (${Date.now() - tStructStart}ms)`,
  );

  // Stage 4 & 5: AST Analysis + Source-to-Sink Taint Tracking (routed via LanguageDetectionPlan)
  if (mode !== 'backend') {
    await emitStage(
      'frontend_analysis',
      languagePlan.activateJsTs ? 'running' : 'skipped',
      languagePlan.activateJsTs
        ? 'Analyzing React/JS/TS AST patterns and client trust boundaries'
        : languageMode === 'python'
          ? 'Skipped: explicit Python language selection'
          : 'Skipped: no JS/TS frontend files detected',
    );
  }
  if (mode !== 'frontend') {
    await emitStage(
      'backend_analysis',
      'running',
      `Running active adapter(s): ${activeAdapterLabel}`,
    );
  }

  let astDuration = 0;
  let taintDuration = 0;
  let jsTsParsingMs = 0;
  let astResult: ReturnType<typeof runLayer2AstAnalysis>;
  let appCtxResult: ReturnType<typeof runAppSecurityContextAnalysis>;
  let taintResult: ReturnType<typeof runLayer3SourceToSink>;

  if (languagePlan.activateJsTs) {
    checkCancelled();
    const tJsPerfStart = performance.now();
    const tAstStart = Date.now();
    astResult = options?.parseCache ? withIncrementalParseCache(options.parseCache.cache,options.parseCache.workspace,()=>runLayer2AstAnalysis(ingestion.files,mode)) : runLayer2AstAnalysis(ingestion.files, mode);
    appCtxResult = runAppSecurityContextAnalysis(ingestion.files, mode);
    astDuration = Date.now() - tAstStart;

    checkCancelled();
    const tTaintStart = Date.now();
    taintResult = options?.parseCache ? withIncrementalParseCache(options.parseCache.cache,options.parseCache.workspace,()=>runLayer3SourceToSink(ingestion.files,mode)) : runLayer3SourceToSink(ingestion.files, mode);
    taintDuration = Date.now() - tTaintStart;
    jsTsParsingMs = Math.max(0, Math.round((performance.now() - tJsPerfStart) * 100) / 100);
    telemetry.filesAnalyzed = Math.min(
      ingestion.files.length,
      telemetry.filesAnalyzed +
        Math.max(astResult.frontendFilesAnalyzed + astResult.backendFilesAnalyzed, taintResult.filesAnalyzed),
    );
  } else {
    astResult = {
      // A Python project's HTML pages still run script and use template tags.
      detections: runJsSecurityRules(ingestion.files.filter((f) => !/\.[cm]?[jt]sx?$/i.test(f.path)), { backend: false, frontend: mode !== 'backend' }),
      codeQualitySignals: [],
      frontendFilesAnalyzed: 0,
      backendFilesAnalyzed: 0,
      filesParsedSuccessfully: 0,
      filesParsedUnsuccessfully: 0,
    };
    appCtxResult = {
      detections: [],
      filesAnalyzed: 0,
    };
    taintResult = {
      detections: [],
      filesAnalyzed: 0,
      provenSanitizedDomSinks: [],
      provenSafeSinks: [],
      provenAuthorizedRoutes: [],
      metrics: {
        indexingDurationMs: 0,
        modulesTotalSeen: 0,
        modulesParsed: 0,
        modulesParseFailed: 0,
        modulesSkippedByBudget: 0,
        resolvedLocalImports: 0,
        unresolvedLocalImports: 0,
        unresolvedImportSamples: [],
        functionsIndexed: 0,
        reExportsResolved: 0,
        pathAliasesResolved: 0,
        constructorInstancesResolved: 0,
        expressRoutesIndexed: 0,
        expressRoutesResolved: 0,
        budgetExhaustedReasons: [],
        cancelled: false,
        taintDurationMs: 0,
        cmdiAnalysisDurationMs: 0,
        authAnalysisDurationMs: 0,
        totalDurationMs: 0,
        callEdgesTraversed: 0,
        crossFileCallEdgesTraversed: 0,
        taintStepsEvaluated: 0,
        functionsAnalyzed: 0,
        flowsSkippedDueToBudgets: 0,
        authDetectionsProduced: 0,
        routesAnalyzed: 0,
        protectedResourceRelationships: 0,
        unresolvedAuthHelpers: 0,
        findingsSuppressedBySanitizer: 0,
      },
      limitations: [],
    };
  }

  // Phase 9 / 9.5: Polyglot Language Adapter Execution (Python AST + Cross-File Taint + Auth/IDOR)
  const adapterRegistry = new LanguageAdapterRegistry();
  const pythonAdapter = new PythonLanguageAdapter();
  adapterRegistry.register(pythonAdapter);

  let pythonParsingMs = 0;
  let pythonResult: LanguageAdapterRunResult;

  if (languagePlan.activatePython) {
    checkCancelled();
    const tPyPerfStart = performance.now();
    try {
      pythonResult = await pythonAdapter.analyze({
        files: ingestion.files,
        mode,
        signal: options?.signal,
        onlinePyPiOsvLookup: Boolean(options?.onlinePyPiOsvLookup),
      });
    } catch (error) {
      // Python bridge cancellation rejects with an adapter-specific abort error.
      // Expose the same typed cancellation contract as every pipeline checkpoint.
      checkCancelled();
      throw error;
    }
    pythonParsingMs = Math.max(0, Math.round((performance.now() - tPyPerfStart) * 100) / 100);
    telemetry.filesAnalyzed = Math.min(
      ingestion.files.length,
      telemetry.filesAnalyzed + pythonResult.completeness.filesParsedSuccessfully,
    );
    checkCancelled();
  } else {
    const skippedPyCount = languagePlan.pythonFiles.length;
    const skippedPyNote =
      skippedPyCount > 0 && languageMode === 'javascript_typescript'
        ? `Skipped: ${skippedPyCount} Python file(s) excluded by explicit JavaScript / TypeScript language selection (not analyzed; do not assume clean or secure).`
        : 'Skipped: no Python files or Python manifests detected.';
    const skippedPyCompleteness: LanguageCompletenessReport = {
      language: 'Python',
      adapterId: PYTHON_ADAPTER_CAPABILITIES.adapterId,
      status: 'skipped',
      supportedLanguageVersion: PYTHON_ADAPTER_CAPABILITIES.supportedLanguageVersion,
      supportedFrameworks: [...PYTHON_ADAPTER_CAPABILITIES.supportedFrameworks],
      detectedFrameworks: [],
      supportedCategories: [...PYTHON_ADAPTER_CAPABILITIES.supportedVulnerabilityCategories],
      filesDiscovered: skippedPyCount,
      filesParsedSuccessfully: 0,
      filesParsedUnsuccessfully: 0,
      filesFullyAnalyzed: 0,
      filesPartiallyAnalyzed: 0,
      modulesResolved: 0,
      modulesUnresolved: 0,
      functionsAnalyzed: 0,
      routesAnalyzed: 0,
      crossFileFlowsFollowed: 0,
      flowsSkippedDueToBudgets: 0,
      unresolvedAuthHelpers: 0,
      findingsSuppressedBySanitizer: 0,
      unsupportedConstructs: [...PYTHON_ADAPTER_CAPABILITIES.unsupportedConstructs],
      parserFailures: [],
      budgetExhaustionReasons: [],
      completenessStatement: skippedPyNote,
    };

    pythonResult = {
      adapterId: PYTHON_ADAPTER_CAPABILITIES.adapterId,
      languageId: 'python',
      detections: [],
      engineRecords:
        skippedPyCount > 0
          ? [
              {
                id: 'python-ast-taint',
                name: 'Python 3 AST & Cross-File Taint Analyzer',
                layer: 'Layer 2/3 — Python Analysis',
                status: 'skipped',
                filesAnalyzed: 0,
                findingsProduced: 0,
                durationMs: 0,
                notes: skippedPyNote,
              },
            ]
          : [],
      completeness: skippedPyCompleteness,
      detectedFrameworks: [],
      detectedDatabases: [],
      detectedAuthMechanisms: [],
      routes: [],
      limitations: [],
    };
  }

  // Merge Python-discovered frameworks, databases, auth mechanisms, routes, and dependency inventory
  if (pythonResult.detectedFrameworks.length > 0) {
    const existingFw = new Set(project.frameworks.map((f) => f.name));
    for (const fw of pythonResult.detectedFrameworks) {
      if (!existingFw.has(fw.name)) {
        existingFw.add(fw.name);
        project.frameworks.push(fw);
      }
    }
  }
  if (pythonResult.detectedDatabases.length > 0) {
    const existingDb = new Set(project.databases.map((d) => d.name));
    for (const db of pythonResult.detectedDatabases) {
      if (!existingDb.has(db.name)) {
        existingDb.add(db.name);
        project.databases.push(db);
      }
    }
  }
  if (pythonResult.detectedAuthMechanisms.length > 0) {
    const existingAuth = new Set(project.authMechanisms);
    for (const a of pythonResult.detectedAuthMechanisms) {
      if (!existingAuth.has(a)) {
        existingAuth.add(a);
        project.authMechanisms.push(a);
      }
    }
  }
  if (pythonResult.routes.length > 0) {
    project.routes.push(...pythonResult.routes);
  }
  if (pythonResult.dependencyInventory) {
    project.dependencyInventories = [
      ...(project.dependencyInventories || []),
      pythonResult.dependencyInventory,
    ];
    project.dependencyCount += pythonResult.dependencyInventory.directCount;
  }

  if (mode !== 'backend' && languagePlan.activateJsTs) {
    await emitStage(
      'frontend_analysis',
      'completed',
      `Inspected ${astResult.frontendFilesAnalyzed} frontend/shared JS/TS file(s) and collected ${astResult.codeQualitySignals.length} separate maintainability signal(s)`,
    );
  }
  if (mode !== 'frontend') {
    const pyCount = pythonResult.completeness.filesDiscovered;
    const pySegment =
      languagePlan.activatePython && pyCount > 0
        ? ` and ${pythonResult.completeness.filesParsedSuccessfully}/${pyCount} Python file(s)`
        : pyCount > 0 && !languagePlan.activatePython
          ? ` (${pyCount} Python file(s) excluded by language selection)`
          : '';
    const jsSegment = languagePlan.activateJsTs
      ? `${astResult.backendFilesAnalyzed} backend/shared JS/TS file(s)`
      : languagePlan.jsTsFiles.length > 0
        ? `0 JS/TS files (${languagePlan.jsTsFiles.length} excluded by language selection)`
        : '0 JS/TS files';
    await emitStage(
      'backend_analysis',
      'completed',
      `Inspected ${jsSegment}${pySegment} with AST, app-context, and cross-file taint analysis`,
    );
  }

  const provenSanitizedDomSinkSet = new Set(taintResult.provenSanitizedDomSinks);
  const provenSafeSinkSet = new Set(taintResult.provenSafeSinks);
  const openAppFiles = findOpenAppFiles(ingestion.files);
  const provenAuthorizedRouteSet = new Set(taintResult.provenAuthorizedRoutes);
  const guardedRouteSet = new Set(taintResult.guardedRoutes);
  const layer3AccessLocations = new Set(taintResult.detections.filter((d) => /^BE-(?:BOLA-IDOR|MISSING-AUTHZ)$/.test(d.ruleId)).map((d) => `${d.file}:${d.line}`));
  const layer3IdorLocations = new Set<string>();
  const layer3IdorByFile = new Map<string, number[]>();
  for (const d of taintResult.detections) {
    if (d.ruleId !== 'BE-BOLA-IDOR') continue;
    layer3IdorLocations.add(`${d.file}:${d.line}`);
    const arr = layer3IdorByFile.get(d.file) || [];
    arr.push(d.line);
    layer3IdorByFile.set(d.file, arr);
    for (const ev of d.additionalEvidence || []) {
      layer3IdorLocations.add(`${ev.file}:${ev.line}`);
      const evArr = layer3IdorByFile.get(ev.file) || [];
      evArr.push(ev.line);
      layer3IdorByFile.set(ev.file, evArr);
    }
  }
  const filteredAstDetections = astResult.detections.filter((det) => {
    if (
      (det.ruleId === 'FE-XSS-DANGEROUS-HTML' || det.ruleId === 'FE-DOM-XSS') &&
      provenSanitizedDomSinkSet.has(`${det.file}:${det.line}`)
    ) {
      return false;
    }
    if (/^BE-(?:NOSQL-INJECTION|DYNAMIC-CODE-EXEC|UNSAFE-DESERIALIZATION|XXE|REGEXP-INJECTION)$/.test(det.ruleId) && provenSafeSinkSet.has(`${det.file}:${det.line}`)) {
      return false;
    }
    if (/^(?:BE-BOLA-IDOR|BE-MISSING-AUTHZ)$/.test(det.ruleId) && openAppFiles.has(det.file)) {
      return false;
    }
    if ((det.ruleId === 'BE-MASS-ASSIGNMENT' || /^client-trusted:(?:(?:is_?admin|roles?|permissions),?)+:/i.test(det.sinkKey ?? '')) && taintResult.privilegedHandlers?.some((h) => h.file === det.file && det.line >= h.from && det.line <= h.to)) {
      return false;
    }
    if (det.ruleId === 'BE-MISSING-AUTHZ' && (guardedRouteSet.has(`${det.file}:${det.line}`) || layer3AccessLocations.has(`${det.file}:${det.line}`))) {
      return false;
    }
    if (det.ruleId === 'BE-BOLA-IDOR') {
      if (provenAuthorizedRouteSet.has(`${det.file}:${det.line}`)) {
        return false;
      }
      if (layer3IdorLocations.has(`${det.file}:${det.line}`)) {
        return false;
      }
      const l3Lines = layer3IdorByFile.get(det.file);
      if (l3Lines && l3Lines.some((l) => Math.abs(l - det.line) <= 15)) {
        return false;
      }
    }
    return true;
  });

  const layer2CombinedDetections = [...filteredAstDetections, ...appCtxResult.detections];
  const layer2FilesAnalyzed = astResult.frontendFilesAnalyzed + astResult.backendFilesAnalyzed;

  const jsSkippedReason =
    !languagePlan.activateJsTs && languageMode === 'python'
      ? languagePlan.jsTsFiles.length > 0
        ? `Skipped: ${languagePlan.jsTsFiles.length} JS/TS file(s) excluded by explicit Python language selection (not analyzed; do not assume clean or secure).`
        : 'Skipped: explicit Python language selection.'
      : 'No JS/TS files matched the selected scan scope.';

  engines.push({
    id: 'layer2-ts-ast',
    name: 'Babel TypeScript/JSX AST & App-Context Analyzer',
    layer: 'Layer 2 — AST Analysis',
    status:
      languagePlan.activateJsTs && (layer2FilesAnalyzed > 0 || appCtxResult.filesAnalyzed > 0)
        ? 'executed'
        : 'skipped',
    filesAnalyzed: Math.max(layer2FilesAnalyzed, appCtxResult.filesAnalyzed),
    findingsProduced: layer2CombinedDetections.length,
    durationMs: astDuration,
    notes:
      languagePlan.activateJsTs && (layer2FilesAnalyzed > 0 || appCtxResult.filesAnalyzed > 0)
        ? `Executed deterministic AST and application-context rules (NoSQL, deserialization, dynamic execution, DOM XSS, postMessage, CSRF, security headers, auth/JWT/CORS) for ${mode} mode.`
        : jsSkippedReason,
  });

  const crossFileSummary = `${taintResult.metrics.modulesParsed} module(s) indexed, ${taintResult.metrics.crossFileCallEdgesTraversed} cross-file call edge(s) traced, ${taintResult.metrics.expressRoutesResolved}/${taintResult.metrics.expressRoutesIndexed} Express route(s) resolved`;

  engines.push({
    id: 'layer3-taint',
    name: 'Bounded Cross-File Source-to-Sink & AuthZ Engine',
    layer: 'Layer 3 — Data-Flow Tracing',
    status:
      !languagePlan.activateJsTs || taintResult.filesAnalyzed === 0
        ? 'skipped'
        : taintResult.metrics.budgetExhaustedReasons.length > 0
          ? 'partial'
          : 'executed',
    filesAnalyzed: taintResult.filesAnalyzed,
    findingsProduced: taintResult.detections.length,
    durationMs: taintDuration,
    notes: !languagePlan.activateJsTs
      ? jsSkippedReason
      : `Cross-file bounded static taint & Express route authorization analysis (${crossFileSummary}; max depth ${taintResult.metrics.budgetExhaustedReasons.length > 0 ? 'capped' : '6'}). Supports ESM/CJS imports, re-exports, tsconfig path aliases, constructor/class instances, and Express middleware chains. Dynamic dispatch and third-party packages are not traced.`,
  });

  if (pythonResult.engineRecords.length > 0) {
    engines.push(...pythonResult.engineRecords);
  }

  // Stage 6: Config, Secrets, Dependencies & Optional Native CLI Scanners
  await emitStage('dependency_config', 'running', 'Inspecting secrets, container config, and OSV dependency advisories');
  const tL1Start = Date.now();
  const layer1 = runLayer1ConfigAndSecrets(ingestion.files, mode);
  const l1Duration = Date.now() - tL1Start;

  checkCancelled();
  const tL4Start = Date.now();
  const layer4 = await runLayer4Dependencies(ingestion.files, mode, {
    ...options?.osvOptions,
    signal: options?.signal,
  });
  const l4Duration = Date.now() - tL4Start;

  checkCancelled();
  const nativeScanners = await runOptionalNativeScanners(ingestion.files, {
    signal: options?.signal,
  });

  const securityConfig = runSecurityConfigAnalysis(ingestion.files, mode, {
    activateJsTs: languagePlan.activateJsTs,
    activatePython: languagePlan.activatePython,
  });
  telemetry.filesAnalyzed = Math.max(
    telemetry.filesAnalyzed,
    Math.max(0, ingestion.files.length - languagePlan.excludedByLanguageSelection.count),
  );
  telemetry.activeEngines = Array.from(
    new Set([
      ...telemetry.activeEngines,
      'Config & Secrets',
      'Contextual Security Config',
      ...(layer4.osvStatus === 'executed' ? ['OSV Dependency Intelligence'] : []),
    ]),
  );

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

  engines.push(securityConfig.engineRecord);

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

  engines.push(nativeScanners.engineRecord);

  await emitStage(
    'dependency_config',
    layer4.osvStatus === 'partial' || layer4.osvStatus === 'failed' ? 'partial' : 'completed',
    layer4.osvStatus === 'partial' || layer4.osvStatus === 'failed'
      ? `Config & secret checks completed; dependency intelligence partial (${layer4.osvNote})`
      : `Scanned ${layer1.filesAnalyzed} config/source files, ${securityConfig.coverage.configFilesAnalyzed} contextual config module(s), and ${layer4.filesAnalyzed} manifest/lockfile(s)`,
  );

  // Stage 7: Correlation & Threat Classification
  await emitStage('threat_classification', 'running', 'Deduplicating overlapping detections and mapping to 6 threat perspectives');
  const baseRaw = [
    ...layer1.detections,
    ...layer2CombinedDetections,
    ...taintResult.detections,
    ...pythonResult.detections,
    ...layer4.detections,
    ...nativeScanners.detections,
  ];
  const unloaded = unloadedControllers(ingestion.files);
  const owners = recordOwners(ingestion.files);
  // Records nobody in particular owns cannot be somebody else's.
  const scoped = scopeDetections(baseRaw.filter((d) => !d.reaches || !owners.shared(d.reaches)));
  const allRaw = coordinateConfigDetections(scoped.kept, securityConfig, ingestion.files);
  const uniqueFindings = correlateFindings(foldRepeats(allRaw, ingestion.files, unloaded));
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
  if (scoped.notShipped > 0) limitations.push(`${scoped.notShipped} code weakness(es) in test, example, documentation or developer script files were left out: that code is not deployed.`);
  if (unloaded.size > 0) limitations.push(`${unloaded.size} controller or route file(s) that nothing loads were not judged, except for secrets in them: ${[...unloaded].slice(0, 5).join(', ')}.`);
  limitations.push(
    'Static analysis only: Sentinel never executes uploaded project code, install scripts, or dynamic exploit probes against your app.',
  );
  if (nativeScanners.engineRecord.status !== 'executed') {
    limitations.push(
      'External CLI scanners (Semgrep, Gitleaks) are unavailable in this runtime; detection relies on Sentinel’s @babel/parser TypeScript/JSX AST engine, bounded inter-procedural source-to-sink tracer (max call depth 4), and deterministic rules.',
    );
  }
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
  if (taintResult.limitations.length > 0) {
    limitations.push(...taintResult.limitations);
  }
  if (pythonResult.limitations.length > 0) {
    limitations.push(...pythonResult.limitations);
  }
  if (securityConfig.limitations.length > 0) {
    limitations.push(...securityConfig.limitations);
  }
  if (project.unsupportedEcosystemWarnings.length > 0) {
    limitations.push(...project.unsupportedEcosystemWarnings);
  }
  if (languagePlan.excludedByLanguageSelection.count > 0) {
    limitations.push(languagePlan.excludedByLanguageSelection.note);
  }

  const testedAreas: string[] = [];
  const untestedOrLimitedAreas: string[] = [
    'Dynamic runtime exploit verification (DAST)',
    'Whole-program taint across dynamic dispatch, higher-order callbacks, or third-party node_modules (bounded cross-file static depth 6 only)',
    'Live cloud infrastructure, external CDN/reverse-proxy headers, IAM, and TLS handshakes',
  ];
  if (languagePlan.excludedByLanguageSelection.count > 0) {
    untestedOrLimitedAreas.push(languagePlan.excludedByLanguageSelection.note);
  }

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

  // Part 8 & Phase 9 / 9.5: Structured Analysis Completeness Report (with strictly separated per-language reports)
  const pyComp = pythonResult.completeness;
  const jsFilesCount = selectJsTsFiles(ingestion.files).length;
  const jsParsedOk = languagePlan.activateJsTs
    ? Math.max(astResult.filesParsedSuccessfully, taintResult.metrics.modulesParsed)
    : 0;
  const jsParsedFail = languagePlan.activateJsTs
    ? Math.max(astResult.filesParsedUnsuccessfully, taintResult.metrics.modulesParseFailed)
    : 0;
  const jsPartiallyAnalyzed = languagePlan.activateJsTs
    ? jsParsedFail +
      (taintResult.metrics.budgetExhaustedReasons.length > 0
        ? Math.max(0, taintResult.metrics.modulesParsed - taintResult.filesAnalyzed)
        : 0)
    : 0;

  const excludedByLangCount = languagePlan.excludedByLanguageSelection.count;
  const filesParsedSuccessfully = jsParsedOk + pyComp.filesParsedSuccessfully;
  const filesParsedUnsuccessfully = jsParsedFail + pyComp.filesParsedUnsuccessfully;
  const filesPartiallyAnalyzed = jsPartiallyAnalyzed + pyComp.filesPartiallyAnalyzed + pyComp.filesParsedUnsuccessfully;
  const filesFullyAnalyzed = Math.max(
    0,
    ingestion.files.length - filesPartiallyAnalyzed - unsupportedFiles - excludedByLangCount,
  );

  const jsLanguageReport = buildJsTsCompletenessReport({
    files: ingestion.files,
    project,
    status:
      !languagePlan.activateJsTs || jsFilesCount === 0
        ? 'skipped'
        : taintResult.metrics.budgetExhaustedReasons.length > 0 || jsParsedFail > 0
          ? 'partial'
          : 'executed',
    layer3Summary: {
      filesParsedSuccessfully: jsParsedOk,
      filesParsedUnsuccessfully: jsParsedFail,
      filesFullyAnalyzed: languagePlan.activateJsTs ? Math.max(0, jsFilesCount - jsPartiallyAnalyzed) : 0,
      filesPartiallyAnalyzed: jsPartiallyAnalyzed,
      modulesResolved: taintResult.metrics.resolvedLocalImports,
      modulesUnresolved: taintResult.metrics.unresolvedLocalImports,
      functionsAnalyzed: Math.max(taintResult.metrics.functionsAnalyzed, taintResult.metrics.functionsIndexed),
      routesAnalyzed: taintResult.metrics.routesAnalyzed,
      crossFileFlowsFollowed: taintResult.metrics.crossFileCallEdgesTraversed,
      flowsSkippedDueToBudgets: taintResult.metrics.flowsSkippedDueToBudgets,
      unresolvedAuthHelpers: taintResult.metrics.unresolvedAuthHelpers,
      findingsSuppressedBySanitizer: taintResult.metrics.findingsSuppressedBySanitizer,
      budgetExhaustionReasons: [...taintResult.metrics.budgetExhaustedReasons],
      stageTimingsMs: {
        indexingMs: taintResult.metrics.indexingDurationMs,
        taintControlFlowMs: taintResult.metrics.taintDurationMs,
        cmdiAnalysisMs: taintResult.metrics.cmdiAnalysisDurationMs,
        authAnalysisMs: taintResult.metrics.authAnalysisDurationMs,
        totalLayer3Ms: taintResult.metrics.totalDurationMs,
      },
    },
  });
  if (!languagePlan.activateJsTs && jsFilesCount > 0) {
    jsLanguageReport.completenessStatement = `Skipped: ${jsFilesCount} JavaScript/TypeScript file(s) were outside the explicit ${formatLanguageModeLabel(languageMode)} scan scope and were not analyzed.`;
  }

  const languageReports = [
    ...(jsFilesCount > 0 ? [jsLanguageReport] : []),
    ...(pyComp.filesDiscovered > 0 ? [pyComp] : []),
  ];

  const rulesUnavailable: string[] = [];
  for (const eng of engines) {
    if (eng.status === 'unavailable' || eng.status === 'failed') {
      rulesUnavailable.push(`${eng.name} (${eng.status})`);
    } else if (eng.status === 'partial') {
      rulesUnavailable.push(`${eng.name} (partial)`);
    }
  }

  const unsupportedCategories: string[] = [];
  for (const pId of ALL_PERSPECTIVES) {
    const def = THREAT_PERSPECTIVES[pId];
    for (const sub of def.subcategories) {
      if (!sub.v1Implemented) {
        unsupportedCategories.push(`${def.shortName}:${sub.code} (${sub.name})`);
      }
    }
  }
  for (const lang of project.languages) {
    if (lang.supported === 'unsupported') {
      unsupportedCategories.push(`Language:${lang.name} (${lang.fileCount} file(s), static AST unsupported)`);
    }
  }

  const totalModulesResolved = taintResult.metrics.resolvedLocalImports + pyComp.modulesResolved;
  const totalModulesUnresolved = taintResult.metrics.unresolvedLocalImports + pyComp.modulesUnresolved;
  const totalFunctionsAnalyzed =
    Math.max(taintResult.metrics.functionsAnalyzed, taintResult.metrics.functionsIndexed) + pyComp.functionsAnalyzed;
  const totalCrossFileFlows = taintResult.metrics.crossFileCallEdgesTraversed + pyComp.crossFileFlowsFollowed;
  const totalFlowsSkipped = taintResult.metrics.flowsSkippedDueToBudgets + pyComp.flowsSkippedDueToBudgets;
  const totalRoutesAnalyzed = taintResult.metrics.routesAnalyzed + pyComp.routesAnalyzed;
  const totalUnresolvedAuthHelpers = taintResult.metrics.unresolvedAuthHelpers + pyComp.unresolvedAuthHelpers;
  const totalSanitizerSuppressions =
    taintResult.metrics.findingsSuppressedBySanitizer + pyComp.findingsSuppressedBySanitizer;
  const combinedBudgetReasons = [
    ...taintResult.metrics.budgetExhaustedReasons,
    ...pyComp.budgetExhaustionReasons,
  ];

  const completenessReasons: string[] = [
    'static-analysis-only (no runtime/DAST or live infrastructure verification)',
  ];
  if (excludedByLangCount > 0) {
    completenessReasons.push(
      `${excludedByLangCount} source file(s) excluded by explicit ${formatLanguageModeLabel(languageMode)} language selection`,
    );
  }
  if (filesParsedUnsuccessfully > 0) {
    completenessReasons.push(`${filesParsedUnsuccessfully} source file(s) failed AST parsing`);
  }
  if (totalModulesUnresolved > 0) {
    completenessReasons.push(`${totalModulesUnresolved} local/aliased import(s) unresolved`);
  }
  if (totalFlowsSkipped > 0 || combinedBudgetReasons.length > 0) {
    completenessReasons.push(`${totalFlowsSkipped} flow(s) skipped due to cross-file analysis budgets`);
  }
  if (totalUnresolvedAuthHelpers > 0) {
    completenessReasons.push(
      `${totalUnresolvedAuthHelpers} authorization helper(s)/middleware(s) unresolved statically`,
    );
  }
  if (unsupportedFiles > 0) {
    completenessReasons.push(`${unsupportedFiles} file(s) in unsupported language ecosystems`);
  }
  if (rulesUnavailable.length > 0) {
    completenessReasons.push(`partial/unavailable engines: ${rulesUnavailable.join(', ')}`);
  }

  const analysisCompleteness: AnalysisCompleteness = {
    filesDiscovered: ingestion.totalFilesSeen,
    filesFiltered: ingestion.skippedFiles,
    filesParsedSuccessfully,
    filesParsedUnsuccessfully,
    filesFullyAnalyzed,
    filesPartiallyAnalyzed,
    modulesResolved: totalModulesResolved,
    modulesUnresolved: totalModulesUnresolved,
    functionsAnalyzed: totalFunctionsAnalyzed,
    crossFileFlowsFollowed: totalCrossFileFlows,
    flowsSkippedDueToBudgets: totalFlowsSkipped,
    routesAnalyzed: totalRoutesAnalyzed,
    protectedResourceRelationships: taintResult.metrics.protectedResourceRelationships,
    unresolvedAuthHelpers: totalUnresolvedAuthHelpers,
    findingsSuppressedBySanitizer: totalSanitizerSuppressions,
    budgetExhaustionReasons: combinedBudgetReasons,
    stageTimingsMs: {
      indexingMs: taintResult.metrics.indexingDurationMs + (pyComp.stageTimingsMs?.indexingMs || 0),
      taintControlFlowMs: taintResult.metrics.taintDurationMs + (pyComp.stageTimingsMs?.taintAnalysisMs || 0),
      cmdiAnalysisMs: taintResult.metrics.cmdiAnalysisDurationMs,
      authAnalysisMs: taintResult.metrics.authAnalysisDurationMs + (pyComp.stageTimingsMs?.authAnalysisMs || 0),
      totalLayer3Ms: taintResult.metrics.totalDurationMs + (pyComp.stageTimingsMs?.totalPythonMs || 0),
    },
    languageReports,
    configurationCoverage: securityConfig.coverage,
    rulesUnavailable,
    unsupportedCategories,
    isCompleteAudit: false,
    completenessStatement: `Incomplete security audit (static scope, language mode: ${formatLanguageModeLabel(languageMode)}): analyzed ${filesFullyAnalyzed}/${ingestion.files.length} ingested file(s) (${jsParsedOk} JS/TS parsed${pyComp.filesDiscovered > 0 ? `, ${pyComp.filesParsedSuccessfully}/${pyComp.filesDiscovered} Python parsed` : ''}${excludedByLangCount > 0 ? `, ${excludedByLangCount} excluded by language selection` : ''}, ${filesParsedUnsuccessfully} parse failures, ${totalModulesResolved} local imports resolved, ${totalModulesUnresolved} unresolved, ${totalCrossFileFlows} cross-file flows followed, ${totalRoutesAnalyzed} routes analyzed, ${totalUnresolvedAuthHelpers} unresolved auth helpers, ${totalFlowsSkipped} skipped due to budgets). Factors limiting completeness: ${completenessReasons.join('; ')}.`,
  };

  const totalScanMs = Math.max(0.1, Math.round((performance.now() - startPerf) * 100) / 100);
  const languageSelection: LanguageSelectionSummary = {
    selectedMode: languagePlan.selectedMode,
    detectedLanguages: languagePlan.detectedLanguages,
    isMixedProject: languagePlan.isMixedProject,
    confidence: languagePlan.confidence,
    confidenceReason: languagePlan.confidenceReason,
    activeAdapters: languagePlan.activeAdapters,
    skippedAdapters: languagePlan.skippedAdapters,
    filesAssignedByAdapter: languagePlan.filesAssignedByAdapter,
    excludedByLanguageSelection: languagePlan.excludedByLanguageSelection,
    unsupportedFiles: languagePlan.unsupportedFiles,
    timingsMs: {
      fileDiscoveryMs: ingestion.discoveryDurationMs ?? 0,
      languageDetectionMs: languagePlan.detectionDurationMs,
      jsTsParsingMs,
      pythonParsingMs,
      totalScanMs,
    },
  };

  const coverage: CoverageSummary = {
    scannerVersion: SCANNER_VERSION,
    mode,
    analyzableFilesScanned: Math.max(0, ingestion.files.length - excludedByLangCount),
    totalFilesIngested: ingestion.totalFilesSeen,
    enginesExecuted: executedEngines,
    enginesTotal: engines.length,
    enginesPartialOrUnavailable: partialEngines + unavailableEngines + failedEngines,
    testedAreas,
    untestedOrLimitedAreas,
    fileProcessing: {
      totalFilesSeen: ingestion.totalFilesSeen,
      supportedFilesAnalyzed: Math.max(0, ingestion.files.length - excludedByLangCount),
      skippedFiles: ingestion.skippedFiles + excludedByLangCount,
      unsupportedFiles,
      skippedReasons:
        excludedByLangCount > 0
          ? [
              ...ingestion.skippedReasons,
              `Excluded by explicit ${formatLanguageModeLabel(languageMode)} selection (${excludedByLangCount})`,
            ]
          : ingestion.skippedReasons,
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
    analysisCompleteness,
    languageSelection,
  };

  // Honest overall scan status: any unavailable/partial/failed engine, excluded language files, or unsupported ecosystem marks scan as 'partial'
  const hasPartial =
    unavailableEngines > 0 ||
    partialEngines > 0 ||
    failedEngines > 0 ||
    filesParsedUnsuccessfully > 0 ||
    excludedByLangCount > 0 ||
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
    languageMode,
    languageSelection,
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
  incrementalParseCache?: boolean;
  retentionMs?: number;
  maxStoredScans?: number;
  scanTimeoutMs?: number;
  maxActiveScansPerWorkspace?: number;
  maxGlobalActiveScans?: number;
  fastMode?: boolean;
  osvOptions?: OsvQueryOptions;
}

export class ScanSessionManager {
  readonly repository: ScanRepository;
  private readonly listeners = new Map<string, Set<(update: ScanProgressUpdate) => void>>();
  private readonly activeScanIds = new Set<string>();
  private readonly activeScansByWorkspace = new Map<string, Set<string>>();
  private readonly pendingByWorkspace = new Map<string, number>();
  private pendingSlots = 0;
  private readonly activeControllers = new Map<string, AbortController>();
  private readonly activeOwners = new Map<string, string>();
  private readonly latestStagesByScan = new Map<string, ScanStageState[]>();
  private readonly liveTelemetryByScan = new Map<string, ScanLiveTelemetry>();
  private readonly ingestionSnapshots = new Map<string, IngestionResult>();
  private readonly maxIngestionSnapshots = 32;
  private readonly parseCache?: IncrementalParseCache;
  private readonly retentionMs: number;
  private readonly maxStoredScans: number;
  private readonly scanTimeoutMs: number;
  private readonly maxActiveScansPerWorkspace: number;
  private readonly maxGlobalActiveScans: number;
  private readonly fastMode: boolean;
  private readonly osvOptions?: OsvQueryOptions;
  private cleanupTimer: NodeJS.Timeout | null = null;
  private initPromise: Promise<void> | null = null;

  constructor(repository: ScanRepository, options?: ScanSessionManagerOptions) {
    this.repository = repository;
    if(options?.incrementalParseCache ?? (process.env.SENTINEL_INCREMENTAL_PARSE_CACHE === 'true')) this.parseCache=new IncrementalParseCache();
    const retentionHours = Number(process.env.SENTINEL_SCAN_RETENTION_HOURS) || 168; // 7 days default
    this.retentionMs = options?.retentionMs ?? Math.max(60_000, retentionHours * 60 * 60 * 1000);
    this.maxStoredScans =
      options?.maxStoredScans ?? (Number(process.env.SENTINEL_MAX_STORED_SCANS) || 200);
    this.scanTimeoutMs =
      options?.scanTimeoutMs ?? (Number(process.env.SENTINEL_SCAN_TIMEOUT_MS) || 240_000);
    this.maxActiveScansPerWorkspace =
      options?.maxActiveScansPerWorkspace ??
      (Number(process.env.SENTINEL_MAX_ACTIVE_SCANS_PER_WORKSPACE) || 2);
    this.maxGlobalActiveScans =
      options?.maxGlobalActiveScans ?? (Number(process.env.SENTINEL_MAX_GLOBAL_ACTIVE_SCANS) || 6);
    this.fastMode = options?.fastMode ?? false;
    this.osvOptions = options?.osvOptions;

    this.cleanupTimer = setInterval(() => {
      this.parseCache?.prune();
      void this.runRetentionCleanup();
    }, 15 * 60 * 1000);
    this.cleanupTimer.unref();
  }

  async initialize(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = (async () => {
        try {
          const cleanedTemp = cleanupOrphanedSentinelTempDirs(60 * 60 * 1000);
          if (cleanedTemp.removed > 0) {
            logger.info('cleaned_orphaned_temp_dirs', { removed: cleanedTemp.removed });
          }
        } catch {
          // Best-effort orphan temp directory cleanup
        }
        try {
          const interrupted = await this.repository.markInFlightScansInterrupted();
          if (interrupted > 0) {
            sentinelMetrics.recordInterruptedRecovery(interrupted);
            logger.warn('recovered_interrupted_scans', { count: interrupted });
          }
        } catch (err) {
          logger.warn('startup_interrupted_scan_recovery_skipped', {
            error: err instanceof Error ? err.message : 'storage unavailable',
          });
        }
        await this.runRetentionCleanup();
      })();
    }
    return this.initPromise;
  }

  async runRetentionCleanup(): Promise<number> {
    try {
      const deleted=await this.repository.deleteExpiredScans(this.retentionMs, this.maxStoredScans);
      if(deleted>0)this.parseCache?.clear();
      return deleted;
    } catch {
      return 0;
    }
  }

  private trackActiveScan(scanId: string, ownerWorkspaceId: string, controller: AbortController): void {
    this.activeScanIds.add(scanId);
    this.activeControllers.set(scanId, controller);
    this.activeOwners.set(scanId, ownerWorkspaceId);
    let set = this.activeScansByWorkspace.get(ownerWorkspaceId);
    if (!set) {
      set = new Set();
      this.activeScansByWorkspace.set(ownerWorkspaceId, set);
    }
    set.add(scanId);
  }

  private untrackActiveScan(scanId: string, ownerWorkspaceId: string): void {
    this.activeScanIds.delete(scanId);
    this.activeControllers.delete(scanId);
    this.activeOwners.delete(scanId);
    this.latestStagesByScan.delete(scanId);
    this.liveTelemetryByScan.delete(scanId);
    const set = this.activeScansByWorkspace.get(ownerWorkspaceId);
    if (set) {
      set.delete(scanId);
      if (set.size === 0) {
        this.activeScansByWorkspace.delete(ownerWorkspaceId);
      }
    }
  }

  /**
   * Checks capacity and holds a slot while the caller ingests, so parallel requests cannot all pass.
   * Call release() once the scan has started (it is then tracked as active) or on any failure.
   */
  async reserveScanSlot(
    ownerWorkspaceId: string,
  ): Promise<ConcurrencyCheckResult & { release?: () => void }> {
    const persisted = await this.checkConcurrencyAllowance(ownerWorkspaceId);
    if (!persisted.allowed) return persisted;
    // Re-check and claim with no await in between.
    const local = this.checkLocalAllowance(ownerWorkspaceId);
    if (!local.allowed) return local;
    this.pendingByWorkspace.set(ownerWorkspaceId, (this.pendingByWorkspace.get(ownerWorkspaceId) ?? 0) + 1);
    this.pendingSlots += 1;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.pendingSlots -= 1;
      const left = (this.pendingByWorkspace.get(ownerWorkspaceId) ?? 1) - 1;
      if (left > 0) this.pendingByWorkspace.set(ownerWorkspaceId, left);
      else this.pendingByWorkspace.delete(ownerWorkspaceId);
    };
    return { allowed: true, release };
  }

  private checkLocalAllowance(ownerWorkspaceId: string): ConcurrencyCheckResult {
    const localWorkspaceActive =
      (this.activeScansByWorkspace.get(ownerWorkspaceId)?.size ?? 0) +
      (this.pendingByWorkspace.get(ownerWorkspaceId) ?? 0);
    if (localWorkspaceActive >= this.maxActiveScansPerWorkspace) {
      return {
        allowed: false,
        scope: 'workspace',
        error: `Workspace already has ${localWorkspaceActive} active analysis session(s) running (limit: ${this.maxActiveScansPerWorkspace}). Wait for an active scan to finish before starting another.`,
      };
    }

    if (this.activeScanIds.size + this.pendingSlots >= this.maxGlobalActiveScans) {
      return {
        allowed: false,
        scope: 'global',
        error: `Sentinel analysis capacity is temporarily full (${this.maxGlobalActiveScans} concurrent scans active). Please retry shortly.`,
      };
    }

    return { allowed: true };
  }

  async checkConcurrencyAllowance(ownerWorkspaceId: string): Promise<ConcurrencyCheckResult> {
    const local = this.checkLocalAllowance(ownerWorkspaceId);
    if (!local.allowed) return local;

    try {
      const persistedWorkspaceActive = await this.repository.countActiveScans(ownerWorkspaceId);
      if (persistedWorkspaceActive >= this.maxActiveScansPerWorkspace) {
        return {
          allowed: false,
          scope: 'workspace',
          error: `Workspace already has ${persistedWorkspaceActive} active analysis session(s) running (limit: ${this.maxActiveScansPerWorkspace}).`,
        };
      }
    } catch {
      // Rely on local active tracking if DB count transiently fails
    }

    return { allowed: true };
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

  async startAsyncScanSession(
    ingestion: IngestionResult,
    mode: ScanMode,
    ownerWorkspaceId: string,
    overrideOptions?: {
      fastMode?: boolean;
      osvOptions?: OsvQueryOptions;
      languageMode?: LanguageSelectionMode;
    },
  ): Promise<string> {
    const scanId = crypto.randomUUID();
    const initialStages = createInitialStages(mode);

    // Persist scan creation BEFORE long-running analysis starts
    await this.repository.createScan({
      scanId,
      ownerWorkspaceId,
      projectName: ingestion.projectName,
      sourceType: ingestion.sourceType,
      mode,
      stages: initialStages,
    });

    const controller = new AbortController();
    const scanStartMs = Date.now();
    const initialTelemetry: ScanLiveTelemetry = {
      filesDiscovered: ingestion.totalFilesSeen,
      filesAnalyzed: 0,
      filesSkipped: ingestion.skippedFiles,
      detectedLanguages: [],
      activeEngines: [],
      startedAtMs: scanStartMs,
      warnings: [],
    };
    this.latestStagesByScan.set(scanId, initialStages);
    this.liveTelemetryByScan.set(scanId, initialTelemetry);
    this.cacheIngestionSnapshot(scanId, ingestion);
    this.trackActiveScan(scanId, ownerWorkspaceId, controller);
    sentinelMetrics.recordScanStarted();
    logger.info('scan_started', {
      scanId,
      sourceType: ingestion.sourceType,
      mode,
      languageMode: overrideOptions?.languageMode ?? 'auto',
      filesCount: ingestion.files.length,
    });

    // Run asynchronously so client can connect to SSE /api/scan/:id/events immediately
    const delayMs = overrideOptions?.fastMode || this.fastMode ? 10 : 50;
    setTimeout(async () => {
      let latestStages = initialStages;
      let latestTelemetry = initialTelemetry;
      let timedOut = false;

      if (controller.signal.aborted) {
        return;
      }

      const timeoutHandle = setTimeout(() => {
        timedOut = true;
        controller.abort();
        const message = `Scan exceeded the ${Math.round(this.scanTimeoutMs / 1000)}s execution timeout.`;
        const failedStages = latestStages.map((s) =>
          s.status === 'running' ? { ...s, status: 'failed' as const, detail: message } : s,
        );
        void this.repository
          .saveScanFailure(scanId, 'failed', message, failedStages)
          .catch(() => {});
        sentinelMetrics.recordScanFinished('failed', Date.now() - scanStartMs, undefined, {
          timedOut: true,
        });
        logger.warn('scan_timed_out', { scanId, timeoutMs: this.scanTimeoutMs });
        this.broadcast(scanId, {
          type: 'error',
          scanId,
          status: 'failed',
          stages: failedStages,
          telemetry: latestTelemetry,
          error: message,
        });
        this.listeners.delete(scanId);
        this.untrackActiveScan(scanId, ownerWorkspaceId);
      }, this.scanTimeoutMs);
      timeoutHandle.unref?.();

      try {
        await this.repository.updateScanProgress(scanId, latestStages, 'running').catch(() => {});
        const assessedSnapshot = identifyIngestedSnapshot(ingestion, ownerWorkspaceId);
        const monitorContent = identifyMonitorContent(ingestion);
        const result = await runScanPipeline(ingestion, mode, {
          scanId,
          parseCache:this.parseCache?{cache:this.parseCache,workspace:ownerWorkspaceId}:undefined,
          fastMode: overrideOptions?.fastMode ?? this.fastMode,
          osvOptions: overrideOptions?.osvOptions ?? this.osvOptions,
          languageMode: overrideOptions?.languageMode ?? 'auto',
          signal: controller.signal,
          onStageUpdate: (stages, telemetry) => {
            if (timedOut || controller.signal.aborted) return;
            latestStages = stages;
            latestTelemetry = telemetry;
            this.latestStagesByScan.set(scanId, stages);
            this.liveTelemetryByScan.set(scanId, telemetry);
            void this.repository.updateScanProgress(scanId, stages, 'running').catch(() => {});
            this.broadcast(scanId, {
              type: 'stage',
              scanId,
              status: 'running',
              stages,
              telemetry,
            });
          },
        });

        clearTimeout(timeoutHandle);
        if (timedOut || controller.signal.aborted) return;

        if (assessedSnapshot) result.project.assessedSnapshot = assessedSnapshot;
        if (monitorContent && result.status === 'completed') result.project.monitorContent = monitorContent;
        await this.repository.saveScanResult(scanId, result);
        sentinelMetrics.recordScanFinished(result.status, result.durationMs, result.engines);
        logger.info('scan_finished', {
          scanId,
          status: result.status,
          durationMs: result.durationMs,
          uniqueFindings: result.findings.length,
        });
        this.broadcast(scanId, {
          type: 'complete',
          scanId,
          status: result.status,
          stages: result.stages,
          telemetry: latestTelemetry,
          result,
        });
      } catch (err) {
        clearTimeout(timeoutHandle);
        if (timedOut) return;

        if (err instanceof ScanCancelledError || controller.signal.aborted) {
          return;
        }

        const message = err instanceof Error ? err.message : 'Scan execution failed unexpectedly.';
        const failedStages = latestStages.map((s) =>
          s.status === 'running' ? { ...s, status: 'failed' as const, detail: message } : s,
        );
        await this.repository
          .saveScanFailure(scanId, 'failed', message, failedStages)
          .catch(() => {});
        sentinelMetrics.recordScanFinished('failed', Date.now() - scanStartMs);
        logger.error('scan_failed', { scanId, error: message });
        this.broadcast(scanId, {
          type: 'error',
          scanId,
          status: 'failed',
          stages: failedStages,
          telemetry: latestTelemetry,
          error: message,
        });
      } finally {
        if (!controller.signal.aborted) {
          this.listeners.delete(scanId);
          this.untrackActiveScan(scanId, ownerWorkspaceId);
        }
        void this.runRetentionCleanup();
      }
    }, delayMs);

    return scanId;
  }

  async cancelScanSession(
    scanId: string,
    reason = 'Scan cancelled by user.',
  ): Promise<{ cancelled: boolean; status: PersistedScanRecord['status']; stages: ScanStageState[] }> {
    const controller = this.activeControllers.get(scanId);
    const existing = await this.repository.getScan(scanId);
    if (!existing) {
      return { cancelled: false, status: 'failed', stages: [] };
    }

    const activeStatuses = new Set(['queued', 'initializing', 'running', 'cancelling']);
    if (!controller && !activeStatuses.has(existing.status)) {
      return { cancelled: false, status: existing.status, stages: existing.stages };
    }

    const latestStages = this.latestStagesByScan.get(scanId) || existing.stages;
    const latestTelemetry = this.liveTelemetryByScan.get(scanId);
    const cancelledStages: ScanStageState[] = latestStages.map((s) =>
      s.status === 'running' || s.status === 'pending'
        ? {
            ...s,
            status: s.status === 'running' ? 'cancelled' : 'skipped',
            detail: s.status === 'running' ? reason : 'Not executed after cancellation',
            completedAt: Date.now(),
          }
        : s,
    );

    await this.repository.updateScanProgress(scanId, cancelledStages, 'cancelling').catch(() => {});
    controller?.abort();
    await new Promise((r) => setTimeout(r, 25));

    const ownerWorkspaceId = this.activeOwners.get(scanId) || existing.ownerWorkspaceId;
    await this.repository
      .saveScanFailure(scanId, 'cancelled', reason, cancelledStages)
      .catch(() => {});
    sentinelMetrics.recordScanFinished(
      'cancelled',
      latestTelemetry ? Math.max(0, Date.now() - latestTelemetry.startedAtMs) : undefined,
    );
    logger.info('scan_cancelled', { scanId, reason });
    this.broadcast(scanId, {
      type: 'cancelled',
      scanId,
      status: 'cancelled',
      stages: cancelledStages,
      telemetry: latestTelemetry,
      error: reason,
    });
    this.listeners.delete(scanId);
    this.untrackActiveScan(scanId, ownerWorkspaceId);
    return { cancelled: true, status: 'cancelled', stages: cancelledStages };
  }

  getLiveTelemetry(scanId: string): ScanLiveTelemetry | undefined {
    return this.liveTelemetryByScan.get(scanId);
  }

  async getScanSession(scanId: string): Promise<PersistedScanRecord | null> {
    return this.repository.getScan(scanId);
  }

  async subscribeToScanSession(
    scanId: string,
    listener: (update: ScanProgressUpdate) => void,
  ): Promise<(() => void) | null> {
    const existing = await this.repository.getScan(scanId);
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

  cacheIngestionSnapshot(scanId: string, ingestion: IngestionResult): void {
    if (this.ingestionSnapshots.has(scanId)) {
      this.ingestionSnapshots.delete(scanId);
    }
    this.ingestionSnapshots.set(scanId, ingestion);
    while (this.ingestionSnapshots.size > this.maxIngestionSnapshots) {
      const oldestKey = this.ingestionSnapshots.keys().next().value;
      if (oldestKey) this.ingestionSnapshots.delete(oldestKey);
      else break;
    }
  }

  getIngestionSnapshot(scanId: string): IngestionResult | undefined {
    return this.ingestionSnapshots.get(scanId);
  }

  deleteIngestionSnapshot(scanId: string, workspaceId?: string): void {
    this.ingestionSnapshots.delete(scanId);
    if(workspaceId)this.parseCache?.invalidateWorkspace(workspaceId);
    else this.parseCache?.clear();
  }

  clearIncrementalCache(): void { this.parseCache?.clear(); }

  isScanActive(scanId: string): boolean {
    return this.activeScanIds.has(scanId);
  }

  getActiveScanCount(): number {
    return this.activeScanIds.size;
  }

  async shutdown(): Promise<void> {
    this.parseCache?.close();
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    // Abort all running scan controllers first so Python/CLI child workers terminate cleanly
    for (const controller of this.activeControllers.values()) {
      try {
        controller.abort();
      } catch {
        // Ignore abort errors during shutdown
      }
    }
    if (this.activeControllers.size > 0) {
      await new Promise((r) => setTimeout(r, 50));
    }
    if (this.activeScanIds.size > 0) {
      try {
        const marked = await this.repository.markInFlightScansInterrupted(
          'Analysis was interrupted during server shutdown before completion.',
        );
        sentinelMetrics.recordInterruptedRecovery(marked);
      } catch {
        // Ignore shutdown errors
      }
      this.activeScanIds.clear();
      this.activeScansByWorkspace.clear();
      this.activeControllers.clear();
      this.activeOwners.clear();
    }
    try {
      cleanupOrphanedSentinelTempDirs(0);
    } catch {
      // Ignore temp cleanup errors during shutdown
    }
    this.listeners.clear();
    await this.repository.close();
  }
}

let defaultManager: ScanSessionManager | null = null;

async function getDefaultManager(): Promise<ScanSessionManager> {
  if (!defaultManager) {
    defaultManager = new ScanSessionManager(new SqliteScanRepository());
    await defaultManager.initialize();
  }
  return defaultManager;
}

export async function createScanSessionManager(
  repository: ScanRepository,
  options?: ScanSessionManagerOptions,
): Promise<ScanSessionManager> {
  const manager = new ScanSessionManager(repository, options);
  await manager.initialize();
  return manager;
}

export async function startAsyncScanSession(
  ingestion: IngestionResult,
  mode: ScanMode,
  ownerWorkspaceId = 'default-local-workspace',
  languageMode: LanguageSelectionMode = 'auto',
): Promise<string> {
  const mgr = await getDefaultManager();
  return mgr.startAsyncScanSession(ingestion, mode, ownerWorkspaceId, { languageMode });
}

export async function getScanSession(scanId: string): Promise<PersistedScanRecord | null> {
  const mgr = await getDefaultManager();
  return mgr.getScanSession(scanId);
}

export async function subscribeToScanSession(
  scanId: string,
  listener: (update: ScanProgressUpdate) => void,
): Promise<(() => void) | null> {
  const mgr = await getDefaultManager();
  return mgr.subscribeToScanSession(scanId, listener);
}
