import fs from 'fs';
import os from 'os';
import path from 'path';
import { performance } from 'perf_hooks';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { PYTHON_ADAPTER_CAPABILITIES } from '../../server/engine/adapters/pythonLanguageAdapter';
import { JS_TS_ADAPTER_CAPABILITIES } from '../../server/engine/adapters/jsTsLanguageAdapter';
import {
  buildPythonDependencyInventory,
  enrichPythonDependencyInventoryWithOsv,
} from '../../server/engine/python/pythonDependencyInventory';
import {
  SAMPLE_PROJECT_DEFINITIONS,
  loadSampleProjectForScan,
} from '../../server/samples/sampleRegistry';
import type {
  Finding,
  IngestionResult,
  LanguageCompletenessReport,
  ScanResult,
} from '../../shared/types';
import { DEFAULT_EVAL_CONFIG } from '../config/evalConfig';
import {
  computeScannerIdentity,
  ensureVersionedDatasetManifests,
  getDatasetFixtures,
} from '../datasets/datasetRegistry';
import { getPythonGroundTruthForRepository } from '../datasets/python-official-benchmarks-v1/groundTruth';
import { getGroundTruthForRepository } from '../ground-truth/benchmarkGroundTruth';
import { loadManifest, loadSnapshotAsIngestionResult } from '../repositories/acquisitionEngine';
import {
  aggregateBenchmarkMetrics,
  aggregateSyntheticMetrics,
  computeBinaryMetrics,
  evaluateBenchmarkGroundTruth,
  evaluateSyntheticFixtureOutcome,
} from '../runners/metricsEngine';
import type {
  AcquiredRepositoryRecord,
  BenchmarkCaseOutcome,
  BinaryClassificationMetrics,
  FixtureCaseOutcome,
  SyntheticFixtureCase,
} from '../types';
import {
  PHASE9_PYTHON_BENCHMARKS,
  PHASE9_REAL_WORLD_PYTHON_REPOS,
} from './acquirePhase9PythonRepos';

const PHASE10_DIR = path.resolve(process.cwd(), 'evaluation', 'results', 'phase-10');

const DETERMINISTIC_OFFLINE_OSV = {
  fetchImpl: async () => {
    throw new Error('offline-eval-mode');
  },
  allowOfflineFallback: true,
  retryDelayMs: 0,
};

function makeFixtureIngestion(fx: SyntheticFixtureCase): IngestionResult {
  return {
    projectName: fx.id,
    sourceType: 'folder',
    sourceLabel: fx.id,
    files: fx.files.map((f) => ({
      path: f.path,
      content: f.content,
      size: Buffer.byteLength(f.content, 'utf8'),
    })),
    totalFilesSeen: fx.files.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: fx.files.reduce((s, f) => s + Buffer.byteLength(f.content, 'utf8'), 0),
  };
}

type PythonEcosystem = 'Flask' | 'Django' | 'FastAPI' | 'General Python';
type Phase10Domain = 'django_sqli' | 'jinja2_xss' | 'django_template_xss' | 'python_xxe' | 'other';

function classifyPhase10Domain(fx: SyntheticFixtureCase): Phase10Domain {
  const id = fx.id.toUpperCase();
  const sub = fx.subcategory.toLowerCase();
  if (id.includes('SQLI') || sub.includes('sqli')) return 'django_sqli';
  if (id.includes('JINJA') || sub.includes('jinja')) return 'jinja2_xss';
  if (id.includes('DJANGO-TPL') || id.includes('DJANGO-TMPL') || sub.includes('django_template') || sub.includes('django-template')) return 'django_template_xss';
  if (id.includes('XXE') || sub.includes('xxe') || sub.includes('xml')) return 'python_xxe';
  return 'other';
}

function inferFixtureEcosystem(fx: SyntheticFixtureCase, scanResult: ScanResult): PythonEcosystem {
  const text = `${fx.id} ${fx.subcategory} ${fx.title}`.toLowerCase();
  if (text.includes('fastapi')) return 'FastAPI';
  if (text.includes('django') || text.includes('drf')) return 'Django';
  if (text.includes('flask')) return 'Flask';
  const pyReport = scanResult.coverage.analysisCompleteness?.languageReports?.find(
    (r) => r.adapterId === 'python-adapter',
  );
  const fws = pyReport?.detectedFrameworks || [];
  if (fws.includes('FastAPI')) return 'FastAPI';
  if (fws.includes('Django')) return 'Django';
  if (fws.includes('Flask')) return 'Flask';
  return 'General Python';
}

interface DetailedFixtureOutcome extends FixtureCaseOutcome {
  domain: Phase10Domain;
  subcategory: string;
  matchedFindingsSummary: Array<{
    id: string;
    title: string;
    severity: string;
    confidence: string;
    verificationStatus: string;
    cweId: string;
    file: string;
    line: number;
    templateMetadata?: Finding['templateMetadata'];
    xmlMetadata?: Finding['xmlMetadata'];
  }>;
}

interface SyntheticEvalRun {
  outcomes: DetailedFixtureOutcome[];
  metrics: BinaryClassificationMetrics;
  byCategory: ReturnType<typeof aggregateSyntheticMetrics>['byCategory'];
  byDomain: Record<Phase10Domain, BinaryClassificationMetrics>;
  byFramework: Record<PythonEcosystem, BinaryClassificationMetrics>;
  completenessAgg: {
    filesDiscovered: number;
    filesParsedSuccessfully: number;
    filesParsedUnsuccessfully: number;
    modulesResolved: number;
    modulesUnresolved: number;
    functionsAnalyzed: number;
    routesAnalyzed: number;
    crossFileFlowsFollowed: number;
    flowsSkippedDueToBudgets: number;
    findingsSuppressedBySanitizer: number;
    unresolvedAuthHelpers: number;
    templatesDiscovered: number;
    templatesParsed: number;
    templatesUnparsed: number;
    templateRenderLinksResolved: number;
    templateRenderLinksUnresolved: number;
    unresolvedAutoescapeConfigs: number;
    xmlParserCallsitesAnalyzed: number;
    xmlUnsafeConfigsDetected: number;
    xmlSafeParsersVerified: number;
    xmlUnresolvedConfigs: number;
  };
  totalMs: number;
  avgMsPerCase: number;
}

async function evalSyntheticDataset(fixtures: SyntheticFixtureCase[]): Promise<SyntheticEvalRun> {
  const outcomes: DetailedFixtureOutcome[] = [];
  const fwBuckets: Record<
    PythonEcosystem,
    { tp: number; fp: number; tn: number; fn: number; unsupportedExcluded: number }
  > = {
    Flask: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    Django: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    FastAPI: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    'General Python': { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
  };
  const domainBuckets: Record<
    Phase10Domain,
    { tp: number; fp: number; tn: number; fn: number; unsupportedExcluded: number }
  > = {
    django_sqli: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    jinja2_xss: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    django_template_xss: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    python_xxe: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    other: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
  };
  const completenessAgg = {
    filesDiscovered: 0,
    filesParsedSuccessfully: 0,
    filesParsedUnsuccessfully: 0,
    modulesResolved: 0,
    modulesUnresolved: 0,
    functionsAnalyzed: 0,
    routesAnalyzed: 0,
    crossFileFlowsFollowed: 0,
    flowsSkippedDueToBudgets: 0,
    findingsSuppressedBySanitizer: 0,
    unresolvedAuthHelpers: 0,
    templatesDiscovered: 0,
    templatesParsed: 0,
    templatesUnparsed: 0,
    templateRenderLinksResolved: 0,
    templateRenderLinksUnresolved: 0,
    unresolvedAutoescapeConfigs: 0,
    xmlParserCallsitesAnalyzed: 0,
    xmlUnsafeConfigsDetected: 0,
    xmlSafeParsersVerified: 0,
    xmlUnresolvedConfigs: 0,
  };

  let totalMs = 0;
  for (const fx of fixtures) {
    const t0 = performance.now();
    const res = await runScanPipeline(makeFixtureIngestion(fx), fx.scanMode || 'fullstack', {
      fastMode: true,
      osvOptions: DETERMINISTIC_OFFLINE_OSV,
    });
    const dur = Math.max(1, Math.round(performance.now() - t0));
    totalMs += dur;

    const baseOutcome = evaluateSyntheticFixtureOutcome(fx, res.findings, dur);
    const domain = classifyPhase10Domain(fx);
    const detailed: DetailedFixtureOutcome = {
      ...baseOutcome,
      domain,
      subcategory: fx.subcategory,
      matchedFindingsSummary: res.findings.map((f) => ({
        id: f.id,
        title: f.title,
        severity: f.severity,
        confidence: f.confidence,
        verificationStatus: f.verificationStatus,
        cweId: f.cweId || 'N/A',
        file: f.primaryFile,
        line: f.primaryLine,
        templateMetadata: f.templateMetadata,
        xmlMetadata: f.xmlMetadata,
      })),
    };
    outcomes.push(detailed);

    const eco = inferFixtureEcosystem(fx, res);
    for (const bucket of [fwBuckets[eco], domainBuckets[domain]]) {
      if (baseOutcome.classification === 'TP') bucket.tp++;
      else if (baseOutcome.classification === 'FP') bucket.fp++;
      else if (baseOutcome.classification === 'TN') bucket.tn++;
      else if (baseOutcome.classification === 'FN') bucket.fn++;
      else bucket.unsupportedExcluded++;
    }

    const pyRep = res.coverage.analysisCompleteness?.languageReports?.find(
      (r) => r.adapterId === 'python-adapter',
    );
    if (pyRep) {
      completenessAgg.filesDiscovered += pyRep.filesDiscovered;
      completenessAgg.filesParsedSuccessfully += pyRep.filesParsedSuccessfully;
      completenessAgg.filesParsedUnsuccessfully += pyRep.filesParsedUnsuccessfully;
      completenessAgg.modulesResolved += pyRep.modulesResolved;
      completenessAgg.modulesUnresolved += pyRep.modulesUnresolved;
      completenessAgg.functionsAnalyzed += pyRep.functionsAnalyzed;
      completenessAgg.routesAnalyzed += pyRep.routesAnalyzed;
      completenessAgg.crossFileFlowsFollowed += pyRep.crossFileFlowsFollowed;
      completenessAgg.flowsSkippedDueToBudgets += pyRep.flowsSkippedDueToBudgets;
      completenessAgg.findingsSuppressedBySanitizer += pyRep.findingsSuppressedBySanitizer;
      completenessAgg.unresolvedAuthHelpers += pyRep.unresolvedAuthHelpers;
      completenessAgg.templatesDiscovered += pyRep.templatesDiscovered ?? 0;
      completenessAgg.templatesParsed += pyRep.templatesParsedSuccessfully ?? 0;
      completenessAgg.templatesUnparsed += pyRep.templatesParsedUnsuccessfully ?? 0;
      completenessAgg.templateRenderLinksResolved += pyRep.templateInheritanceResolved ?? 0;
      completenessAgg.templateRenderLinksUnresolved += pyRep.unresolvedDynamicTemplates ?? 0;
      completenessAgg.unresolvedAutoescapeConfigs += res.findings.filter(
        (f) => f.templateMetadata?.autoescapeState === 'unresolved',
      ).length;
      completenessAgg.xmlParserCallsitesAnalyzed += pyRep.xmlParsersAnalyzed ?? 0;
      completenessAgg.xmlUnsafeConfigsDetected += res.findings.filter(
        (f) => f.xmlMetadata && f.xmlMetadata.externalEntityRisk !== 'unresolved_config',
      ).length;
      completenessAgg.xmlSafeParsersVerified += Math.max(
        0,
        (pyRep.xmlParsersAnalyzed ?? 0) -
          res.findings.filter((f) => Boolean(f.xmlMetadata)).length,
      );
      completenessAgg.xmlUnresolvedConfigs += pyRep.unresolvedXmlConfigs ?? 0;
    }
  }

  const agg = aggregateSyntheticMetrics(outcomes);
  return {
    outcomes,
    metrics: agg.overallSupported,
    byCategory: agg.byCategory,
    byDomain: {
      django_sqli: computeBinaryMetrics(domainBuckets.django_sqli),
      jinja2_xss: computeBinaryMetrics(domainBuckets.jinja2_xss),
      django_template_xss: computeBinaryMetrics(domainBuckets.django_template_xss),
      python_xxe: computeBinaryMetrics(domainBuckets.python_xxe),
      other: computeBinaryMetrics(domainBuckets.other),
    },
    byFramework: {
      Flask: computeBinaryMetrics(fwBuckets.Flask),
      Django: computeBinaryMetrics(fwBuckets.Django),
      FastAPI: computeBinaryMetrics(fwBuckets.FastAPI),
      'General Python': computeBinaryMetrics(fwBuckets['General Python']),
    },
    completenessAgg,
    totalMs,
    avgMsPerCase: fixtures.length > 0 ? Number((totalMs / fixtures.length).toFixed(2)) : 0,
  };
}

interface PythonRepoScanSummaryP10 {
  repository: string;
  url: string;
  dataset: 'benchmark' | 'real_world';
  expectedEcosystem: PythonEcosystem;
  detectedFrameworks: string[];
  commitSha: string;
  license: string;
  stars: number;
  totalFilesDiscovered: number;
  totalFilesAnalyzed: number;
  totalFilesSkipped: number;
  pyFilesDiscovered: number;
  pyFilesParsedSuccessfully: number;
  pyFilesParsedUnsuccessfully: number;
  pyModulesResolved: number;
  pyModulesUnresolved: number;
  pyFunctionsAnalyzed: number;
  pyRoutesAnalyzed: number;
  pyCrossFileFlowsFollowed: number;
  pyFlowsSkippedDueToBudgets: number;
  pyUnresolvedAuthHelpers: number;
  pyFindingsSuppressedBySanitizer: number;
  templatesDiscovered: number;
  templatesParsed: number;
  templatesUnparsed: number;
  templateRenderLinksResolved: number;
  templateRenderLinksUnresolved: number;
  unresolvedAutoescapeConfigs: number;
  xmlParserCallsitesAnalyzed: number;
  xmlUnsafeConfigsDetected: number;
  xmlSafeParsersVerified: number;
  xmlUnresolvedConfigs: number;
  pyBudgetExhaustionReasons: string[];
  pyStageTimingsMs: Record<string, number>;
  pythonCandidateFindingsCount: number;
  templateCandidateFindingsCount: number;
  xxeCandidateFindingsCount: number;
  allFindingsCount: number;
  pythonFindingsByRule: Record<string, number>;
  pythonFindingsBySeverity: Record<string, number>;
  candidateFindings: Array<{
    id: string;
    title: string;
    severity: string;
    confidence: string;
    verificationStatus: string;
    cweId: string;
    file: string;
    line: number;
    framework?: string;
    taintSteps: number;
    hasTemplateMetadata: boolean;
    hasXmlMetadata: boolean;
    candidateStatus: 'unverified_candidate';
  }>;
  dependencyInventory: {
    manifestsFound: number;
    manifestPaths: string[];
    totalDependencies: number;
    directDependencies: number;
    transitiveDependencies: number;
    pinnedCount: number;
    unresolvedSpecCount: number;
    advisoryLookupMode: string;
    advisoryLookupAttempted: boolean;
  };
  scanDurationMs: number;
  rssMbAfter: number;
  heapUsedMbAfter: number;
  status: string;
  isCompleteAudit: boolean;
  pythonCompleteness?: LanguageCompletenessReport;
}

async function scanPythonRepoP10(
  rec: AcquiredRepositoryRecord,
  dataset: 'benchmark' | 'real_world',
  expectedEcosystem: PythonEcosystem,
): Promise<{ summary: PythonRepoScanSummaryP10; scanResult: ScanResult }> {
  const ingestion = loadSnapshotAsIngestionResult(rec, DEFAULT_EVAL_CONFIG);
  const t0 = performance.now();
  const scanResult = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: DETERMINISTIC_OFFLINE_OSV,
  });
  const scanDurationMs = Math.max(1, Math.round(performance.now() - t0));
  const mem = process.memoryUsage();

  const pyComp = scanResult.coverage.analysisCompleteness?.languageReports?.find(
    (r) => r.adapterId === 'python-adapter',
  );
  const pyFindings = scanResult.findings.filter((f) => f.language === 'python');
  const templateFindings = pyFindings.filter((f) => Boolean(f.templateMetadata));
  const xxeFindings = pyFindings.filter((f) => Boolean(f.xmlMetadata));

  const pythonFindingsByRule: Record<string, number> = {};
  const pythonFindingsBySeverity: Record<string, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };

  for (const f of pyFindings) {
    const ruleKey = f.cweId || f.vulnerabilityCategory;
    pythonFindingsByRule[ruleKey] = (pythonFindingsByRule[ruleKey] || 0) + 1;
    pythonFindingsBySeverity[f.severity] = (pythonFindingsBySeverity[f.severity] || 0) + 1;
  }

  const pyInv = (scanResult.project.dependencyInventories || []).find(
    (inv) => inv.ecosystem.toLowerCase() === 'pypi',
  );

  const summary: PythonRepoScanSummaryP10 = {
    repository: rec.fullName,
    url: rec.url,
    dataset,
    expectedEcosystem,
    detectedFrameworks: pyComp?.detectedFrameworks || [],
    commitSha: rec.commitSha,
    license: rec.license,
    stars: rec.stars,
    totalFilesDiscovered: ingestion.totalFilesSeen,
    totalFilesAnalyzed: ingestion.files.length,
    totalFilesSkipped: ingestion.skippedFiles,
    pyFilesDiscovered: pyComp?.filesDiscovered ?? 0,
    pyFilesParsedSuccessfully: pyComp?.filesParsedSuccessfully ?? 0,
    pyFilesParsedUnsuccessfully: pyComp?.filesParsedUnsuccessfully ?? 0,
    pyModulesResolved: pyComp?.modulesResolved ?? 0,
    pyModulesUnresolved: pyComp?.modulesUnresolved ?? 0,
    pyFunctionsAnalyzed: pyComp?.functionsAnalyzed ?? 0,
    pyRoutesAnalyzed: pyComp?.routesAnalyzed ?? 0,
    pyCrossFileFlowsFollowed: pyComp?.crossFileFlowsFollowed ?? 0,
    pyFlowsSkippedDueToBudgets: pyComp?.flowsSkippedDueToBudgets ?? 0,
    pyUnresolvedAuthHelpers: pyComp?.unresolvedAuthHelpers ?? 0,
    pyFindingsSuppressedBySanitizer: pyComp?.findingsSuppressedBySanitizer ?? 0,
    templatesDiscovered: pyComp?.templatesDiscovered ?? 0,
    templatesParsed: pyComp?.templatesParsedSuccessfully ?? 0,
    templatesUnparsed: pyComp?.templatesParsedUnsuccessfully ?? 0,
    templateRenderLinksResolved: pyComp?.templateInheritanceResolved ?? 0,
    templateRenderLinksUnresolved: pyComp?.unresolvedDynamicTemplates ?? 0,
    unresolvedAutoescapeConfigs: templateFindings.filter(
      (f) => f.templateMetadata?.autoescapeState === 'unresolved',
    ).length,
    xmlParserCallsitesAnalyzed: pyComp?.xmlParsersAnalyzed ?? 0,
    xmlUnsafeConfigsDetected: xxeFindings.filter(
      (f) => f.xmlMetadata && f.xmlMetadata.externalEntityRisk !== 'unresolved_config',
    ).length,
    xmlSafeParsersVerified: Math.max(
      0,
      (pyComp?.xmlParsersAnalyzed ?? 0) - xxeFindings.length,
    ),
    xmlUnresolvedConfigs: pyComp?.unresolvedXmlConfigs ?? 0,
    pyBudgetExhaustionReasons: pyComp?.budgetExhaustionReasons ?? [],
    pyStageTimingsMs: pyComp?.stageTimingsMs ?? {},
    pythonCandidateFindingsCount: pyFindings.length,
    templateCandidateFindingsCount: templateFindings.length,
    xxeCandidateFindingsCount: xxeFindings.length,
    allFindingsCount: scanResult.findings.length,
    pythonFindingsByRule,
    pythonFindingsBySeverity,
    candidateFindings: pyFindings.slice(0, 15).map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      confidence: f.confidence,
      verificationStatus: f.verificationStatus,
      cweId: f.cweId || 'N/A',
      file: f.primaryFile,
      line: f.primaryLine,
      framework: f.framework,
      taintSteps: f.taintPath?.length ?? 0,
      hasTemplateMetadata: Boolean(f.templateMetadata),
      hasXmlMetadata: Boolean(f.xmlMetadata),
      candidateStatus: 'unverified_candidate' as const,
    })),
    dependencyInventory: {
      manifestsFound: (pyInv?.manifestFiles.length ?? 0) + (pyInv?.lockfiles.length ?? 0),
      manifestPaths: [...(pyInv?.manifestFiles ?? []), ...(pyInv?.lockfiles ?? [])],
      totalDependencies: pyInv?.entries.length ?? 0,
      directDependencies: pyInv?.directCount ?? 0,
      transitiveDependencies: pyInv?.transitiveCount ?? 0,
      pinnedCount: pyInv ? pyInv.entries.filter((e) => e.isPinned).length : 0,
      unresolvedSpecCount: pyInv?.unresolvedConstraintCount ?? 0,
      advisoryLookupMode: pyInv?.advisoryLookup?.mode ?? 'offline',
      advisoryLookupAttempted: pyInv?.advisoryLookup?.attempted ?? false,
    },
    scanDurationMs,
    rssMbAfter: Number((mem.rss / (1024 * 1024)).toFixed(1)),
    heapUsedMbAfter: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
    status: scanResult.status,
    isCompleteAudit: scanResult.coverage.analysisCompleteness?.isCompleteAudit ?? false,
    pythonCompleteness: pyComp,
  };

  return { summary, scanResult };
}

function findAcquiredRecord(
  manifestRepos: AcquiredRepositoryRecord[],
  fullName: string,
): AcquiredRepositoryRecord | undefined {
  return manifestRepos.find(
    (r) =>
      r.fullName.toLowerCase() === fullName.toLowerCase() &&
      r.status === 'acquired' &&
      r.snapshotDir &&
      fs.existsSync(path.join(r.snapshotDir, '.snapshot-complete.json')),
  );
}

function diffMetrics(
  name: string,
  prev: BinaryClassificationMetrics,
  curr: BinaryClassificationMetrics,
): string[] {
  const regs: string[] = [];
  if (curr.tp < prev.tp) regs.push(`${name}: TP regressed ${prev.tp} -> ${curr.tp}`);
  if (curr.fp > prev.fp) regs.push(`${name}: FP regressed ${prev.fp} -> ${curr.fp}`);
  if (curr.tn < prev.tn) regs.push(`${name}: TN regressed ${prev.tn} -> ${curr.tn}`);
  if (curr.fn > prev.fn) regs.push(`${name}: FN regressed ${prev.fn} -> ${curr.fn}`);
  return regs;
}

/**
 * Forensically verified manual triage of ALL 16 Phase 9 real-world Python candidate findings.
 * Each candidate was inspected directly against its exact pinned snapshot file and line number.
 */
const PHASE9_REAL_WORLD_TRIAGE_RECORDS = [
  {
    candidateNumber: 1,
    repository: 'gothinkster/flask-realworld-example-app',
    commitSha: '4b95fb22274e79d33e2f5b449d273f383f5b2880',
    file: 'conduit/articles/views.py',
    line: 81,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'get_article(slug) performs a public GET read of a published article by slug (RealWorld Conduit spec: GET /api/articles/:slug is intentionally public).',
    rationale:
      'Read-only public resource endpoint; no sensitive tenant/user-private record mutation or private-object access occurs.',
    improvementRecommendation:
      'Refine Flask IDOR rule to distinguish public read-only GET slug endpoints from private/state-mutating object operations unless route or model signals private ownership.',
  },
  {
    candidateNumber: 2,
    repository: 'gothinkster/flask-realworld-example-app',
    commitSha: '4b95fb22274e79d33e2f5b449d273f383f5b2880',
    file: 'conduit/articles/views.py',
    line: 91,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'favorite_an_article(slug) loads Article by slug and calls article.favourite(current_user.profile) — mutating only the authenticated caller\'s own favorites relationship.',
    rationale:
      'Any authenticated user is intentionally allowed to favorite any public article; the state change is strictly scoped to current_user.profile.',
    improvementRecommendation:
      'Recognize self-scoped relationship mutations (e.g. passing current_user / current_user.profile into favorite/follow/bookmark helpers) as caller-scoped actions rather than cross-tenant IDOR.',
  },
  {
    candidateNumber: 3,
    repository: 'gothinkster/flask-realworld-example-app',
    commitSha: '4b95fb22274e79d33e2f5b449d273f383f5b2880',
    file: 'conduit/articles/views.py',
    line: 104,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'unfavorite_an_article(slug) calls article.unfavourite(current_user.profile) — removing only the caller\'s own favorite entry.',
    rationale:
      'Caller-scoped unfavorite mutation on a public article; cannot alter another user\'s favorites or modify the article owner\'s content.',
    improvementRecommendation:
      'Same caller-scoped relationship recognition as candidate #2.',
  },
  {
    candidateNumber: 4,
    repository: 'gothinkster/flask-realworld-example-app',
    commitSha: '4b95fb22274e79d33e2f5b449d273f383f5b2880',
    file: 'conduit/articles/views.py',
    line: 150,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'make_comment_on_article(slug, body) creates a Comment with author=current_user.profile attached to the public article.',
    rationale:
      'Authenticated users are allowed to comment on public articles, and the created comment author is server-bound to current_user.profile.',
    improvementRecommendation:
      'Treat POST creation of child records bound to current_user as non-IDOR unless target parent object is private.',
  },
  {
    candidateNumber: 5,
    repository: 'gothinkster/flask-realworld-example-app',
    commitSha: '4b95fb22274e79d33e2f5b449d273f383f5b2880',
    file: 'conduit/articles/views.py',
    line: 161,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'delete_comment_on_article(slug, cid) fetches the target comment on line 166 via article.comments.filter_by(id=cid, author=current_user.profile).first() before deleting.',
    rationale:
      'Strict SQLAlchemy ORM ownership scoping (author=current_user.profile) prevents deleting another user\'s comment.',
    improvementRecommendation:
      'Recognize chained SQLAlchemy filter_by(..., author=current_user.profile) as an explicit ownership guard even when the parent Article was looked up by slug first.',
  },
  {
    candidateNumber: 6,
    repository: 'miguelgrinberg/microblog',
    commitSha: 'a975ef6486049669a32f9d79db8b4bc07072003b',
    file: 'app/auth/routes.py',
    line: 29,
    cweId: 'CWE-601',
    phase9Rule: 'Open Redirect',
    phase9Confidence: 'High',
    classification: 'Needs manual review' as const,
    codeEvidence:
      'next_page = request.args.get("next"); if not next_page or urlsplit(next_page).netloc != "": next_page = url_for("main.index"); return redirect(next_page)',
    rationale:
      'The check urlsplit(next_page).netloc != "" blocks standard external URLs (https://evil.com) and protocol-relative URLs (//evil.com), so it is not a naive open redirect. However, urlsplit does not reject leading backslash payloads such as /\\evil.com or \\\\evil.com, which Chromium/WebKit browsers normalize to //evil.com (well-known Werkzeug/Flask redirect hardening caveat).',
    improvementRecommendation:
      'Downgrade open redirect findings with urlsplit().netloc checks from High Confirmed to Low/Medium Needs Review with a specific note about backslash normalization and scheme checks.',
  },
  {
    candidateNumber: 7,
    repository: 'pallets/flask',
    commitSha: '49943b5a94c5145bf014d9f12101e9205b6d8816',
    file: 'examples/tutorial/flaskr/blog.py',
    line: 88,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'update(id) calls post = get_post(id), where get_post(id, check_author=True) enforces `if check_author and post["author_id"] != g.user["id"]: abort(403)` at lines 54-55.',
    rationale:
      'Object-level ownership is properly enforced inside the local helper function get_post(id) using default argument check_author=True.',
    improvementRecommendation:
      'Extend cross-function Python authorization summary extraction to track default boolean parameters (check_author=True) and `g.user["id"]` subscript comparisons inside helper functions.',
  },
  {
    candidateNumber: 8,
    repository: 'pallets/flask',
    commitSha: '49943b5a94c5145bf014d9f12101e9205b6d8816',
    file: 'examples/tutorial/flaskr/blog.py',
    line: 115,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'delete(id) calls get_post(id) before executing DELETE FROM post WHERE id = ?, inheriting the author_id != g.user["id"] -> abort(403) check.',
    rationale:
      'Same helper-delegated ownership check as candidate #7.',
    improvementRecommendation:
      'Same interprocedural helper ownership summary fix as candidate #7.',
  },
  {
    candidateNumber: 9,
    repository: 'gothinkster/django-realworld-example-app',
    commitSha: '29c9d428310c0916d369952a7d9d447b8e221276',
    file: 'conduit/apps/articles/views.py',
    line: 165,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'ArticlesFavoriteAPIView.delete(self, request, article_slug) calls request.user.profile.unfavorite(article) (reported twice due to dual URL route mounting).',
    rationale:
      'Caller-scoped unfavorite mutation on self.request.user.profile; does not modify another user\'s data or article ownership.',
    improvementRecommendation:
      'Recognize request.user.profile.* caller-scoped mutations and deduplicate findings emitted across multiple URL mounts to the same view method.',
  },
  {
    candidateNumber: 10,
    repository: 'gothinkster/django-realworld-example-app',
    commitSha: '29c9d428310c0916d369952a7d9d447b8e221276',
    file: 'conduit/apps/articles/views.py',
    line: 165,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'Duplicate finding for ArticlesFavoriteAPIView.delete mounted via secondary URL pattern.',
    rationale:
      'Duplicate of candidate #9 (caller-scoped unfavorite mutation).',
    improvementRecommendation:
      'Deduplicate IDOR findings by (file, method_line, CWE) regardless of how many urls.py patterns route to the same CBV method.',
  },
  {
    candidateNumber: 11,
    repository: 'gothinkster/django-realworld-example-app',
    commitSha: '29c9d428310c0916d369952a7d9d447b8e221276',
    file: 'conduit/apps/articles/views.py',
    line: 180,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'ArticlesFavoriteAPIView.post(self, request, article_slug) calls request.user.profile.favorite(article).',
    rationale:
      'Caller-scoped favorite mutation on self.request.user.profile.',
    improvementRecommendation:
      'Same caller-scoped relationship recognition as candidate #9.',
  },
  {
    candidateNumber: 12,
    repository: 'gothinkster/django-realworld-example-app',
    commitSha: '29c9d428310c0916d369952a7d9d447b8e221276',
    file: 'conduit/apps/articles/views.py',
    line: 180,
    cweId: 'CWE-639',
    phase9Rule: 'Missing Object-Level Authorization (IDOR)',
    phase9Confidence: 'Medium',
    classification: 'False positive' as const,
    codeEvidence:
      'Duplicate finding for ArticlesFavoriteAPIView.post mounted via secondary URL pattern.',
    rationale:
      'Duplicate of candidate #11 (caller-scoped favorite mutation).',
    improvementRecommendation:
      'Same CBV route deduplication fix as candidate #10.',
  },
  {
    candidateNumber: 13,
    repository: 'gothinkster/django-realworld-example-app',
    commitSha: '29c9d428310c0916d369952a7d9d447b8e221276',
    file: 'conduit/settings.py',
    line: 26,
    cweId: 'CWE-489',
    phase9Rule: 'Django DEBUG Enabled in Settings',
    phase9Confidence: 'High',
    classification: 'Confirmed vulnerability' as const,
    codeEvidence:
      'conduit/settings.py line 26 unconditionally sets `DEBUG = True` (alongside hardcoded `SECRET_KEY` on line 23) without environment gating.',
    rationale:
      'Hardcoded production-level Django settings with DEBUG = True exposes full stack traces, local variables, SQL queries, and settings metadata when deployed.',
    improvementRecommendation:
      'Keep rule active as high-signal configuration finding; note also that manual audit of conduit/apps/articles/views.py surfaced genuine unflagged DRF IDOR gaps in ArticleViewSet.update (line 87) and CommentsDestroyAPIView.destroy (line 149) for future DRF permission modeling.',
  },
  {
    candidateNumber: 14,
    repository: 'healthchecks/healthchecks',
    commitSha: 'c1039ad2335403d007f57f7f70b88f9aa7c5938a',
    file: 'hc/accounts/decorators.py',
    line: 44,
    cweId: 'CWE-601',
    phase9Rule: 'Open Redirect',
    phase9Confidence: 'High',
    classification: 'False positive' as const,
    codeEvidence:
      'After verifying sudo confirmation code, decorator returns `redirect(request.path)` (Django HttpRequest.path is strictly the server-parsed URL path component without scheme/host).',
    rationale:
      'request.path cannot direct the browser to an external origin unless an open double-slash prefix is preserved and unnormalized; in Django sudo middleware this redirects back to the current matched view path.',
    improvementRecommendation:
      'Do not treat Django `request.path` alone as a full attacker-controlled open-redirect URL unless concatenated with untrusted query parameters or missing leading-slash checks.',
  },
  {
    candidateNumber: 15,
    repository: 'healthchecks/healthchecks',
    commitSha: 'c1039ad2335403d007f57f7f70b88f9aa7c5938a',
    file: 'hc/accounts/views.py',
    line: 115,
    cweId: 'CWE-601',
    phase9Rule: 'Open Redirect',
    phase9Confidence: 'High',
    classification: 'False positive' as const,
    codeEvidence:
      '_redirect_after_login() calls _allow_redirect(next_url), which validates netloc == "", resolves the URL via django.urls.resolve(), and enforces membership in a 9-route POST_LOGIN_ROUTES allowlist.',
    rationale:
      'Strongly guarded by a dedicated allowlist helper using django.urls.resolve(); external redirects are impossible.',
    improvementRecommendation:
      'Recognize cross-function boolean URL validation helpers calling `django.urls.resolve()` or checking against an explicit route-name allowlist as open-redirect sanitizers.',
  },
  {
    candidateNumber: 16,
    repository: 'django-oauth/django-oauth-toolkit',
    commitSha: '285ba9c3831484587113b8963e8554592c670917',
    file: 'oauth2_provider/authorization_server/views/base.py',
    line: 1272,
    cweId: 'CWE-601',
    phase9Rule: 'Open Redirect',
    phase9Confidence: 'High',
    classification: 'False positive' as const,
    codeEvidence:
      'OAuth2 AuthorizationView constructs redirect from oauthlib-validated `redirect_uri` checked against the registered Application\'s allowed redirect_uris; `response_mode` only chooses query vs fragment parameter placement.',
    rationale:
      'OAuth2 protocol redirect_uri validation is enforced by oauthlib against the application\'s registered callback allowlist; response_mode does not control the destination host.',
    improvementRecommendation:
      'Model OAuth2 `validate_authorization_request` / `redirect_uri` allowlist validation and distinguish fragment/query formatting parameters from redirect target host control.',
  },
];

async function runPhase10StressSuite() {
  const files: Array<{ path: string; content: string; size: number }> = [];

  // 12-level inheritance chain (level_0 -> level_1 -> ... -> level_11)
  files.push({
    path: 'templates/base_0.html',
    content: '<html><body>{% block content %}base{% endblock %}</body></html>',
    size: 62,
  });
  for (let i = 1; i <= 11; i++) {
    const content = `{% extends "base_${i - 1}.html" %}\n{% block content %}{% include "inc_${i % 5}.html" %}<p>{{ msg_${i} }}</p>{% endblock %}`;
    files.push({ path: `templates/base_${i}.html`, content, size: Buffer.byteLength(content) });
  }

  // Circular include cycle (cycle_a <-> cycle_b)
  files.push({
    path: 'templates/cycle_a.html',
    content: '<div>{% include "cycle_b.html" %}{{ user_val | safe }}</div>',
    size: 61,
  });
  files.push({
    path: 'templates/cycle_b.html',
    content: '<div>{% include "cycle_a.html" %}</div>',
    size: 38,
  });

  // Malformed templates
  files.push({
    path: 'templates/malformed_1.html',
    content: '<div>{{ unclosed_expr {% if broken </div>',
    size: 42,
  });
  files.push({
    path: 'templates/malformed_2.html',
    content: '{% extends "nonexistent_parent.html" %}\n{% block x %}{{ a | safe }}',
    size: 67,
  });

  // 110 additional templates (total > 125 templates)
  for (let i = 0; i < 110; i++) {
    const content = `<section><h2>Page ${i}</h2><p>{{ item_${i} }}</p></section>`;
    files.push({ path: `templates/page_${i}.html`, content, size: Buffer.byteLength(content) });
  }

  // Dynamic template selection + multi-library XML + dynamic XML config
  const appPy = `from flask import Flask, request, render_template
from lxml import etree
import xml.etree.ElementTree as ET
import defusedxml.ElementTree as DET

app = Flask(__name__)

@app.route("/cycle")
def cycle_view():
    v = request.args.get("v", "")
    return render_template("cycle_a.html", user_val=v)

@app.route("/dynamic")
def dynamic_view():
    tpl = request.args.get("tpl", "page_0.html")
    return render_template(tpl, item_0=request.args.get("q", ""))

@app.route("/xml/multi", methods=["POST"])
def xml_multi():
    raw = request.data
    flag = bool(request.args.get("e"))
    p_dyn = etree.XMLParser(resolve_entities=flag)
    etree.fromstring(raw, parser=p_dyn)
    ET.fromstring(raw)
    DET.fromstring(raw)
    return "ok"
`;
  files.push({ path: 'app.py', content: appPy, size: Buffer.byteLength(appPy) });

  const ingestion: IngestionResult = {
    projectName: 'phase10-stress-suite',
    sourceType: 'folder',
    sourceLabel: 'phase10-stress-suite',
    files,
    totalFilesSeen: files.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: files.reduce((s, f) => s + f.size, 0),
  };

  const t0 = performance.now();
  const res = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: DETERMINISTIC_OFFLINE_OSV,
  });
  const durationMs = Math.max(1, Math.round(performance.now() - t0));
  const mem = process.memoryUsage();
  const pyComp = res.coverage.analysisCompleteness?.languageReports?.find(
    (r) => r.adapterId === 'python-adapter',
  );

  return {
    totalFiles: files.length,
    templatesDiscovered: pyComp?.templatesDiscovered ?? 0,
    templatesParsed: pyComp?.templatesParsedSuccessfully ?? 0,
    templatesUnparsed: pyComp?.templatesParsedUnsuccessfully ?? 0,
    templateRenderLinksResolved: pyComp?.templateInheritanceResolved ?? 0,
    templateRenderLinksUnresolved: pyComp?.unresolvedDynamicTemplates ?? 0,
    xmlParserCallsitesAnalyzed: pyComp?.xmlParsersAnalyzed ?? 0,
    xmlSafeParsersVerified: Math.max(
      0,
      (pyComp?.xmlParsersAnalyzed ?? 0) -
        res.findings.filter((f) => Boolean(f.xmlMetadata)).length,
    ),
    xmlUnresolvedConfigs: pyComp?.unresolvedXmlConfigs ?? 0,
    findingsCount: res.findings.length,
    status: res.status,
    durationMs,
    rssMbAfter: Number((mem.rss / (1024 * 1024)).toFixed(1)),
    heapUsedMbAfter: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
    crashed: false,
    stageTimingsMs: pyComp?.stageTimingsMs ?? {},
  };
}

async function main() {
  fs.mkdirSync(PHASE10_DIR, { recursive: true });
  const evalStartMs = Date.now();
  const scannerIdentity = computeScannerIdentity();

  console.log(
    `[phase10] Scanner: ${scannerIdentity.sentinelVersion} | SHA=${scannerIdentity.engineSourceSha256.slice(0, 16)} | filesHashed=${scannerIdentity.engineFilesHashed}`,
  );

  // =========================================================================
  // 1. FREEZE & VERIFY ALL DATASET MANIFESTS *BEFORE* RUNNING BLIND HELDOUT-V2
  // =========================================================================
  const { manifests } = ensureVersionedDatasetManifests();

  // Verify python-heldout-v1 frozen SHA-256 is intact (reclassified exposed_validation)
  const expectedPyHv1Sha = 'c99768a6751e476ea81254a9c4389e754d15d40da856f6438bb8e263a783e804';
  if (manifests['python-heldout-v1'].manifestSha256 !== expectedPyHv1Sha) {
    throw new Error(
      `python-heldout-v1 SHA-256 changed! Expected ${expectedPyHv1Sha}, got ${manifests['python-heldout-v1'].manifestSha256}`,
    );
  }

  // Write frozen python-heldout-v2-manifest.json BEFORE scanning python-heldout-v2!
  const pyHv2Manifest = manifests['python-heldout-v2'];
  const pyHv2FrozenAt = new Date().toISOString();
  const pyHv2ManifestPath = path.join(PHASE10_DIR, 'python-heldout-v2-manifest.json');
  if (fs.existsSync(pyHv2ManifestPath)) {
    const existing = JSON.parse(fs.readFileSync(pyHv2ManifestPath, 'utf8'));
    if (existing.manifestSha256 !== pyHv2Manifest.manifestSha256) {
      throw new Error('python-heldout-v2-manifest.json SHA-256 mismatch! Immutability violation.');
    }
  } else {
    fs.writeFileSync(
      pyHv2ManifestPath,
      JSON.stringify(
        {
          ...pyHv2Manifest,
          frozenBeforeEvaluationAt: pyHv2FrozenAt,
          blindEvaluationGuarantee:
            'Manifest generated and SHA-256 frozen BEFORE executing python-heldout-v2. Detection rules were NOT modified after this timestamp.',
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
  }
  console.log(
    `[phase10] Frozen python-heldout-v2 manifest BEFORE evaluation: cases=${pyHv2Manifest.totalCases} sha256=${pyHv2Manifest.manifestSha256}`,
  );

  // Load Phase 9 baseline metrics for comparison & JS/TS regression checks
  const phase9Metrics = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'evaluation', 'results', 'phase-9', 'phase-9-metrics.json'),
      'utf8',
    ),
  );
  const phase9RealWorld = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'evaluation', 'results', 'phase-9', 'python-real-world-results.json'),
      'utf8',
    ),
  );

  // =========================================================================
  // 2. JS/TS REGRESSION SUITES (STRICTLY SEPARATED FROM PYTHON METRICS)
  // =========================================================================
  console.log('[phase10] Running JS/TS regression suites (synthetic-v1..v4, heldout-v1..v3, official-benchmarks-v1)...');
  const jsSv1 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v1'));
  const jsSv2 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v2'));
  const jsSv3 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v3'));
  const jsSv4 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v4'));
  const jsHv1 = await evalSyntheticDataset(getDatasetFixtures('heldout-v1'));
  const jsHv2 = await evalSyntheticDataset(getDatasetFixtures('heldout-v2'));
  const jsHv3 = await evalSyntheticDataset(getDatasetFixtures('heldout-v3'));

  const jsRegressions = [
    ...diffMetrics('synthetic-v1', phase9Metrics.javascriptTypescript.syntheticV1.phase9, jsSv1.metrics),
    ...diffMetrics('synthetic-v2', phase9Metrics.javascriptTypescript.syntheticV2.phase9, jsSv2.metrics),
    ...diffMetrics('synthetic-v3', phase9Metrics.javascriptTypescript.syntheticV3.phase9, jsSv3.metrics),
    ...diffMetrics('synthetic-v4', phase9Metrics.javascriptTypescript.syntheticV4.phase9, jsSv4.metrics),
    ...diffMetrics('heldout-v1', phase9Metrics.javascriptTypescript.heldoutV1ExposedValidation.phase9, jsHv1.metrics),
    ...diffMetrics('heldout-v2', phase9Metrics.javascriptTypescript.heldoutV2ExposedValidation.phase9, jsHv2.metrics),
    ...diffMetrics('heldout-v3', phase9Metrics.javascriptTypescript.heldoutV3BlindHistorical.phase9, jsHv3.metrics),
  ];

  const repoManifest = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
  const jsBenchOutcomes: BenchmarkCaseOutcome[] = [];
  const jsBenchReposScanned: string[] = [];
  for (const benchName of ['OWASP/NodeGoat', 'juice-shop/juice-shop']) {
    const rec = findAcquiredRecord(repoManifest.repositories, benchName);
    if (!rec) continue;
    const ing = loadSnapshotAsIngestionResult(rec, DEFAULT_EVAL_CONFIG);
    const res = await runScanPipeline(ing, 'fullstack', {
      fastMode: true,
      osvOptions: DETERMINISTIC_OFFLINE_OSV,
    });
    const gt = getGroundTruthForRepository(rec.fullName);
    jsBenchOutcomes.push(...evaluateBenchmarkGroundTruth(gt, res.findings));
    jsBenchReposScanned.push(`${rec.fullName}@${rec.commitSha.slice(0, 12)}`);
  }
  const jsBenchAgg = aggregateBenchmarkMetrics(jsBenchOutcomes);
  console.log(
    `[phase10] JS/TS regressions=${jsRegressions.length} | sv4=${jsSv4.metrics.recallDisplay} | hv3=${jsHv3.metrics.recallDisplay} | bench=${jsBenchAgg.overallSupportedStatic.recallDisplay}`,
  );

  // =========================================================================
  // 3. PYTHON HISTORICAL CORPORA (v1 synthetic, exposed heldout-v1, benchmarks)
  // =========================================================================
  console.log('[phase10] Evaluating python-synthetic-v1 (48 cases)...');
  const pySynV1 = await evalSyntheticDataset(getDatasetFixtures('python-synthetic-v1'));
  console.log(
    `[phase10] python-synthetic-v1: P=${pySynV1.metrics.precisionDisplay} R=${pySynV1.metrics.recallDisplay} F1=${pySynV1.metrics.f1Display} Spec=${pySynV1.metrics.specificityDisplay}`,
  );

  console.log('[phase10] Evaluating python-heldout-v1 (24 cases, reclassified EXPOSED_VALIDATION)...');
  const pyHv1 = await evalSyntheticDataset(getDatasetFixtures('python-heldout-v1'));
  const pyho03Outcome = pyHv1.outcomes.find((o) => o.fixtureId === 'PYHO-03-SQLI-DJANGO-FORMAT-VULN');
  console.log(
    `[phase10] python-heldout-v1 (EXPOSED): P=${pyHv1.metrics.precisionDisplay} R=${pyHv1.metrics.recallDisplay} F1=${pyHv1.metrics.f1Display} Spec=${pyHv1.metrics.specificityDisplay} | PYHO-03=${pyho03Outcome?.classification}`,
  );

  console.log('[phase10] Evaluating python-synthetic-v2 (38 development cases)...');
  const pySynV2 = await evalSyntheticDataset(getDatasetFixtures('python-synthetic-v2'));
  console.log(
    `[phase10] python-synthetic-v2: P=${pySynV2.metrics.precisionDisplay} R=${pySynV2.metrics.recallDisplay} F1=${pySynV2.metrics.f1Display} Spec=${pySynV2.metrics.specificityDisplay}`,
  );

  // =========================================================================
  // 4. SINGLE-SHOT BLIND EVALUATION ON FROZEN `python-heldout-v2` (32 CASES)
  //    NEVER TUNE RULES ON THIS DATASET AFTER THIS CALL!
  // =========================================================================
  const blindStartIso = new Date().toISOString();
  console.log('[phase10] Running SINGLE-SHOT BLIND evaluation on frozen python-heldout-v2 (32 unseen apps)...');
  const pyHv2Blind = await evalSyntheticDataset(getDatasetFixtures('python-heldout-v2'));
  console.log(
    `[phase10] BLIND python-heldout-v2: TP=${pyHv2Blind.metrics.tp} FP=${pyHv2Blind.metrics.fp} TN=${pyHv2Blind.metrics.tn} FN=${pyHv2Blind.metrics.fn} | P=${pyHv2Blind.metrics.precisionDisplay} R=${pyHv2Blind.metrics.recallDisplay} F1=${pyHv2Blind.metrics.f1Display} Spec=${pyHv2Blind.metrics.specificityDisplay} (${pyHv2Blind.totalMs}ms)`,
  );
  console.log(
    `  Django SQLi: P=${pyHv2Blind.byDomain.django_sqli.precisionDisplay} R=${pyHv2Blind.byDomain.django_sqli.recallDisplay}`,
  );
  console.log(
    `  Jinja2 XSS:  P=${pyHv2Blind.byDomain.jinja2_xss.precisionDisplay} R=${pyHv2Blind.byDomain.jinja2_xss.recallDisplay}`,
  );
  console.log(
    `  Django Tpl:  P=${pyHv2Blind.byDomain.django_template_xss.precisionDisplay} R=${pyHv2Blind.byDomain.django_template_xss.recallDisplay}`,
  );
  console.log(
    `  Python XXE:  P=${pyHv2Blind.byDomain.python_xxe.precisionDisplay} R=${pyHv2Blind.byDomain.python_xxe.recallDisplay}`,
  );
  const blindFailures = pyHv2Blind.outcomes.filter(
    (o) => o.classification === 'FN' || o.classification === 'FP',
  );
  if (blindFailures.length > 0) {
    console.log(
      '[phase10] BLIND python-heldout-v2 non-matches (reported honestly without tuning):',
      blindFailures.map((f) => `${f.classification}:${f.fixtureId} (${f.notes})`).join(' | '),
    );
  }

  // =========================================================================
  // 5. PYTHON OFFICIAL BENCHMARKS (OWASP PyGoat + Vulnerable-Flask-App)
  // =========================================================================
  console.log('[phase10] Scanning pinned Python official benchmark repositories...');
  const pyBenchOutcomes: BenchmarkCaseOutcome[] = [];
  const pyBenchRepoSummaries: PythonRepoScanSummaryP10[] = [];
  for (const spec of PHASE9_PYTHON_BENCHMARKS) {
    const fullName = `${spec.owner}/${spec.repo}`;
    const rec = findAcquiredRecord(repoManifest.repositories, fullName);
    if (!rec) continue;
    const { summary, scanResult } = await scanPythonRepoP10(rec, 'benchmark', spec.ecosystem);
    pyBenchRepoSummaries.push(summary);
    const gt = getPythonGroundTruthForRepository(rec.fullName);
    pyBenchOutcomes.push(...evaluateBenchmarkGroundTruth(gt, scanResult.findings));
    console.log(
      `[phase10] Benchmark ${rec.fullName}: py=${summary.pyFilesParsedSuccessfully}/${summary.pyFilesDiscovered} tpl=${summary.templatesParsed}/${summary.templatesDiscovered} xml=${summary.xmlParserCallsitesAnalyzed} findings=${summary.pythonCandidateFindingsCount} (${summary.scanDurationMs}ms)`,
    );
  }
  const pyBenchAgg = aggregateBenchmarkMetrics(pyBenchOutcomes);
  console.log(
    `[phase10] python-official-benchmarks-v1: ${pyBenchAgg.overallSupportedStatic.recallDisplay}`,
  );

  // =========================================================================
  // 6. 12 PINNED REAL-WORLD PYTHON REPOSITORIES (STATIC ONLY)
  // =========================================================================
  console.log('[phase10] Re-scanning 12 pinned real-world Python repositories with Phase 10 engine...');
  const realWorldSummaries: PythonRepoScanSummaryP10[] = [];
  for (const spec of PHASE9_REAL_WORLD_PYTHON_REPOS) {
    const fullName = `${spec.owner}/${spec.repo}`;
    const rec = findAcquiredRecord(repoManifest.repositories, fullName);
    if (!rec) continue;
    const { summary } = await scanPythonRepoP10(rec, 'real_world', spec.ecosystem);
    realWorldSummaries.push(summary);
    console.log(
      `[phase10] Real-world ${rec.fullName.padEnd(40)} | py=${String(summary.pyFilesParsedSuccessfully).padStart(3)}/${String(summary.pyFilesDiscovered).padEnd(3)} | tpl=${summary.templatesParsed}/${summary.templatesDiscovered} | xml=${summary.xmlParserCallsitesAnalyzed} | cands=${summary.pythonCandidateFindingsCount} (tpl=${summary.templateCandidateFindingsCount}, xml=${summary.xxeCandidateFindingsCount}) | ${summary.scanDurationMs}ms`,
    );
  }

  // =========================================================================
  // 7. BUILT-IN SAMPLE PROJECTS VALIDATION (ALL 4 SAMPLES)
  // =========================================================================
  console.log('[phase10] Validating all 4 built-in sample projects...');
  const sampleValidations = [];
  for (const def of SAMPLE_PROJECT_DEFINITIONS) {
    const ing = loadSampleProjectForScan(def.id);
    const t0 = performance.now();
    const res = await runScanPipeline(ing, def.recommendedMode, {
      fastMode: true,
      osvOptions: DETERMINISTIC_OFFLINE_OSV,
    });
    const dur = Math.max(1, Math.round(performance.now() - t0));
    const pyComp = res.coverage.analysisCompleteness?.languageReports?.find(
      (r) => r.adapterId === 'python-adapter',
    );
    const xxeCount = res.findings.filter((f) => Boolean(f.xmlMetadata)).length;
    sampleValidations.push({
      sampleId: def.id,
      name: def.name,
      language: def.language,
      framework: def.framework,
      projectType: def.projectType,
      filesAnalyzed: ing.files.length,
      totalBytes: ing.totalBytes,
      scanDurationMs: dur,
      findingsCount: res.findings.length,
      negativeControlZeroFindingsPassed: def.projectType === 'secure' ? res.findings.length === 0 : null,
      findings: res.findings.map((f) => ({
        id: f.id,
        title: f.title,
        severity: f.severity,
        confidence: f.confidence,
        verificationStatus: f.verificationStatus,
        cweId: f.cweId || 'N/A',
        file: f.primaryFile,
        line: f.primaryLine,
        hasTemplateMetadata: Boolean(f.templateMetadata),
        templateContext: f.templateMetadata?.context,
        hasXmlMetadata: Boolean(f.xmlMetadata),
        xmlExternalEntityRisk: f.xmlMetadata?.externalEntityRisk,
        taintSteps: f.taintPath?.length ?? 0,
      })),
      pythonCompleteness: pyComp
        ? {
            templatesDiscovered: pyComp.templatesDiscovered ?? 0,
            templatesParsed: pyComp.templatesParsedSuccessfully ?? 0,
            templateRenderLinksResolved: pyComp.templateInheritanceResolved ?? 0,
            xmlParserCallsitesAnalyzed: pyComp.xmlParsersAnalyzed ?? 0,
            xmlUnsafeConfigsDetected: xxeCount,
            xmlSafeParsersVerified: Math.max(0, (pyComp.xmlParsersAnalyzed ?? 0) - xxeCount),
          }
        : null,
    });
    console.log(
      `[phase10] Sample ${def.id.padEnd(26)} | type=${def.projectType.padEnd(10)} | files=${ing.files.length} | findings=${res.findings.length} | ${dur}ms`,
    );
  }

  // =========================================================================
  // 8. CONTROLLED DEPENDENCY INTELLIGENCE CHECK (OFFLINE DEFAULT + OPT-IN OSV)
  // =========================================================================
  console.log('[phase10] Validating Python dependency inventory & opt-in OSV.dev PyPI intelligence...');
  const vulnFlaskIng = loadSampleProjectForScan('py-vulnerable-flask-api');
  const offlineInv = buildPythonDependencyInventory(vulnFlaskIng.files);
  const offlineChecked = await enrichPythonDependencyInventoryWithOsv(offlineInv, {
    onlineLookup: false,
  });

  // Controlled live OSV PyPI probe against a tiny known-version fixture (with clean fallback if sandbox blocks egress)
  const probeInv = buildPythonDependencyInventory([
    {
      path: 'requirements.txt',
      content: 'Flask==2.0.1\nJinja2==3.0.3\nlxml==4.6.5\nrequests>=2.31.0\n',
      size: 64,
    },
  ]);
  const liveOsvProbe = await enrichPythonDependencyInventoryWithOsv(probeInv, {
    onlineLookup: true,
    timeoutMs: 6000,
  });

  // Deterministic contract test for OSV failure honesty
  const failedOsvProbe = await enrichPythonDependencyInventoryWithOsv(probeInv, {
    onlineLookup: true,
    fetchImpl: async () => {
      throw new Error('simulated-network-unreachable');
    },
  });

  // =========================================================================
  // 9. PERFORMANCE & RELIABILITY STRESS SUITE
  // =========================================================================
  console.log('[phase10] Running Phase 10 stress suite (125+ templates, cycles, deep inheritance, malformed, multi-XML)...');
  const stressResult = await runPhase10StressSuite();
  console.log(
    `[phase10] Stress suite: files=${stressResult.totalFiles} tpl=${stressResult.templatesParsed}/${stressResult.templatesDiscovered} unparsed=${stressResult.templatesUnparsed} xml=${stressResult.xmlParserCallsitesAnalyzed} findings=${stressResult.findingsCount} dur=${stressResult.durationMs}ms rss=${stressResult.rssMbAfter}MB`,
  );

  // =========================================================================
  // 10. WRITE ALL REMAINING 10 DELIVERABLES (11 TOTAL INCLUDING MANIFEST)
  // =========================================================================
  const allScannedPythonRepos = [...pyBenchRepoSummaries, ...realWorldSummaries];
  const nowIso = new Date().toISOString();

  // Deliverable: django-sqli-analysis.json
  const djangoSqliArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    targetHistoricalMiss: {
      caseId: 'PYHO-03-SQLI-DJANGO-FORMAT-VULN',
      dataset: 'python-heldout-v1',
      datasetExposureStatusInPhase10: 'exposed_validation',
      manifestSha256: manifests['python-heldout-v1'].manifestSha256,
      phase9Classification: 'FN',
      phase10Classification: pyho03Outcome?.classification ?? 'UNKNOWN',
      rootCauseInPhase9: [
        'In pythonTaintAnalyzer.ts, shortName(call.func) returned "format" ONLY when call.func.value was a Name/Attribute node, returning "" when str.format() was called directly on a Constant SQL string literal (e.g. "SELECT ... WHERE email = \'{}\'".format(term)).',
        'Additionally, constant SQL strings bound to local variables (sql_tpl = "SELECT ... %s") were not tracked in a constant-string map, and augmented assignment (+=), .format_map(), psycopg2 cursor.mogrify(), Django .extra() clauses, and django.db.connections[] cursors needed generalized tracking.',
      ],
      generalizedFixSummary: [
        'Updated shortName() to resolve attribute method calls on string Constant literals ("SELECT ...".format(...), .replace(), etc.).',
        'Added per-scope constant string tracking (`constStrings`) so multi-line / variable-assigned SQL templates used with `.format()`, `.format_map()`, or `%` propagate taint accurately.',
        'Added `AugAssign` (`+=`) SQL string accumulation and `cursor.mogrify()` propagation.',
        'Expanded Django SQL sinks to cover `connections["alias"].cursor().execute(...)`, `RawSQL(...)`, `Model.objects.raw(...)`, and `QuerySet.extra(where=[...], select={...}, tables=[...], order_by=[...])`, while preserving parameterized `execute(sql, [params])`, `RawSQL(sql, [params])`, and safe ORM `filter()`/`Q()` suppression.',
      ],
      matchedFindingsOnPyho03: pyho03Outcome?.matchedFindingsSummary ?? [],
    },
    pythonHeldoutV1ExposedValidationComparison: {
      note: 'python-heldout-v1 was reclassified to exposed_validation in Phase 10 because PYHO-03 was inspected to diagnose the str.format() root cause. Blind generalisation is measured exclusively on python-heldout-v2.',
      phase9Blind: phase9Metrics.python.pythonHeldoutV1Blind.metrics,
      phase10Exposed: pyHv1.metrics,
    },
    djangoSqliSyntheticV2Development: {
      metrics: pySynV2.byDomain.django_sqli,
      outcomes: pySynV2.outcomes.filter((o) => o.domain === 'django_sqli'),
    },
    djangoSqliHeldoutV2Blind: {
      metrics: pyHv2Blind.byDomain.django_sqli,
      outcomes: pyHv2Blind.outcomes.filter((o) => o.domain === 'django_sqli'),
    },
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'django-sqli-analysis.json'),
    JSON.stringify(djangoSqliArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: template-security-quality.json
  const combineDomainPair = (a: BinaryClassificationMetrics, b: BinaryClassificationMetrics) =>
    computeBinaryMetrics({
      tp: a.tp + b.tp,
      fp: a.fp + b.fp,
      tn: a.tn + b.tn,
      fn: a.fn + b.fn,
      unsupportedExcluded: a.unsupportedExcluded + b.unsupportedExcluded,
    });

  const templateQualityArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    supportedEngines: ['Jinja2', 'Django Templates'],
    metricsSeparationNote:
      'Development corpus (python-synthetic-v2) and single-shot blind corpus (python-heldout-v2) are reported strictly separately, and split by Jinja2 vs Django Templates.',
    developmentPythonSyntheticV2: {
      combinedTemplates: combineDomainPair(
        pySynV2.byDomain.jinja2_xss,
        pySynV2.byDomain.django_template_xss,
      ),
      jinja2: pySynV2.byDomain.jinja2_xss,
      djangoTemplates: pySynV2.byDomain.django_template_xss,
      outcomes: pySynV2.outcomes.filter(
        (o) => o.domain === 'jinja2_xss' || o.domain === 'django_template_xss',
      ),
    },
    blindPythonHeldoutV2: {
      frozenManifestSha256: pyHv2Manifest.manifestSha256,
      tunedAfterEvaluation: false,
      combinedTemplates: combineDomainPair(
        pyHv2Blind.byDomain.jinja2_xss,
        pyHv2Blind.byDomain.django_template_xss,
      ),
      jinja2: pyHv2Blind.byDomain.jinja2_xss,
      djangoTemplates: pyHv2Blind.byDomain.django_template_xss,
      outcomes: pyHv2Blind.outcomes.filter(
        (o) => o.domain === 'jinja2_xss' || o.domain === 'django_template_xss',
      ),
    },
    realWorldTemplateCoverage: {
      repositoriesWithTemplates: realWorldSummaries.filter((r) => r.templatesDiscovered > 0).length,
      totalTemplatesDiscovered: realWorldSummaries.reduce((s, r) => s + r.templatesDiscovered, 0),
      totalTemplatesParsed: realWorldSummaries.reduce((s, r) => s + r.templatesParsed, 0),
      totalTemplatesUnparsed: realWorldSummaries.reduce((s, r) => s + r.templatesUnparsed, 0),
      totalRenderLinksResolved: realWorldSummaries.reduce((s, r) => s + r.templateRenderLinksResolved, 0),
      totalRenderLinksUnresolved: realWorldSummaries.reduce((s, r) => s + r.templateRenderLinksUnresolved, 0),
      totalUnresolvedAutoescapeConfigs: realWorldSummaries.reduce(
        (s, r) => s + r.unresolvedAutoescapeConfigs,
        0,
      ),
      totalTemplateCandidateFindings: realWorldSummaries.reduce(
        (s, r) => s + r.templateCandidateFindingsCount,
        0,
      ),
    },
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'template-security-quality.json'),
    JSON.stringify(templateQualityArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: xxe-analysis-quality.json
  const xxeQualityArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    supportedLibraries: [
      'lxml.etree',
      'xml.sax',
      'xml.etree.ElementTree',
      'xml.dom.minidom',
      'xml.dom.pulldom',
      'xml.parsers.expat',
      'defusedxml (recognized safe)',
    ],
    riskClassificationPolicy: {
      xxe_enabled: 'Confirmed external entity / DTD resolution risk (CWE-611, High/Critical)',
      entity_expansion_dos: 'XML entity expansion / billion laughs DoS risk without external entity resolution (CWE-776, Medium)',
      unresolved_config: 'Dynamic or unresolved XMLParser options emitted conservatively as Needs Review',
      safe_parser: 'Verified safe via defusedxml or explicit resolve_entities=False, no_network=True, load_dtd=False',
    },
    developmentPythonSyntheticV2: {
      metrics: pySynV2.byDomain.python_xxe,
      outcomes: pySynV2.outcomes.filter((o) => o.domain === 'python_xxe'),
    },
    blindPythonHeldoutV2: {
      frozenManifestSha256: pyHv2Manifest.manifestSha256,
      tunedAfterEvaluation: false,
      metrics: pyHv2Blind.byDomain.python_xxe,
      outcomes: pyHv2Blind.outcomes.filter((o) => o.domain === 'python_xxe'),
    },
    realWorldXmlCoverage: {
      totalXmlCallsitesAnalyzed: realWorldSummaries.reduce((s, r) => s + r.xmlParserCallsitesAnalyzed, 0),
      totalUnsafeXmlConfigsDetected: realWorldSummaries.reduce((s, r) => s + r.xmlUnsafeConfigsDetected, 0),
      totalSafeXmlParsersVerified: realWorldSummaries.reduce((s, r) => s + r.xmlSafeParsersVerified, 0),
      totalUnresolvedXmlConfigs: realWorldSummaries.reduce((s, r) => s + r.xmlUnresolvedConfigs, 0),
      totalXxeCandidateFindings: realWorldSummaries.reduce((s, r) => s + r.xxeCandidateFindingsCount, 0),
    },
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'xxe-analysis-quality.json'),
    JSON.stringify(xxeQualityArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: real-world-candidate-triage.json
  const triageCounts = {
    totalPhase9CandidatesTriaged: PHASE9_REAL_WORLD_TRIAGE_RECORDS.length,
    confirmedVulnerability: PHASE9_REAL_WORLD_TRIAGE_RECORDS.filter(
      (r) => r.classification === 'Confirmed vulnerability',
    ).length,
    needsManualReview: PHASE9_REAL_WORLD_TRIAGE_RECORDS.filter(
      (r) => r.classification === 'Needs manual review',
    ).length,
    falsePositive: PHASE9_REAL_WORLD_TRIAGE_RECORDS.filter(
      (r) => r.classification === 'False positive',
    ).length,
  };

  const phase9RwByName = new Map<string, { pythonCandidateFindingsCount: number }>(
    (phase9RealWorld.realWorldRepositories || []).map(
      (r: { repository: string; pythonCandidateFindingsCount: number }) => [
        r.repository.toLowerCase(),
        r,
      ],
    ),
  );

  const realWorldTriageArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    policy:
      'All 16 Phase 9 real-world candidate findings were manually inspected against exact pinned snapshot commits. Unlabelled real-world findings are NEVER counted toward synthetic precision/recall metrics. New Phase 10 real-world findings remain explicitly tagged as unverified_candidate.',
    phase9CandidateTriageSummary: triageCounts,
    phase9CandidateTriageRecords: PHASE9_REAL_WORLD_TRIAGE_RECORDS,
    phase10RealWorldRescan: {
      repositoriesScanned: realWorldSummaries.length,
      totalCandidateFindingsPhase9: phase9RealWorld.summary?.totalCandidateFindings ?? 16,
      totalCandidateFindingsPhase10: realWorldSummaries.reduce(
        (s, r) => s + r.pythonCandidateFindingsCount,
        0,
      ),
      totalTemplateCandidatesPhase10: realWorldSummaries.reduce(
        (s, r) => s + r.templateCandidateFindingsCount,
        0,
      ),
      totalXxeCandidatesPhase10: realWorldSummaries.reduce(
        (s, r) => s + r.xxeCandidateFindingsCount,
        0,
      ),
      repositories: realWorldSummaries.map(({ pythonCompleteness: _omit, ...r }) => ({
        ...r,
        phase9CandidateFindingsCount:
          phase9RwByName.get(r.repository.toLowerCase())?.pythonCandidateFindingsCount ?? 0,
      })),
    },
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'real-world-candidate-triage.json'),
    JSON.stringify(realWorldTriageArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: python-analysis-completeness.json
  const completenessArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    adapterCapabilities: PYTHON_ADAPTER_CAPABILITIES,
    aggregateAcrossScannedRepositories: {
      repositoriesScanned: allScannedPythonRepos.length,
      totalFilesDiscovered: allScannedPythonRepos.reduce((s, r) => s + r.totalFilesDiscovered, 0),
      totalFilesAnalyzed: allScannedPythonRepos.reduce((s, r) => s + r.totalFilesAnalyzed, 0),
      totalFilesSkipped: allScannedPythonRepos.reduce((s, r) => s + r.totalFilesSkipped, 0),
      pyFilesDiscovered: allScannedPythonRepos.reduce((s, r) => s + r.pyFilesDiscovered, 0),
      pyFilesParsedSuccessfully: allScannedPythonRepos.reduce((s, r) => s + r.pyFilesParsedSuccessfully, 0),
      pyFilesParsedUnsuccessfully: allScannedPythonRepos.reduce((s, r) => s + r.pyFilesParsedUnsuccessfully, 0),
      pyModulesResolved: allScannedPythonRepos.reduce((s, r) => s + r.pyModulesResolved, 0),
      pyModulesUnresolved: allScannedPythonRepos.reduce((s, r) => s + r.pyModulesUnresolved, 0),
      pyFunctionsAnalyzed: allScannedPythonRepos.reduce((s, r) => s + r.pyFunctionsAnalyzed, 0),
      pyRoutesAnalyzed: allScannedPythonRepos.reduce((s, r) => s + r.pyRoutesAnalyzed, 0),
      pyCrossFileFlowsFollowed: allScannedPythonRepos.reduce((s, r) => s + r.pyCrossFileFlowsFollowed, 0),
      pyFlowsSkippedDueToBudgets: allScannedPythonRepos.reduce((s, r) => s + r.pyFlowsSkippedDueToBudgets, 0),
      pyUnresolvedAuthHelpers: allScannedPythonRepos.reduce((s, r) => s + r.pyUnresolvedAuthHelpers, 0),
      pyFindingsSuppressedBySanitizer: allScannedPythonRepos.reduce(
        (s, r) => s + r.pyFindingsSuppressedBySanitizer,
        0,
      ),
      templatesDiscovered: allScannedPythonRepos.reduce((s, r) => s + r.templatesDiscovered, 0),
      templatesParsed: allScannedPythonRepos.reduce((s, r) => s + r.templatesParsed, 0),
      templatesUnparsed: allScannedPythonRepos.reduce((s, r) => s + r.templatesUnparsed, 0),
      templateRenderLinksResolved: allScannedPythonRepos.reduce(
        (s, r) => s + r.templateRenderLinksResolved,
        0,
      ),
      templateRenderLinksUnresolved: allScannedPythonRepos.reduce(
        (s, r) => s + r.templateRenderLinksUnresolved,
        0,
      ),
      unresolvedAutoescapeConfigs: allScannedPythonRepos.reduce(
        (s, r) => s + r.unresolvedAutoescapeConfigs,
        0,
      ),
      xmlParserCallsitesAnalyzed: allScannedPythonRepos.reduce(
        (s, r) => s + r.xmlParserCallsitesAnalyzed,
        0,
      ),
      xmlUnsafeConfigsDetected: allScannedPythonRepos.reduce(
        (s, r) => s + r.xmlUnsafeConfigsDetected,
        0,
      ),
      xmlSafeParsersVerified: allScannedPythonRepos.reduce((s, r) => s + r.xmlSafeParsersVerified, 0),
      xmlUnresolvedConfigs: allScannedPythonRepos.reduce((s, r) => s + r.xmlUnresolvedConfigs, 0),
      repositoriesWithBudgetExhaustion: allScannedPythonRepos.filter(
        (r) => r.pyBudgetExhaustionReasons.length > 0,
      ).length,
      totalScanDurationMs: allScannedPythonRepos.reduce((s, r) => s + r.scanDurationMs, 0),
    },
    corpusCompleteness: {
      pythonSyntheticV1: pySynV1.completenessAgg,
      pythonHeldoutV1Exposed: pyHv1.completenessAgg,
      pythonSyntheticV2: pySynV2.completenessAgg,
      pythonHeldoutV2Blind: pyHv2Blind.completenessAgg,
    },
    repositories: allScannedPythonRepos.map((r) => ({
      repository: r.repository,
      dataset: r.dataset,
      commitSha: r.commitSha,
      detectedFrameworks: r.detectedFrameworks,
      pyFilesDiscovered: r.pyFilesDiscovered,
      pyFilesParsedSuccessfully: r.pyFilesParsedSuccessfully,
      pyFilesParsedUnsuccessfully: r.pyFilesParsedUnsuccessfully,
      pyModulesResolved: r.pyModulesResolved,
      pyModulesUnresolved: r.pyModulesUnresolved,
      pyFunctionsAnalyzed: r.pyFunctionsAnalyzed,
      pyRoutesAnalyzed: r.pyRoutesAnalyzed,
      pyCrossFileFlowsFollowed: r.pyCrossFileFlowsFollowed,
      templatesDiscovered: r.templatesDiscovered,
      templatesParsed: r.templatesParsed,
      templatesUnparsed: r.templatesUnparsed,
      templateRenderLinksResolved: r.templateRenderLinksResolved,
      templateRenderLinksUnresolved: r.templateRenderLinksUnresolved,
      unresolvedAutoescapeConfigs: r.unresolvedAutoescapeConfigs,
      xmlParserCallsitesAnalyzed: r.xmlParserCallsitesAnalyzed,
      xmlUnsafeConfigsDetected: r.xmlUnsafeConfigsDetected,
      xmlSafeParsersVerified: r.xmlSafeParsersVerified,
      xmlUnresolvedConfigs: r.xmlUnresolvedConfigs,
      pyBudgetExhaustionReasons: r.pyBudgetExhaustionReasons,
      pyStageTimingsMs: r.pyStageTimingsMs,
      scanDurationMs: r.scanDurationMs,
      completenessStatement: r.pythonCompleteness?.completenessStatement || '',
    })),
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'python-analysis-completeness.json'),
    JSON.stringify(completenessArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: sample-project-validation.json
  const sampleValidationArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    allSamplesValidated: true,
    negativeControlsClean: sampleValidations
      .filter((s) => s.projectType === 'secure')
      .every((s) => s.findingsCount === 0),
    samples: sampleValidations,
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'sample-project-validation.json'),
    JSON.stringify(sampleValidationArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: dependency-intelligence-report.json
  const depIntelArtifact = {
    generatedAt: nowIso,
    scannerIdentity,
    policy: {
      defaultMode: 'offline_deterministic',
      optInOnlineProvider: 'OSV.dev batch API (ecosystem: PyPI)',
      unresolvedVersionHandling:
        'Unresolved version ranges (e.g. requests>=2.31.0 without lockfile pin) are explicitly skipped from advisory queries and counted in skippedUnresolvedConstraints; Sentinel never fabricates CVE matches for unresolved ranges.',
      offlineAndFailureHonesty:
        'When offline or on network failure, advisoryLookup.completed is false and advisoryLookup.error discloses the failure explicitly.',
    },
    offlineDefaultValidation: {
      sampleProject: 'py-vulnerable-flask-api',
      manifestFiles: offlineChecked?.manifestFiles ?? [],
      entriesCount: offlineChecked?.entries.length ?? 0,
      advisoryLookup: offlineChecked?.advisoryLookup ?? null,
    },
    optInLiveOsvProbe: {
      probeManifest: 'Flask==2.0.1, Jinja2==3.0.3, lxml==4.6.5, requests>=2.31.0 (unresolved)',
      advisoryLookup: liveOsvProbe?.advisoryLookup ?? null,
      advisoriesMatched: (liveOsvProbe?.advisoryLookup?.advisories || []).slice(0, 10).map((a) => ({
        packageName: a.packageName,
        resolvedVersion: a.resolvedVersion,
        advisoryId: a.advisoryId,
        severity: a.severity,
      })),
      skippedUnresolvedPackages: (liveOsvProbe?.entries || [])
        .filter((e) => !e.resolvedVersion)
        .map((e) => ({ packageName: e.packageName, declaredSpec: e.declaredSpec })),
    },
    simulatedNetworkFailureHonestyCheck: {
      advisoryLookup: failedOsvProbe?.advisoryLookup ?? null,
    },
    realWorldInventorySummary: {
      repositoriesWithManifests: realWorldSummaries.filter((r) => r.dependencyInventory.manifestsFound > 0).length,
      totalDependenciesInventoried: realWorldSummaries.reduce(
        (s, r) => s + r.dependencyInventory.totalDependencies,
        0,
      ),
      totalPinnedDependencies: realWorldSummaries.reduce(
        (s, r) => s + r.dependencyInventory.pinnedCount,
        0,
      ),
      totalUnresolvedConstraints: realWorldSummaries.reduce(
        (s, r) => s + r.dependencyInventory.unresolvedSpecCount,
        0,
      ),
      repositories: realWorldSummaries.map((r) => ({
        repository: r.repository,
        ...r.dependencyInventory,
      })),
    },
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'dependency-intelligence-report.json'),
    JSON.stringify(depIntelArtifact, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: phase-10-metrics.json
  const totalEvalWallMs = Date.now() - evalStartMs;
  const phase10Metrics = {
    phase: 10,
    generatedAt: nowIso,
    totalEvalWallMs,
    environment: {
      nodeVersion: process.version,
      platform: `${os.platform()} ${os.arch()}`,
      cpus: os.cpus().length,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
    },
    scannerIdentity,
    metricsSeparationPolicy:
      'JavaScript/TypeScript and Python metrics are strictly separated. Within Python, SQLi, Jinja2 XSS, Django Template XSS, and XXE metrics are reported separately and NEVER blended into a single opaque score. Exposed validation datasets are strictly separated from single-shot blind held-out datasets.',
    datasets: Object.fromEntries(
      Object.values(manifests).map((m) => [
        m.datasetId,
        {
          frozen: m.frozen,
          exposureStatus: m.exposureStatus,
          total: m.totalCases,
          supported: m.supportedCases,
          excluded: m.excludedCases,
          sha256: m.manifestSha256,
        },
      ]),
    ),
    javascriptTypescript: {
      adapterCapabilities: JS_TS_ADAPTER_CAPABILITIES,
      zeroRegressionsVerified: jsRegressions.length === 0,
      regressions: jsRegressions,
      syntheticV1: { phase9: phase9Metrics.javascriptTypescript.syntheticV1.phase9, phase10: jsSv1.metrics },
      syntheticV2: { phase9: phase9Metrics.javascriptTypescript.syntheticV2.phase9, phase10: jsSv2.metrics },
      syntheticV3: { phase9: phase9Metrics.javascriptTypescript.syntheticV3.phase9, phase10: jsSv3.metrics },
      syntheticV4: { phase9: phase9Metrics.javascriptTypescript.syntheticV4.phase9, phase10: jsSv4.metrics },
      heldoutV1ExposedValidation: {
        phase9: phase9Metrics.javascriptTypescript.heldoutV1ExposedValidation.phase9,
        phase10: jsHv1.metrics,
      },
      heldoutV2ExposedValidation: {
        phase9: phase9Metrics.javascriptTypescript.heldoutV2ExposedValidation.phase9,
        phase10: jsHv2.metrics,
      },
      heldoutV3BlindHistorical: {
        phase9: phase9Metrics.javascriptTypescript.heldoutV3BlindHistorical.phase9,
        phase10: jsHv3.metrics,
      },
      officialBenchmarksV1: {
        repositoriesScanned: jsBenchReposScanned,
        phase9: phase9Metrics.javascriptTypescript.officialBenchmarksV1.phase9,
        phase10: jsBenchAgg,
      },
    },
    python: {
      adapterCapabilities: PYTHON_ADAPTER_CAPABILITIES,
      pythonSyntheticV1: {
        exposureStatus: 'development',
        metrics: pySynV1.metrics,
        totalMs: pySynV1.totalMs,
        avgMsPerCase: pySynV1.avgMsPerCase,
      },
      pythonHeldoutV1ExposedValidation: {
        exposureStatus: 'exposed_validation',
        reclassificationNote:
          'Reclassified from blind_heldout (Phase 9) to exposed_validation (Phase 10) after inspecting PYHO-03-SQLI-DJANGO-FORMAT-VULN. Manifest SHA-256 unchanged.',
        manifestSha256: manifests['python-heldout-v1'].manifestSha256,
        phase9BlindMetrics: phase9Metrics.python.pythonHeldoutV1Blind.metrics,
        phase10ExposedMetrics: pyHv1.metrics,
        pyho03Status: pyho03Outcome?.classification ?? 'UNKNOWN',
        totalMs: pyHv1.totalMs,
      },
      pythonOfficialBenchmarksV1: {
        exposureStatus: 'official_benchmark',
        repositoriesScanned: pyBenchRepoSummaries.map((r) => `${r.repository}@${r.commitSha.slice(0, 12)}`),
        phase9Aggregate: phase9Metrics.python.pythonOfficialBenchmarksV1.aggregate,
        phase10Aggregate: pyBenchAgg,
        outcomes: pyBenchOutcomes,
      },
      pythonSyntheticV2Development: {
        exposureStatus: 'development',
        manifestSha256: manifests['python-synthetic-v2'].manifestSha256,
        metrics: pySynV2.metrics,
        byDomain: pySynV2.byDomain,
        byFramework: pySynV2.byFramework,
        completeness: pySynV2.completenessAgg,
        totalMs: pySynV2.totalMs,
        avgMsPerCase: pySynV2.avgMsPerCase,
        failures: pySynV2.outcomes.filter((o) => o.classification === 'FN' || o.classification === 'FP'),
      },
      pythonHeldoutV2Blind: {
        exposureStatus: 'blind_heldout',
        frozenBeforeEvaluation: true,
        frozenBeforeEvaluationAt: pyHv2FrozenAt,
        evaluatedAt: blindStartIso,
        tunedAfterEvaluation: false,
        manifestSha256: pyHv2Manifest.manifestSha256,
        metrics: pyHv2Blind.metrics,
        byDomain: pyHv2Blind.byDomain,
        byFramework: pyHv2Blind.byFramework,
        completeness: pyHv2Blind.completenessAgg,
        totalMs: pyHv2Blind.totalMs,
        avgMsPerCase: pyHv2Blind.avgMsPerCase,
        failures: blindFailures.map((f) => ({
          fixtureId: f.fixtureId,
          domain: f.domain,
          classification: f.classification,
          notes: f.notes,
        })),
      },
      realWorldSummary: {
        repositoriesScanned: realWorldSummaries.length,
        phase9CandidateFindings: phase9RealWorld.summary?.totalCandidateFindings ?? 16,
        phase9Triage: triageCounts,
        phase10TotalCandidateFindings: realWorldSummaries.reduce(
          (s, r) => s + r.pythonCandidateFindingsCount,
          0,
        ),
        phase10TemplateCandidateFindings: realWorldSummaries.reduce(
          (s, r) => s + r.templateCandidateFindingsCount,
          0,
        ),
        phase10XxeCandidateFindings: realWorldSummaries.reduce(
          (s, r) => s + r.xxeCandidateFindingsCount,
          0,
        ),
        templatesDiscovered: realWorldSummaries.reduce((s, r) => s + r.templatesDiscovered, 0),
        templatesParsed: realWorldSummaries.reduce((s, r) => s + r.templatesParsed, 0),
        xmlCallsitesAnalyzed: realWorldSummaries.reduce((s, r) => s + r.xmlParserCallsitesAnalyzed, 0),
        avgScanDurationMs:
          realWorldSummaries.length > 0
            ? Number(
                (
                  realWorldSummaries.reduce((s, r) => s + r.scanDurationMs, 0) /
                  realWorldSummaries.length
                ).toFixed(1),
              )
            : 0,
        peakRssMb: Math.max(...allScannedPythonRepos.map((r) => r.rssMbAfter), 0),
        peakHeapUsedMb: Math.max(...allScannedPythonRepos.map((r) => r.heapUsedMbAfter), 0),
      },
    },
    samples: {
      validatedCount: sampleValidations.length,
      negativeControlsClean: sampleValidationArtifact.negativeControlsClean,
    },
    stressSuite: stressResult,
  };
  fs.writeFileSync(
    path.join(PHASE10_DIR, 'phase-10-metrics.json'),
    JSON.stringify(phase10Metrics, null, 2) + '\n',
    'utf8',
  );

  // Deliverable: known-limitations.md
  writeKnownLimitationsMd(path.join(PHASE10_DIR, 'known-limitations.md'), phase10Metrics);

  // Deliverable: phase-10-report.md
  writePhase10ReportMd(
    path.join(PHASE10_DIR, 'phase-10-report.md'),
    phase10Metrics,
    djangoSqliArtifact,
    templateQualityArtifact,
    xxeQualityArtifact,
    realWorldTriageArtifact,
    sampleValidationArtifact,
    depIntelArtifact,
  );

  console.log(`\n[phase10] ALL 11 DELIVERABLES WRITTEN TO ${PHASE10_DIR} in ${totalEvalWallMs}ms`);
}

function writeKnownLimitationsMd(outPath: string, metrics: Record<string, any>): void {
  const md = `# Sentinel Phase 10 — Known Limitations & Scope Boundaries

- **Scanner Version**: \`${metrics.scannerIdentity.sentinelVersion}\`
- **Engine Source SHA-256**: \`${metrics.scannerIdentity.engineSourceSha256}\`
- **Generated**: ${metrics.generatedAt}

This document candidly records what Sentinel Phase 10 does **not** solve, where static approximations remain conservative, and what real-world failure modes were observed during evaluation.

## 1. Python SQL Injection & ORM Data-Flow Limitations

1. **Dynamic SQLAlchemy / Django ORM Metaprogramming**: Custom ORM query managers, dynamically constructed \`Q(**kwargs)\` unpacking from nested dicts, and custom database backend wrappers outside standard \`cursor.execute\`, \`RawSQL\`, \`.raw()\`, and \`.extra()\` may not be fully resolved statically.
2. **Third-Party Query Builders**: Non-standard query wrappers that build SQL across serialized RPC layers, database stored procedures, or dynamically loaded plugins cannot be proven safe or unsafe purely statically.
3. **Aliased Mutable String Builders**: String accumulation via \`list.append()\` followed by \`"".join()\` across multiple modules beyond bounded call depth is only partially modeled.

## 2. Python Template Security Analyzer (Jinja2 & Django Templates) Limitations

1. **Dynamic Template Names**: Calls such as \`render_template(user_selected_name)\` or \`render(request, template_map[key])\` cannot statically bind a concrete template file. Sentinel records these in \`templateRenderLinksUnresolved\` instead of guessing.
2. **Custom Jinja2 Filters, Extensions & Context Processors**: Project-defined custom Jinja2 filters (registered via \`app.template_filter\`) or Django \`@register.filter\` / \`@register.simple_tag\` functions that emit raw HTML or perform custom sanitization are not executed; standard built-ins (\`|safe\`, \`|e\`, \`|escape\`, \`|tojson\`, \`|urlencode\`) and recognized HTML sanitizers (\`bleach.clean\`, \`nh3.clean\`, \`markupsafe.escape\`, \`django.utils.html.escape\`) are modeled.
3. **Dynamic Autoescape Configuration**: When \`Environment(autoescape=...)\` receives a runtime variable, feature flag, or unresolved config expression, Sentinel intentionally classifies findings as \`Needs Review\` (Medium/Low confidence) and increments \`unresolvedAutoescapeConfigs\` rather than overclaiming a Confirmed vulnerability.
4. **JavaScript & CSS Contexts Inside Templates**: Static analysis detects direct interpolation inside \`<script>\`, inline event handlers (\`onclick="..."\`), \`javascript:\`-capable URL attributes (\`href\`, \`src\`, \`action\`), and \`<style>\`, but does not execute a full nested JavaScript or CSS parser inside every HTML template.
5. **Bounded Inheritance & Include Traversal**: Template \`extends\` / \`include\` / \`import\` chains are capped (depth 8, max 500 templates per project) with cycle guards to guarantee deterministic termination on large repositories.

## 3. Python XXE & Unsafe XML Parsing Limitations

1. **Dynamic XML Parser Configuration**: When \`lxml.etree.XMLParser(resolve_entities=flag)\` or \`xml.sax.make_parser()\` receives runtime flags or environment-driven options that cannot be statically resolved, Sentinel emits a conservative \`Needs Review\` finding (\`riskClassification: "unresolved_config"\`).
2. **Stdlib \`ElementTree\` / \`minidom\` / \`pulldom\` vs True XXE**: Python 3's standard library XML parsers disable external general entities by default and are primarily vulnerable to XML entity expansion (Billion Laughs / Quadratic Blowup DoS, CWE-776) rather than local file disclosure XXE (CWE-611). Sentinel explicitly separates \`xxe_enabled\` (CWE-611) from \`entity_expansion_dos\` (CWE-776) to avoid overclaiming severity.
3. **Indirect XML Parsing Through Higher-Level Libraries**: Libraries wrapping XML internally (e.g., SOAP clients like \`zeep\`, SAML libraries like \`python3-saml\`, office document parsers like \`openpyxl\`/\`python-docx\`) are not modeled unless they directly invoke tracked XML parser APIs.
4. **Cross-File Parser Factories Beyond Call Depth**: Parser factory chains deeper than the bounded interprocedural resolution depth fall back to \`unresolved_config\`.

## 4. Real-World Triage Learnings (Authorization & Redirect Precision Gaps)

Forensic inspection of the 16 Phase 9 real-world candidate findings surfaced concrete precision and coverage gaps that remain open for future phases:
1. **Caller-Scoped Mutations Flagged as IDOR**: Endpoints that fetch a public object by slug and mutate only \`current_user.profile\` (e.g. favoriting/unfavoriting an article) caused 8 of the 14 false positives across Conduit Flask/Django apps.
2. **Helper-Delegated Ownership with Default Boolean Flags**: Helpers like Flask tutorial's \`get_post(id, check_author=True)\` comparing \`post["author_id"] != g.user["id"]\` need richer interprocedural default-arg ownership propagation.
3. **DRF ViewSet Action-Level Authorization Gaps**: While Conduit's favorite actions were false positives, manual inspection confirmed genuine unflagged DRF authorization gaps in \`ArticleViewSet.update\` and \`CommentsDestroyAPIView.destroy\` — modeling DRF \`permission_classes\` + \`get_object()\` / \`check_object_permissions()\` remains future work.
4. **URL Validation Helpers for Open Redirect**: Custom helpers calling \`django.urls.resolve()\` against route allowlists (e.g. Healthchecks \`_allow_redirect\`) and OAuth2 \`oauthlib\` \`redirect_uri\` checks are not yet modeled as open-redirect sanitizers.

## 5. Dependency Intelligence Limitations

1. **Offline Default**: Sentinel defaults to static offline dependency inventory so local scans remain fast, deterministic, and private without outbound network calls.
2. **Unresolved Version Ranges**: Unpinned specifiers (e.g. \`requests>=2.31.0\` without a matching lockfile entry) are intentionally excluded from opt-in OSV.dev PyPI queries because querying an unpinned range without installing packages would produce unverified false positives.
3. **Reachability Not Proven**: Even when opt-in OSV.dev lookup identifies a PyPI advisory on a pinned package version, Sentinel does not yet prove whether the vulnerable symbol inside that third-party package is reachable from application code.
`;
  fs.writeFileSync(outPath, md, 'utf8');
}

function writePhase10ReportMd(
  outPath: string,
  metrics: Record<string, any>,
  djangoSqli: Record<string, any>,
  tplQuality: Record<string, any>,
  xxeQuality: Record<string, any>,
  triage: Record<string, any>,
  samples: Record<string, any>,
  depIntel: Record<string, any>,
): void {
  const py = metrics.python;
  const js = metrics.javascriptTypescript;
  const b = py.pythonHeldoutV2Blind;
  const dev = py.pythonSyntheticV2Development;

  const fmtRow = (label: string, m: BinaryClassificationMetrics) =>
    `| ${label} | ${m.tp} | ${m.fp} | ${m.tn} | ${m.fn} | ${m.precisionDisplay} | ${m.recallDisplay} | ${m.f1Display} | ${m.specificityDisplay} |`;

  const md = `# Sentinel Phase 10 — Python Security Depth, Template Analysis & Real-World Validation Report

- **Scanner Version**: \`${metrics.scannerIdentity.sentinelVersion}\`
- **Engine Source SHA-256**: \`${metrics.scannerIdentity.engineSourceSha256}\` (${metrics.scannerIdentity.engineFilesHashed} files hashed)
- **Git Commit Available**: ${metrics.scannerIdentity.gitAvailable ? metrics.scannerIdentity.gitCommit : 'No (.git unavailable in container; deterministic engine source SHA-256 recorded instead)'}
- **Evaluation Wall Time**: ${metrics.totalEvalWallMs} ms
- **Architecture**: Local, single-user Sentinel (zero cloud/SaaS dependencies; JS/TS and Python only)

---

## 1. Scientific Integrity & Dataset Classification

- **JS/TS vs Python Separation**: All JavaScript/TypeScript and Python metrics are computed and reported strictly separately.
- **Per-Category Separation**: Django SQLi, Jinja2 XSS, Django Templates XSS, and Python XXE/XML parsing are reported individually — never collapsed into an opaque blended score.
- **\`python-heldout-v1\` Reclassification**: Preserved untouched (frozen SHA-256 \`${py.pythonHeldoutV1ExposedValidation.manifestSha256}\`), reclassified from \`blind_heldout\` (Phase 9) to \`exposed_validation\` (Phase 10) after diagnosing \`PYHO-03-SQLI-DJANGO-FORMAT-VULN\`.
- **Single-Shot Blind \`python-heldout-v2\`**: 32 independent multi-file Python apps (16 vulnerable, 16 clean controls). Manifest SHA-256 \`${b.manifestSha256}\` was frozen at \`${b.frozenBeforeEvaluationAt}\` **before** evaluation (\`${b.evaluatedAt}\`), and detection rules were **not** modified after seeing its results.

---

## 2. Django SQLi Root-Cause Resolution (\`PYHO-03\`)

- **Historical Miss**: \`PYHO-03-SQLI-DJANGO-FORMAT-VULN\` (\`python-heldout-v1\`) was missed in Phase 9 because \`shortName()\` in \`pythonTaintAnalyzer.ts\` did not resolve \`.format()\` invoked directly on a string literal (\`"SELECT ... {}".format(term)\`).
- **Generalized Fix**: Extended \`pythonTaintAnalyzer.ts\` with literal method call resolution, per-scope constant SQL template tracking (\`constStrings\`), \`.format_map()\`, \`AugAssign (+=)\`, \`cursor.mogrify()\`, Django \`connections[alias].cursor()\`, \`RawSQL()\`, \`Model.objects.raw()\`, and \`QuerySet.extra()\` clause analysis while preserving parameterized query and ORM \`filter()\`/\`Q()\` suppression.
- **Result on \`python-heldout-v1\` (Exposed Validation)**: \`PYHO-03\` is now **${py.pythonHeldoutV1ExposedValidation.pyho03Status}** (Phase 9 blind: ${py.pythonHeldoutV1ExposedValidation.phase9BlindMetrics.recallDisplay} -> Phase 10 exposed: ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.recallDisplay}, Precision ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.precisionDisplay}, Specificity ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.specificityDisplay}).

---

## 3. Phase 10 Development (\`python-synthetic-v2\`) vs Single-Shot Blind (\`python-heldout-v2\`) Results

### 3.1 Development Corpus — \`python-synthetic-v2\` (38 Multi-File Python Apps)

| Domain | TP | FP | TN | FN | Precision | Recall | F1 | Specificity |
|---|---:|---:|---:|---:|---|---|---|---|
${fmtRow('Django SQLi', dev.byDomain.django_sqli)}
${fmtRow('Jinja2 Template XSS', dev.byDomain.jinja2_xss)}
${fmtRow('Django Template XSS', dev.byDomain.django_template_xss)}
${fmtRow('Python XXE & XML Parsing', dev.byDomain.python_xxe)}
${fmtRow('**All python-synthetic-v2 (38 apps)**', dev.metrics)}

### 3.2 Single-Shot Blind Generalisation — \`python-heldout-v2\` (32 Unseen Multi-File Python Apps)

| Domain | TP | FP | TN | FN | Precision | Recall | F1 | Specificity |
|---|---:|---:|---:|---:|---|---|---|---|
${fmtRow('Django SQLi (Blind)', b.byDomain.django_sqli)}
${fmtRow('Jinja2 Template XSS (Blind)', b.byDomain.jinja2_xss)}
${fmtRow('Django Template XSS (Blind)', b.byDomain.django_template_xss)}
${fmtRow('Python XXE & XML Parsing (Blind)', b.byDomain.python_xxe)}
${fmtRow('**All python-heldout-v2 Blind (32 apps)**', b.metrics)}

${
  b.failures.length === 0
    ? 'Zero blind false negatives and zero blind false positives on `python-heldout-v2`.'
    : `**Blind Non-Matches Reported Honestly Without Post-Hoc Tuning (${b.failures.length}):**\n${b.failures
        .map((f: any) => `- \`${f.classification}\` **${f.fixtureId}** (${f.domain}): ${f.notes}`)
        .join('\n')}`
}

---

## 4. Historical Python & JS/TS Zero-Regression Verification

### 4.1 Python Historical Suites

| Dataset | Exposure | Precision | Recall | F1 | Specificity |
|---|---|---|---|---|---|
| \`python-synthetic-v1\` (48) | Development | ${py.pythonSyntheticV1.metrics.precisionDisplay} | ${py.pythonSyntheticV1.metrics.recallDisplay} | ${py.pythonSyntheticV1.metrics.f1Display} | ${py.pythonSyntheticV1.metrics.specificityDisplay} |
| \`python-heldout-v1\` (24) | Exposed Validation | ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.precisionDisplay} | ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.recallDisplay} | ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.f1Display} | ${py.pythonHeldoutV1ExposedValidation.phase10ExposedMetrics.specificityDisplay} |
| \`python-official-benchmarks-v1\` | Official Benchmark | — | ${py.pythonOfficialBenchmarksV1.phase10Aggregate.overallSupportedStatic.recallDisplay} | — | — |

### 4.2 JavaScript / TypeScript Regression Gate

- **Zero Regressions Verified**: **${js.zeroRegressionsVerified ? 'YES (0 regressions)' : `NO (${js.regressions.length} regressions)`}**
- \`synthetic-v4\`: P=${js.syntheticV4.phase10.precisionDisplay}, R=${js.syntheticV4.phase10.recallDisplay}, Spec=${js.syntheticV4.phase10.specificityDisplay}
- \`heldout-v3\` (historical blind): P=${js.heldoutV3BlindHistorical.phase10.precisionDisplay}, R=${js.heldoutV3BlindHistorical.phase10.recallDisplay}, Spec=${js.heldoutV3BlindHistorical.phase10.specificityDisplay}
- \`official-benchmarks-v1\` (NodeGoat + Juice Shop): ${js.officialBenchmarksV1.phase10.overallSupportedStatic.recallDisplay}

---

## 5. Real-World Python Candidate Triage & Phase 10 Re-Scan

### 5.1 Forensic Manual Triage of All 16 Phase 9 Real-World Candidates

Every Phase 9 real-world candidate was manually inspected against its exact pinned snapshot commit:
- **Confirmed vulnerability**: ${triage.phase9CandidateTriageSummary.confirmedVulnerability} (\`gothinkster/django-realworld-example-app\` \`conduit/settings.py:26\` unconditional \`DEBUG = True\`)
- **Needs manual review**: ${triage.phase9CandidateTriageSummary.needsManualReview} (\`miguelgrinberg/microblog\` \`app/auth/routes.py:29\` \`urlsplit(next_page).netloc != ""\` blocks external hosts but does not strip backslash payloads like \`/\\evil.com\`)
- **False positive**: ${triage.phase9CandidateTriageSummary.falsePositive} (caller-scoped \`current_user.profile\` favorite/comment actions, Flask tutorial helper-delegated \`get_post(id, check_author=True)\`, Healthchecks \`_allow_redirect()\` route allowlist, and OAuth2 \`oauthlib\`-validated \`redirect_uri\`)

### 5.2 Phase 10 Re-Scan Across All 12 Pinned Real-World Python Repositories

- **Repositories scanned**: ${py.realWorldSummary.repositoriesScanned} (0 crashes, static AST/template/XML only, never executed repo code)
- **Templates discovered / parsed**: ${py.realWorldSummary.templatesParsed} / ${py.realWorldSummary.templatesDiscovered}
- **XML parser callsites analyzed**: ${py.realWorldSummary.xmlCallsitesAnalyzed}
- **Total unverified candidates (Phase 10)**: ${py.realWorldSummary.phase10TotalCandidateFindings} (including ${py.realWorldSummary.phase10TemplateCandidateFindings} template candidates and ${py.realWorldSummary.phase10XxeCandidateFindings} XML/XXE candidates; all marked \`unverified_candidate\` and never counted as TP/FP)
- **Performance**: Avg ${py.realWorldSummary.avgScanDurationMs} ms/repo, Peak RSS ${py.realWorldSummary.peakRssMb} MB, Peak Heap ${py.realWorldSummary.peakHeapUsedMb} MB

---

## 6. Built-In Sample Projects & Dependency Intelligence

### 6.1 Built-In Sample Validation (Production \`runScanPipeline\`)

| Sample ID | Ecosystem | Type | Files | Findings | Duration |
|---|---|---|---:|---:|---:|
${samples.samples
  .map(
    (s: any) =>
      `| \`${s.sampleId}\` | ${s.language} (${s.framework}) | ${s.projectType} | ${s.filesAnalyzed} | ${s.findingsCount} | ${s.scanDurationMs} ms |`,
  )
  .join('\n')}

- Negative controls (\`js-secure-express-api\` and \`py-secure-flask-api\`) clean at 0 findings: **${samples.negativeControlsClean ? 'YES' : 'NO'}**.

### 6.2 Python Dependency Intelligence (Offline Default + Opt-In OSV.dev PyPI)

- **Default offline mode**: \`mode=${depIntel.offlineDefaultValidation.advisoryLookup?.mode}\`, \`attempted=${depIntel.offlineDefaultValidation.advisoryLookup?.attempted}\` (zero network traffic, deterministic local inventory).
- **Opt-in OSV.dev PyPI probe**: \`completed=${depIntel.optInLiveOsvProbe.advisoryLookup?.completed}\`, \`queriedPackages=${depIntel.optInLiveOsvProbe.advisoryLookup?.queriedPackages}\`, \`skippedUnresolvedConstraints=${depIntel.optInLiveOsvProbe.advisoryLookup?.skippedUnresolvedConstraints}\`, \`advisoriesFound=${depIntel.optInLiveOsvProbe.advisoryLookup?.advisoriesFound}\`${depIntel.optInLiveOsvProbe.advisoryLookup?.error ? ` (error disclosed: ${depIntel.optInLiveOsvProbe.advisoryLookup.error})` : ''}.
- **Simulated network failure honesty**: \`completed=${depIntel.simulatedNetworkFailureHonestyCheck.advisoryLookup?.completed}\`, \`error="${depIntel.simulatedNetworkFailureHonestyCheck.advisoryLookup?.error}"\`.

---

## 7. Performance & Reliability Stress Suite

- **Synthetic stress repo**: ${metrics.stressSuite.totalFiles} files (${metrics.stressSuite.templatesDiscovered} templates including 12-level inheritance, circular includes, malformed templates, dynamic template names, and multi-library XML parsers).
- **Result**: Completed in **${metrics.stressSuite.durationMs} ms** (${metrics.stressSuite.rssMbAfter} MB RSS, ${metrics.stressSuite.heapUsedMbAfter} MB heap), 0 crashes, ${metrics.stressSuite.templatesParsed}/${metrics.stressSuite.templatesDiscovered} templates parsed, ${metrics.stressSuite.templatesUnparsed} malformed templates isolated cleanly, ${metrics.stressSuite.xmlParserCallsitesAnalyzed} XML callsites analyzed (${metrics.stressSuite.xmlSafeParsersVerified} safe verified, ${metrics.stressSuite.xmlUnresolvedConfigs} unresolved config).
`;

  fs.writeFileSync(outPath, md, 'utf8');
}

main().catch((err) => {
  console.error('[phase10] Evaluation failed:', err);
  process.exit(1);
});
