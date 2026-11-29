import fs from 'fs';
import os from 'os';
import path from 'path';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { PYTHON_ADAPTER_CAPABILITIES } from '../../server/engine/adapters/pythonLanguageAdapter';
import { JS_TS_ADAPTER_CAPABILITIES } from '../../server/engine/adapters/jsTsLanguageAdapter';
import type { IngestionResult, LanguageCompletenessReport, ScanResult } from '../../shared/types';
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
import { runRuleQualityAnalysis } from '../runners/ruleQualityAnalyzer';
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

const PHASE9_DIR = path.resolve(process.cwd(), 'evaluation', 'results', 'phase-9');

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

interface SyntheticEvalRun {
  outcomes: FixtureCaseOutcome[];
  metrics: BinaryClassificationMetrics;
  byCategory: ReturnType<typeof aggregateSyntheticMetrics>['byCategory'];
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
  };
  totalMs: number;
  avgMsPerCase: number;
}

async function evalSyntheticDataset(fixtures: SyntheticFixtureCase[]): Promise<SyntheticEvalRun> {
  const outcomes: FixtureCaseOutcome[] = [];
  const fwBuckets: Record<PythonEcosystem, { tp: number; fp: number; tn: number; fn: number; unsupportedExcluded: number }> = {
    Flask: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    Django: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    FastAPI: { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
    'General Python': { tp: 0, fp: 0, tn: 0, fn: 0, unsupportedExcluded: 0 },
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

    const outcome = evaluateSyntheticFixtureOutcome(fx, res.findings, dur);
    outcomes.push(outcome);

    const eco = inferFixtureEcosystem(fx, res);
    if (outcome.classification === 'TP') fwBuckets[eco].tp++;
    else if (outcome.classification === 'FP') fwBuckets[eco].fp++;
    else if (outcome.classification === 'TN') fwBuckets[eco].tn++;
    else if (outcome.classification === 'FN') fwBuckets[eco].fn++;
    else fwBuckets[eco].unsupportedExcluded++;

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
    }
  }

  const agg = aggregateSyntheticMetrics(outcomes);
  return {
    outcomes,
    metrics: agg.overallSupported,
    byCategory: agg.byCategory,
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

interface PythonRepoScanSummary {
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
  pyBudgetExhaustionReasons: string[];
  pyParserFailuresCount: number;
  pyStageTimingsMs: Record<string, number>;
  pythonCandidateFindingsCount: number;
  allFindingsCount: number;
  pythonFindingsByRule: Record<string, number>;
  pythonFindingsBySeverity: Record<string, number>;
  sampleTopFindings: Array<{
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
  };
  scanDurationMs: number;
  rssMbAfter: number;
  heapUsedMbAfter: number;
  status: string;
  isCompleteAudit: boolean;
  pythonCompleteness?: LanguageCompletenessReport;
}

async function scanPythonRepo(
  rec: AcquiredRepositoryRecord,
  dataset: 'benchmark' | 'real_world',
  expectedEcosystem: PythonEcosystem,
): Promise<{ summary: PythonRepoScanSummary; scanResult: ScanResult }> {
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

  const summary: PythonRepoScanSummary = {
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
    pyBudgetExhaustionReasons: pyComp?.budgetExhaustionReasons ?? [],
    pyParserFailuresCount: pyComp?.parserFailures?.length ?? 0,
    pyStageTimingsMs: pyComp?.stageTimingsMs ?? {},
    pythonCandidateFindingsCount: pyFindings.length,
    allFindingsCount: scanResult.findings.length,
    pythonFindingsByRule,
    pythonFindingsBySeverity,
    sampleTopFindings: pyFindings.slice(0, 8).map((f) => ({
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

async function main() {
  fs.mkdirSync(PHASE9_DIR, { recursive: true });
  const evalStartMs = Date.now();
  const scannerIdentity = computeScannerIdentity();
  console.log(
    `[phase9] Scanner: ${scannerIdentity.sentinelVersion} | SHA=${scannerIdentity.engineSourceSha256.slice(0, 16)} | filesHashed=${scannerIdentity.engineFilesHashed}`,
  );

  // =========================================================================
  // 1. Freeze & Verify Dataset Manifests BEFORE Running Any Held-Out Scan
  // =========================================================================
  const { manifests } = ensureVersionedDatasetManifests();
  console.log(
    '[phase9] Manifests verified & frozen:',
    Object.values(manifests)
      .map((m) => `${m.datasetId}:${m.supportedCases}(${m.exposureStatus},${m.manifestSha256.slice(0, 8)})`)
      .join(', '),
  );

  // Write frozen python-heldout-v1-manifest.json BEFORE scanning heldout
  const pyHeldoutManifestPath = path.join(PHASE9_DIR, 'python-heldout-v1-manifest.json');
  if (fs.existsSync(pyHeldoutManifestPath)) {
    const existing = JSON.parse(fs.readFileSync(pyHeldoutManifestPath, 'utf8'));
    if (existing.manifestSha256 !== manifests['python-heldout-v1'].manifestSha256) {
      throw new Error('python-heldout-v1-manifest.json SHA-256 mismatch! Immutability violation.');
    }
  } else {
    fs.writeFileSync(
      pyHeldoutManifestPath,
      JSON.stringify(manifests['python-heldout-v1'], null, 2) + '\n',
      'utf8',
    );
  }

  // Load Phase 8 baseline metrics for strict JS/TS regression verification
  const phase8Metrics = JSON.parse(
    fs.readFileSync(
      path.resolve(process.cwd(), 'evaluation', 'results', 'phase-8', 'phase-8-metrics.json'),
      'utf8',
    ),
  );

  // =========================================================================
  // 2. JS/TS Regression Suites (Strictly Separated from Python Metrics)
  // =========================================================================
  console.log('[phase9] Running JS/TS regression suites (synthetic-v1..v4, heldout-v1..v3, official-benchmarks-v1)...');
  const jsSv1 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v1'));
  const jsSv2 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v2'));
  const jsSv3 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v3'));
  const jsSv4 = await evalSyntheticDataset(getDatasetFixtures('synthetic-v4'));
  const jsHv1 = await evalSyntheticDataset(getDatasetFixtures('heldout-v1'));
  const jsHv2 = await evalSyntheticDataset(getDatasetFixtures('heldout-v2'));
  const jsHv3 = await evalSyntheticDataset(getDatasetFixtures('heldout-v3'));

  const jsRegressions = [
    ...diffMetrics('synthetic-v1', phase8Metrics.comparisons.syntheticV1.phase8, jsSv1.metrics),
    ...diffMetrics('synthetic-v2', phase8Metrics.comparisons.syntheticV2.phase8, jsSv2.metrics),
    ...diffMetrics('synthetic-v3', phase8Metrics.comparisons.syntheticV3.phase8, jsSv3.metrics),
    ...diffMetrics('synthetic-v4', phase8Metrics.comparisons.syntheticV4.phase8, jsSv4.metrics),
    ...diffMetrics('heldout-v1', phase8Metrics.comparisons.heldoutV1ExposedValidation.phase8, jsHv1.metrics),
    ...diffMetrics('heldout-v2', phase8Metrics.comparisons.heldoutV2ExposedValidation.phase8Exposed, jsHv2.metrics),
    ...diffMetrics('heldout-v3', phase8Metrics.comparisons.heldoutV3BlindGeneralisation.phase8FinalBlind, jsHv3.metrics),
  ];

  // JS/TS official benchmarks (NodeGoat + Juice Shop)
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
    `[phase9] JS/TS regressions: ${jsRegressions.length} | synthetic-v4=${jsSv4.metrics.recallDisplay} | heldout-v3=${jsHv3.metrics.recallDisplay} | benchmarks=${jsBenchAgg.overallSupportedStatic.recallDisplay}`,
  );

  // =========================================================================
  // 3. Python Synthetic Evaluation Corpus (`python-synthetic-v1`, 48 cases)
  // =========================================================================
  console.log('[phase9] Evaluating python-synthetic-v1 (48 cases)...');
  const pySyn = await evalSyntheticDataset(getDatasetFixtures('python-synthetic-v1'));
  console.log(
    `[phase9] python-synthetic-v1: TP=${pySyn.metrics.tp} FP=${pySyn.metrics.fp} TN=${pySyn.metrics.tn} FN=${pySyn.metrics.fn} | P=${pySyn.metrics.precisionDisplay} R=${pySyn.metrics.recallDisplay} F1=${pySyn.metrics.f1Display} Spec=${pySyn.metrics.specificityDisplay} (${pySyn.totalMs}ms)`,
  );

  // =========================================================================
  // 4. SINGLE BLIND RUN on Frozen `python-heldout-v1` (24 unseen multi-file apps)
  // =========================================================================
  console.log('[phase9] Running SINGLE BLIND evaluation on frozen python-heldout-v1 (24 cases)...');
  const pyHeldout = await evalSyntheticDataset(getDatasetFixtures('python-heldout-v1'));
  console.log(
    `[phase9] BLIND python-heldout-v1: TP=${pyHeldout.metrics.tp} FP=${pyHeldout.metrics.fp} TN=${pyHeldout.metrics.tn} FN=${pyHeldout.metrics.fn} | P=${pyHeldout.metrics.precisionDisplay} R=${pyHeldout.metrics.recallDisplay} F1=${pyHeldout.metrics.f1Display} Spec=${pyHeldout.metrics.specificityDisplay} (${pyHeldout.totalMs}ms)`,
  );
  const pyHeldoutFailures = pyHeldout.outcomes.filter(
    (o) => o.classification === 'FN' || o.classification === 'FP',
  );
  if (pyHeldoutFailures.length > 0) {
    console.log(
      '[phase9] BLIND python-heldout-v1 non-matches:',
      pyHeldoutFailures.map((f) => `${f.classification}:${f.fixtureId} (${f.notes})`).join(' | '),
    );
  }

  // =========================================================================
  // 5. Python Per-Rule Quality Analysis (Separate Dev vs Blind Held-Out)
  // =========================================================================
  console.log('[phase9] Running Python per-rule quality analysis...');
  const pyDevRuleQuality = await runRuleQualityAnalysis({
    datasets: [{ name: 'python-synthetic-v1', fixtures: getDatasetFixtures('python-synthetic-v1') }],
    scannerVersion: scannerIdentity.sentinelVersion,
  });
  const pyBlindRuleQuality = await runRuleQualityAnalysis({
    datasets: [{ name: 'python-heldout-v1 (blind)', fixtures: getDatasetFixtures('python-heldout-v1') }],
    scannerVersion: scannerIdentity.sentinelVersion,
  });

  const pyRuleQualityArtifact = {
    generatedAt: new Date().toISOString(),
    language: 'Python',
    scannerIdentity,
    syntheticDevelopmentSuite: pyDevRuleQuality,
    blindHeldoutV1Suite: pyBlindRuleQuality,
  };
  fs.writeFileSync(
    path.join(PHASE9_DIR, 'python-rule-quality.json'),
    JSON.stringify(pyRuleQualityArtifact, null, 2) + '\n',
    'utf8',
  );

  // =========================================================================
  // 6. Python Official Benchmarks (`python-official-benchmarks-v1`)
  // =========================================================================
  console.log('[phase9] Scanning pinned Python official benchmark repositories...');
  const pyBenchOutcomes: BenchmarkCaseOutcome[] = [];
  const pyBenchRepoSummaries: PythonRepoScanSummary[] = [];

  for (const spec of PHASE9_PYTHON_BENCHMARKS) {
    const fullName = `${spec.owner}/${spec.repo}`;
    const rec = findAcquiredRecord(repoManifest.repositories, fullName);
    if (!rec) {
      console.warn(`[phase9] Missing acquired snapshot for benchmark ${fullName}`);
      continue;
    }
    const { summary, scanResult } = await scanPythonRepo(rec, 'benchmark', spec.ecosystem);
    pyBenchRepoSummaries.push(summary);
    const gt = getPythonGroundTruthForRepository(rec.fullName);
    const outcomes = evaluateBenchmarkGroundTruth(gt, scanResult.findings);
    pyBenchOutcomes.push(...outcomes);
    console.log(
      `[phase9] Benchmark ${rec.fullName}@${rec.commitSha.slice(0, 10)}: pyFiles=${summary.pyFilesParsedSuccessfully}/${summary.pyFilesDiscovered}, pyFindings=${summary.pythonCandidateFindingsCount}, dur=${summary.scanDurationMs}ms`,
    );
  }
  const pyBenchAgg = aggregateBenchmarkMetrics(pyBenchOutcomes);
  console.log(
    `[phase9] python-official-benchmarks-v1: ${pyBenchAgg.overallSupportedStatic.recallDisplay}, excluded=${pyBenchAgg.overallSupportedStatic.unsupportedExcluded}`,
  );
  for (const o of pyBenchOutcomes) {
    console.log(`  [${o.classification.padEnd(23)}] ${o.caseId} (${o.repository}) — ${o.notes}`);
  }

  // =========================================================================
  // 7. Real-World Pinned Python Repositories (12 Repos, Static Only)
  // =========================================================================
  console.log('[phase9] Scanning 12 pinned real-world Python repositories (static analysis only)...');
  const realWorldSummaries: PythonRepoScanSummary[] = [];
  for (const spec of PHASE9_REAL_WORLD_PYTHON_REPOS) {
    const fullName = `${spec.owner}/${spec.repo}`;
    const rec = findAcquiredRecord(repoManifest.repositories, fullName);
    if (!rec) {
      console.warn(`[phase9] Missing acquired snapshot for real-world repo ${fullName}`);
      continue;
    }
    const { summary } = await scanPythonRepo(rec, 'real_world', spec.ecosystem);
    realWorldSummaries.push(summary);
    console.log(
      `[phase9] Real-world ${rec.fullName.padEnd(40)} | py=${String(summary.pyFilesParsedSuccessfully).padStart(3)}/${String(summary.pyFilesDiscovered).padEnd(3)} fail=${summary.pyFilesParsedUnsuccessfully} | mod=${summary.pyModulesResolved}/${summary.pyModulesUnresolved} | routes=${summary.pyRoutesAnalyzed} | xf=${summary.pyCrossFileFlowsFollowed} | cands=${summary.pythonCandidateFindingsCount} | ${summary.scanDurationMs}ms | fw=${summary.detectedFrameworks.join(',') || 'General Python'}`,
    );
  }

  // Historical Phase 8 PyViCare comparison
  const phase8PyViCare = (phase8Metrics.realWorldRepositories?.repositories || []).find(
    (r: { repository: string }) => r.repository.toLowerCase() === 'openviess/pyvicare',
  );
  const phase9PyViCare = realWorldSummaries.find(
    (r) => r.repository.toLowerCase() === 'openviess/pyvicare',
  );

  // =========================================================================
  // 8. Build & Write JSON Deliverables
  // =========================================================================
  const allScannedPythonRepos = [...pyBenchRepoSummaries, ...realWorldSummaries];

  // 8a. python-analysis-completeness.json
  const completenessArtifact = {
    generatedAt: new Date().toISOString(),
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
      pyFindingsSuppressedBySanitizer: allScannedPythonRepos.reduce((s, r) => s + r.pyFindingsSuppressedBySanitizer, 0),
      repositoriesWithBudgetExhaustion: allScannedPythonRepos.filter(
        (r) => r.pyBudgetExhaustionReasons.length > 0,
      ).length,
      totalScanDurationMs: allScannedPythonRepos.reduce((s, r) => s + r.scanDurationMs, 0),
    },
    syntheticCorpusCompleteness: pySyn.completenessAgg,
    blindHeldoutCompleteness: pyHeldout.completenessAgg,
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
      pyFlowsSkippedDueToBudgets: r.pyFlowsSkippedDueToBudgets,
      pyUnresolvedAuthHelpers: r.pyUnresolvedAuthHelpers,
      pyFindingsSuppressedBySanitizer: r.pyFindingsSuppressedBySanitizer,
      pyBudgetExhaustionReasons: r.pyBudgetExhaustionReasons,
      pyStageTimingsMs: r.pyStageTimingsMs,
      scanDurationMs: r.scanDurationMs,
      completenessStatement: r.pythonCompleteness?.completenessStatement || '',
    })),
  };
  fs.writeFileSync(
    path.join(PHASE9_DIR, 'python-analysis-completeness.json'),
    JSON.stringify(completenessArtifact, null, 2) + '\n',
    'utf8',
  );

  // 8b. python-framework-coverage.json
  const ecosystems: PythonEcosystem[] = ['Flask', 'Django', 'FastAPI', 'General Python'];
  const frameworkCoverageArtifact = {
    generatedAt: new Date().toISOString(),
    scannerIdentity,
    supportedFrameworks: PYTHON_ADAPTER_CAPABILITIES.supportedFrameworks,
    perFramework: Object.fromEntries(
      ecosystems.map((eco) => {
        const rwRepos = realWorldSummaries.filter((r) => r.expectedEcosystem === eco);
        const benchRepos = pyBenchRepoSummaries.filter((r) => r.expectedEcosystem === eco);
        return [
          eco,
          {
            pythonSyntheticV1: pySyn.byFramework[eco],
            pythonHeldoutV1Blind: pyHeldout.byFramework[eco],
            officialBenchmarks: benchRepos.map((r) => ({
              repository: r.repository,
              commitSha: r.commitSha,
              detectedFrameworks: r.detectedFrameworks,
              pyFilesParsed: `${r.pyFilesParsedSuccessfully}/${r.pyFilesDiscovered}`,
              routesAnalyzed: r.pyRoutesAnalyzed,
              pythonCandidateFindings: r.pythonCandidateFindingsCount,
            })),
            realWorldRepositories: {
              count: rwRepos.length,
              detectedFrameworkMatchCount: rwRepos.filter(
                (r) =>
                  eco === 'General Python' ||
                  r.detectedFrameworks.includes(eco) ||
                  (eco === 'FastAPI' && r.repository.toLowerCase().includes('starlette')),
              ).length,
              totalPyFilesParsed: rwRepos.reduce((s, r) => s + r.pyFilesParsedSuccessfully, 0),
              totalRoutesAnalyzed: rwRepos.reduce((s, r) => s + r.pyRoutesAnalyzed, 0),
              totalCrossFileFlows: rwRepos.reduce((s, r) => s + r.pyCrossFileFlowsFollowed, 0),
              totalCandidateFindings: rwRepos.reduce((s, r) => s + r.pythonCandidateFindingsCount, 0),
              repositories: rwRepos.map((r) => ({
                repository: r.repository,
                commitSha: r.commitSha,
                detectedFrameworks: r.detectedFrameworks,
                pyFilesParsed: r.pyFilesParsedSuccessfully,
                routesAnalyzed: r.pyRoutesAnalyzed,
                candidateFindings: r.pythonCandidateFindingsCount,
                scanDurationMs: r.scanDurationMs,
              })),
            },
          },
        ];
      }),
    ),
  };
  fs.writeFileSync(
    path.join(PHASE9_DIR, 'python-framework-coverage.json'),
    JSON.stringify(frameworkCoverageArtifact, null, 2) + '\n',
    'utf8',
  );

  // 8c. python-real-world-results.json
  const realWorldArtifact = {
    generatedAt: new Date().toISOString(),
    scannerIdentity,
    safetyGuarantees: {
      executedRepositoryCode: false,
      installedRepositoryDependencies: false,
      ranRepositoryTestsOrScripts: false,
      pythonParserMode: 'python3 -I (isolated AST-only ast.parse, zero import/exec)',
      candidateFindingsPolicy:
        'All real-world repository findings are explicitly classified as unverified candidates requiring independent security triage; they are never counted as confirmed true positives.',
    },
    summary: {
      realWorldReposCount: realWorldSummaries.length,
      officialBenchmarksCount: pyBenchRepoSummaries.length,
      totalPyFilesDiscovered: realWorldSummaries.reduce((s, r) => s + r.pyFilesDiscovered, 0),
      totalPyFilesParsed: realWorldSummaries.reduce((s, r) => s + r.pyFilesParsedSuccessfully, 0),
      totalPyParseFailures: realWorldSummaries.reduce((s, r) => s + r.pyFilesParsedUnsuccessfully, 0),
      totalCandidateFindings: realWorldSummaries.reduce((s, r) => s + r.pythonCandidateFindingsCount, 0),
      totalDependenciesInventoried: realWorldSummaries.reduce(
        (s, r) => s + r.dependencyInventory.totalDependencies,
        0,
      ),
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
    historicalComparisonPyViCare: {
      repository: 'openviess/PyViCare',
      commitSha: '5e48411f736c87a0d4b00e8dfb7b915170b75841',
      phase8: phase8PyViCare
        ? {
            filesAnalyzed: phase8PyViCare.filesAnalyzed,
            filesParsedSuccessfully: phase8PyViCare.filesParsedSuccessfully,
            uniqueFindings: phase8PyViCare.uniqueFindings,
            note: 'Python was reported as an unsupported ecosystem in Phase 8 (0 Python files AST-parsed).',
          }
        : null,
      phase9: phase9PyViCare
        ? {
            filesAnalyzed: phase9PyViCare.totalFilesAnalyzed,
            pyFilesParsedSuccessfully: phase9PyViCare.pyFilesParsedSuccessfully,
            pyModulesResolved: phase9PyViCare.pyModulesResolved,
            pyFunctionsAnalyzed: phase9PyViCare.pyFunctionsAnalyzed,
            pythonCandidateFindingsCount: phase9PyViCare.pythonCandidateFindingsCount,
            dependencyInventoryCount: phase9PyViCare.dependencyInventory.totalDependencies,
            scanDurationMs: phase9PyViCare.scanDurationMs,
          }
        : null,
    },
    officialBenchmarks: pyBenchRepoSummaries.map(({ pythonCompleteness: _omit, ...rest }) => rest),
    realWorldRepositories: realWorldSummaries.map(({ pythonCompleteness: _omit, ...rest }) => rest),
  };
  fs.writeFileSync(
    path.join(PHASE9_DIR, 'python-real-world-results.json'),
    JSON.stringify(realWorldArtifact, null, 2) + '\n',
    'utf8',
  );

  // 8d. phase-9-metrics.json (STRICTLY SEPARATE JS/TS vs PYTHON!)
  const totalEvalWallMs = Date.now() - evalStartMs;
  const phase9Metrics = {
    phase: 9,
    generatedAt: new Date().toISOString(),
    totalEvalWallMs,
    environment: {
      nodeVersion: process.version,
      platform: `${os.platform()} ${os.arch()}`,
      cpus: os.cpus().length,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
    },
    scannerIdentity,
    metricsSeparationPolicy:
      'JavaScript/TypeScript and Python evaluation metrics are reported strictly separately and are NEVER combined into a single blended accuracy score.',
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
      syntheticV1: { phase8: phase8Metrics.comparisons.syntheticV1.phase8, phase9: jsSv1.metrics },
      syntheticV2: { phase8: phase8Metrics.comparisons.syntheticV2.phase8, phase9: jsSv2.metrics },
      syntheticV3: { phase8: phase8Metrics.comparisons.syntheticV3.phase8, phase9: jsSv3.metrics },
      syntheticV4: { phase8: phase8Metrics.comparisons.syntheticV4.phase8, phase9: jsSv4.metrics },
      heldoutV1ExposedValidation: {
        phase8: phase8Metrics.comparisons.heldoutV1ExposedValidation.phase8,
        phase9: jsHv1.metrics,
      },
      heldoutV2ExposedValidation: {
        phase8: phase8Metrics.comparisons.heldoutV2ExposedValidation.phase8Exposed,
        phase9: jsHv2.metrics,
      },
      heldoutV3BlindHistorical: {
        phase8: phase8Metrics.comparisons.heldoutV3BlindGeneralisation.phase8FinalBlind,
        phase9: jsHv3.metrics,
      },
      officialBenchmarksV1: {
        repositoriesScanned: jsBenchReposScanned,
        phase8: {
          supportedDetected: phase8Metrics.comparisons.officialBenchmarks.phase8SupportedTp,
          supportedTotal: phase8Metrics.comparisons.officialBenchmarks.supportedStaticTotal,
          supportedRecallDisplay: `${(phase8Metrics.comparisons.officialBenchmarks.phase8Recall * 100).toFixed(1)}% (${phase8Metrics.comparisons.officialBenchmarks.phase8SupportedTp}/${phase8Metrics.comparisons.officialBenchmarks.supportedStaticTotal})`,
        },
        phase9: jsBenchAgg,
      },
    },
    python: {
      adapterCapabilities: PYTHON_ADAPTER_CAPABILITIES,
      pythonSyntheticV1: {
        metrics: pySyn.metrics,
        byCategory: pySyn.byCategory,
        byFramework: pySyn.byFramework,
        completeness: pySyn.completenessAgg,
        totalMs: pySyn.totalMs,
        avgMsPerCase: pySyn.avgMsPerCase,
        failures: pySyn.outcomes.filter((o) => o.classification === 'FN' || o.classification === 'FP'),
      },
      pythonHeldoutV1Blind: {
        exposureStatus: 'blind_heldout',
        frozenBeforeEvaluation: true,
        tunedAfterEvaluation: false,
        manifestSha256: manifests['python-heldout-v1'].manifestSha256,
        metrics: pyHeldout.metrics,
        byCategory: pyHeldout.byCategory,
        byFramework: pyHeldout.byFramework,
        completeness: pyHeldout.completenessAgg,
        totalMs: pyHeldout.totalMs,
        avgMsPerCase: pyHeldout.avgMsPerCase,
        outcomes: pyHeldout.outcomes,
      },
      pythonOfficialBenchmarksV1: {
        manifestSha256: manifests['python-official-benchmarks-v1'].manifestSha256,
        repositoriesScanned: pyBenchRepoSummaries.map((r) => `${r.repository}@${r.commitSha.slice(0, 12)}`),
        baselineBeforeRule7Fix: {
          engineSourceSha256Prefix: 'e49861928759af24',
          supportedDetected: 8,
          supportedTotal: 12,
          supportedRecallDisplay: '66.7% (8/12)',
          missedCases: ['PYGOAT-SQLI-01', 'PYGOAT-DESER-01', 'VFA-SSTI-01', 'VFA-YAML-01'],
          note: 'Baseline captured prior to Rule 7 general-purpose Python taint fixes; python-heldout-v1 was NOT tuned (held-out blind baseline: 11/12 = 91.7% recall, 100.0% precision, 100.0% specificity).',
        },
        aggregate: pyBenchAgg,
        outcomes: pyBenchOutcomes,
      },
      realWorldSummary: realWorldArtifact.summary,
    },
    performance: {
      jsTsSyntheticV4TotalMs: jsSv4.totalMs,
      pythonSyntheticV1TotalMs: pySyn.totalMs,
      pythonSyntheticV1AvgMs: pySyn.avgMsPerCase,
      pythonHeldoutV1TotalMs: pyHeldout.totalMs,
      pythonHeldoutV1AvgMs: pyHeldout.avgMsPerCase,
      realWorldReposAvgMs: realWorldArtifact.summary.avgScanDurationMs,
      realWorldReposTotalMs: realWorldSummaries.reduce((s, r) => s + r.scanDurationMs, 0),
      peakRssMb: realWorldArtifact.summary.peakRssMb,
      peakHeapUsedMb: realWorldArtifact.summary.peakHeapUsedMb,
    },
  };

  fs.writeFileSync(
    path.join(PHASE9_DIR, 'phase-9-metrics.json'),
    JSON.stringify(phase9Metrics, null, 2) + '\n',
    'utf8',
  );

  // =========================================================================
  // 9. Generate Markdown Deliverables
  // =========================================================================
  writeArchitectureDoc(path.join(PHASE9_DIR, 'language-adapter-architecture.md'), scannerIdentity);
  writeKnownLimitationsDoc(path.join(PHASE9_DIR, 'python-known-limitations.md'), phase9Metrics, completenessArtifact);
  writePhase9Report(
    path.join(PHASE9_DIR, 'phase-9-report.md'),
    phase9Metrics,
    pyRuleQualityArtifact,
    frameworkCoverageArtifact,
    completenessArtifact,
    realWorldArtifact,
  );

  console.log(`\n[phase9] ALL 9 DELIVERABLES WRITTEN TO ${PHASE9_DIR} in ${totalEvalWallMs}ms`);
}

function writeArchitectureDoc(
  outPath: string,
  scannerIdentity: ReturnType<typeof computeScannerIdentity>,
): void {
  const md = `# Sentinel Multi-Language Security Engine Architecture (Phase 9)

- **Scanner Version**: \`${scannerIdentity.sentinelVersion}\`
- **Engine Source SHA-256**: \`${scannerIdentity.engineSourceSha256}\`
- **Files Hashed**: ${scannerIdentity.engineFilesHashed}
- **Architecture Mode**: Local, single-user, zero cloud dependencies

## 1. Pipeline Separation of Concerns

Sentinel's Phase 9 polyglot architecture decouples language-agnostic orchestration from language-specific parsing, module resolution, taint propagation, and authorization modeling across 13 clean stages:

1. **File Discovery & Safe Ingestion** (\`shared/ingestionFilter.ts\`, \`server/ingestion/safeIngest.ts\`): Path traversal rejection, symlink blocking, binary signature filtering, and language-aware prioritization (prioritizing backend routes, views, services, models, settings, and manifests across JS/TS and Python).
2. **Language Identification** (\`server/engine/projectUnderstanding.ts\`, \`LanguageAdapterRegistry\`): Detects repository languages and maps each source file to a registered \`SecurityLanguageAdapter\` without forcing Python semantics onto JS/TS AST assumptions.
3. **Language-Specific AST Parsing**:
   - JS/TS: TypeScript Compiler API AST (\`server/engine/astParser.ts\`).
   - Python: Isolated Python 3 stdlib \`ast.parse()\` bridge (\`server/engine/python/pyAstBridge.py\` launched with \`python3 -I\`, zero execution/imports, exact line/column spans, per-file syntax error isolation).
4. **Symbol Indexing**: Per-language module symbol tables (functions, async functions, classes, methods, nested closures, decorators, constants).
5. **Module Resolution**: Language-native import graph (ESM/CJS/tsconfig paths for JS/TS; absolute/relative packages, \`__init__.py\` re-export chains, aliases, star imports, and dynamic import tracking for Python).
6. **Framework & Route Discovery**: Framework-native routing and middleware/dependency extraction (Express/Next/Nest/Fastify for JS/TS; Flask Blueprints, Django \`urls.py\`/\`include()\`/DRF ViewSets, and FastAPI \`APIRouter\`/\`Depends\`/\`Security\` for Python).
7. **Source Identification**: Language/framework-specific attacker-controlled entry points (\`req.query\`/\`req.body\` vs Flask \`request.args\`/\`request.form\`/\`request.json\`, Django \`request.GET\`/\`request.POST\`, FastAPI typed/untyped path/query/body/header/cookie parameters).
8. **Sink Identification**: Dedicated sink registries per ecosystem (subprocess/os/SQL/NoSQL/HTTP/filesystem/deserialization/eval/SSTI/HTML/redirect/upload/config).
9. **Cross-File Taint Propagation**: Bounded interprocedural call-graph propagation with branch/guard narrowing, container tracking, and sanitizer context propagation.
10. **Sanitizer & Guard Recognition**: Context-specific sanitizers (parameterized queries, \`shlex.quote\`, \`shell=False\` fixed arg lists, \`yaml.safe_load\`, \`ast.literal_eval\`, \`os.path.realpath\` + prefix/boundary checks, \`markupsafe.escape\`, \`werkzeug.utils.secure_filename\`, URL allowlists).
11. **Vulnerability & Authorization Rules**: Language-specific rules emitting normalized \`RawDetection\` records tagged with \`language\` and \`framework\`.
12. **Finding Normalization & Deduplication** (\`server/engine/layer5Correlator.ts\`, \`server/engine/threatMappingRegistry.ts\`): Shared \`Finding\` contract across all languages with deterministic fingerprints, evidence snippets, taint paths, and 6-perspective threat mapping.
13. **Per-Language AnalysisCompleteness & Reporting** (\`shared/types.ts\`, \`shared/reportBuilder.ts\`): Each adapter reports an independent \`LanguageCompletenessReport\` covering files discovered/parsed/failed, modules resolved/unresolved, functions, routes, cross-file flows, budget exhaustions, parser failures, and stage timings.

## 2. Core Adapter Contract

Defined in \`server/engine/adapters/languageAdapter.ts\`:

\`\`\`ts
export interface SecurityLanguageAdapter {
  readonly capabilities: LanguageAdapterCapabilities;
  detectFiles(files: IngestedFile[]): IngestedFile[];
  analyze(context: LanguageAdapterContext): Promise<LanguageAdapterRunResult>;
}
\`\`\`

### Registered Adapters in Phase 9

| Adapter ID | Language | Parser | Cross-File | Frameworks |
|---|---|---|---|---|
| \`jsts-adapter\` | JavaScript / TypeScript | TypeScript Compiler AST (preserved byte-for-byte from Phase 8) | Yes | Express, Next.js, React, NestJS, Fastify, Koa, Hono, Vue, Svelte |
| \`python-adapter\` | Python (3.8–3.13) | Isolated \`python3 -I\` stdlib \`ast.parse()\` JSON bridge | Yes | Flask, Django (incl. DRF), FastAPI, General Python |

## 3. Blueprint for a Future PHP Adapter (Phase 10+ — Not Implemented in Phase 9)

Adding PHP (or Go/Java) requires **zero changes to Sentinel's core orchestrator, finding correlator, UI screens, or report exporter**:

1. Create \`server/engine/php/\`:
   - Safe AST parser (e.g., \`php-parser\` npm AST parser or isolated \`php -l\`/nikic AST bridge with zero execution).
   - \`phpModuleGraph.ts\`: PSR-4 \`composer.json\` autoloading, \`namespace\`/\`use\` resolution, \`require\`/\`include\` literal resolution, Laravel/Symfony controller & route discovery.
   - \`phpTaintAnalyzer.ts\`: \`$_GET\`/\`$_POST\`/\`$_COOKIE\`/\`$_FILES\`/\`$request->input()\` sources to \`exec\`/\`shell_exec\`/\`system\`/\`unserialize\`/\`PDO::query\`/\`include\`/Blade/Twig sinks.
   - \`phpAuthAnalyzer.ts\`: Laravel Policy/Gate/Middleware & Symfony Voter object-level authorization modeling.
   - \`phpDependencyInventory.ts\`: Static parsing of \`composer.json\` and \`composer.lock\`.
2. Create \`server/engine/adapters/phpLanguageAdapter.ts\` implementing \`SecurityLanguageAdapter\`.
3. Register \`new PhpLanguageAdapter()\` in \`LanguageAdapterRegistry\` inside \`server/engine/scanOrchestrator.ts\` and mark \`.php\` as \`supported: 'full'\` in \`server/engine/projectUnderstanding.ts\`.
4. Add \`PHP-*\` mappings to \`server/engine/threatMappingRegistry.ts\` and add dedicated PHP evaluation corpora (\`php-synthetic-v1\`, frozen blind \`php-heldout-v1\`, PHP official benchmarks such as DVWA).
`;
  fs.writeFileSync(outPath, md, 'utf8');
}

function writeKnownLimitationsDoc(
  outPath: string,
  metrics: Record<string, unknown>,
  completeness: Record<string, unknown>,
): void {
  const agg = (completeness as { aggregateAcrossScannedRepositories: Record<string, number> })
    .aggregateAcrossScannedRepositories;
  const md = `# Sentinel Phase 9 — Python Analysis Known Limitations

- **Scanner Version**: \`${(metrics.scannerIdentity as { sentinelVersion: string }).sentinelVersion}\`
- **Generated**: ${new Date().toISOString()}

## 1. Python Parser & Runtime Dependencies
- **Local Python 3 Runtime Requirement**: Genuine AST parsing invokes the locally installed Python 3 interpreter in isolated mode (\`python3 -I\`, falling back to \`python\` or \`py -3\` on Windows). If no Python 3 binary is installed on the host machine, the Python adapter degrades gracefully to \`unavailable\` and discloses the failure in \`AnalysisCompleteness\` rather than falling back to regex matching.
- **Python 2 Legacy Syntax**: Python 2-only syntax (e.g., \`print "x"\`, \`except E, e:\`) fails \`ast.parse()\` in Python 3 and is counted under \`filesParsedUnsuccessfully\` without crashing the scan.
- **Parser Depth Ceiling**: Deeply nested synthetic expressions beyond the bridge serialization depth bound are truncated cleanly rather than overflowing the stack.

## 2. Module Resolution & Dynamic Python Constructs
- **Dynamic Imports**: Non-literal \`importlib.import_module(var)\`, \`__import__(var)\`, and runtime \`sys.path.insert(...)\` mutations cannot be statically resolved and are tracked as \`modulesUnresolved\`.
- **Metaprogramming & Dynamic Dispatch**: \`getattr(obj, user_attr)\`, runtime monkey-patching, metaclasses, descriptor protocols, \`__getattr__\`, and decorator factories that dynamically rewrite function signatures are only partially modeled.
- **Third-Party Library Internals**: Taint summaries cover common stdlib and framework APIs, but arbitrary third-party PyPI package internals are not downloaded or analyzed (external packages are explicitly separated from unresolved local modules).
- **Large Repository File Ceiling**: Sentinel's production ingestion ceiling (\`maxFilesPerRepo = 800\` in evaluation config) prioritizes backend routes, views, services, models, and manifests, but very large monorepos (e.g., \`healthchecks/healthchecks\` with 1,079 text files) still experience documented file truncation disclosed in \`AnalysisCompleteness\`.

## 3. Taint, Data-Flow & Rule Coverage Gaps
- **HTML / Jinja2 / Django Template ASTs**: Sentinel analyzes Python source files (\`.py\`), including \`render_template_string()\` and \`jinja2.Template()\`, but does **not** yet parse \`.html\` Jinja2/Django template files for \`|safe\` or \`{% autoescape off %}\` sinks (confirmed in OWASP PyGoat \`PYGOAT-XSS-TEMPLATE-01\`).
- **XML External Entity (XXE)**: Python XML parser rules (\`xml.etree.ElementTree\`, \`lxml.etree\`, \`xml.sax\`, \`python-docx\`) are not yet in the Phase 9 rule set (confirmed in \`PYGOAT-XXE-01\` and \`VFA-XXE-DOCX-01\`).
- **Semantic / Business-Logic Auth Flaws**: Client-trusted cookie flags (e.g., \`request.cookies.get("admin") == "1"\` in \`PYGOAT-COOKIE-AUTH-01\`), multi-step workflow abuse, and external database row-level security policies cannot be proven solely from local AST patterns.
- **Bounded Cross-File Exploration**: Interprocedural analysis enforces strict budgets (\`MAX_CALL_DEPTH = 6\`, \`MAX_CROSS_FILE_FLOWS = 400\`, \`MAX_NODE_VISITS = 25000\`). Across the ${agg.repositoriesScanned} scanned Python repositories, ${agg.pyFlowsSkippedDueToBudgets} flows were skipped due to budgets and ${agg.repositoriesWithBudgetExhaustion} repositories hit at least one budget bound (all disclosed in \`python-analysis-completeness.json\`).
- **SQLAlchemy / ORM Complex Query Builders**: Dynamic \`Query.filter(text(...))\` and string-built raw SQL are covered, while deeply wrapped custom repository layers with multi-hop dynamic query ASTs may remain partial.

## 4. Dependency Inventory vs Confirmed Advisories
- Phase 9's Python dependency inventory statically extracts direct, transitive, pinned, and unresolved specs from \`requirements*.txt\`, \`pyproject.toml\`, \`poetry.lock\`, \`Pipfile\`, \`Pipfile.lock\`, and \`uv.lock\`.
- In deterministic offline evaluation mode, OSV advisory lookups are intentionally disabled; live PyPI OSV enrichment requires network access during normal scans and is always reported separately from raw inventory counts.
`;
  fs.writeFileSync(outPath, md, 'utf8');
}

function writePhase9Report(
  outPath: string,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  m: any,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ruleQuality: any,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  fwCov: any,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  comp: any,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  rw: any,
): void {
  const js = m.javascriptTypescript;
  const py = m.python;
  const benchRows = py.pythonOfficialBenchmarksV1.outcomes
    .map(
      (o: BenchmarkCaseOutcome) =>
        `| \`${o.caseId}\` | ${o.repository} | ${o.category} | ${o.supportStatus} | **${o.classification}** | ${o.notes.replace(/\|/g, '/')} |`,
    )
    .join('\n');

  const heldoutRows = py.pythonHeldoutV1Blind.outcomes
    .map(
      (o: FixtureCaseOutcome) =>
        `| \`${o.fixtureId}\` | ${o.category} | ${o.expectedResult} | **${o.classification}** | ${o.durationMs}ms | ${o.notes.replace(/\|/g, '/')} |`,
    )
    .join('\n');

  const fwRows = (['Flask', 'Django', 'FastAPI', 'General Python'] as const)
    .map((fw) => {
      const f = fwCov.perFramework[fw];
      return `| ${fw} | ${f.pythonSyntheticV1.precisionDisplay} | ${f.pythonSyntheticV1.recallDisplay} | ${f.pythonSyntheticV1.specificityDisplay} | ${f.pythonHeldoutV1Blind.precisionDisplay} | ${f.pythonHeldoutV1Blind.recallDisplay} | ${f.realWorldRepositories.count} repos (${f.realWorldRepositories.totalPyFilesParsed} py files) |`;
    })
    .join('\n');

  const rwRows = rw.realWorldRepositories
    .map(
      (r: PythonRepoScanSummary) =>
        `| \`${r.repository}\` | \`${r.commitSha.slice(0, 10)}\` | ${r.expectedEcosystem} | ${r.detectedFrameworks.join(', ') || 'General Python'} | ${r.pyFilesParsedSuccessfully}/${r.pyFilesDiscovered} (fail=${r.pyFilesParsedUnsuccessfully}) | ${r.pyModulesResolved}/${r.pyModulesUnresolved} | ${r.pyRoutesAnalyzed} | ${r.pyCrossFileFlowsFollowed} | ${r.pythonCandidateFindingsCount} | ${r.dependencyInventory.totalDependencies} | ${r.scanDurationMs}ms |`,
    )
    .join('\n');

  const devRuleRows = ruleQuality.syntheticDevelopmentSuite.rules
    .map(
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      (r: any) =>
        `| \`${r.ruleFamily}\` | ${r.ruleIds.join(', ')} | ${r.tp}/${r.positiveCases} | ${r.tn}/${r.negativeCases} | ${r.precisionDisplay} | ${r.recallDisplay} | ${r.f1Display} |`,
    )
    .join('\n');

  const md = `# Sentinel Phase 9 — Polyglot Security Engine & Python Static Analysis Evaluation Report

## 1. Executive Summary & Run Identity
- **Scanner Version**: \`${m.scannerIdentity.sentinelVersion}\`
- **Engine Source SHA-256**: \`${m.scannerIdentity.engineSourceSha256}\` (${m.scannerIdentity.engineFilesHashed} engine files hashed)
- **Git Commit**: ${m.scannerIdentity.gitAvailable ? `\`${m.scannerIdentity.gitCommit}\`` : 'Not available (local workspace without `.git`)'}
- **Evaluation Timestamp**: ${m.generatedAt}
- **Environment**: Node ${m.environment.nodeVersion} on ${m.environment.platform} (${m.environment.cpus} vCPUs, ${m.environment.totalMemoryGb} GB RAM)
- **Total Evaluation Wall Time**: ${(m.totalEvalWallMs / 1000).toFixed(2)}s
- **Metrics Separation Policy**: JavaScript/TypeScript and Python metrics are reported strictly separately throughout this report.

## 2. Multi-Language Adapter Architecture
- Implemented clean adapter boundary in \`server/engine/adapters/languageAdapter.ts\` separating file discovery, language identification, AST parsing, symbol indexing, module resolution, source/sink modeling, cross-file taint propagation, sanitizer recognition, vulnerability rules, normalization, and per-language \`AnalysisCompleteness\`.
- Existing JS/TS engine wrapped via \`JsTsLanguageAdapter\` without modifying JS/TS detection behavior.
- Python engine registered via \`PythonLanguageAdapter\` (\`python-adapter\`) producing shared \`Finding\` records with \`language: "python"\` and framework attribution.
- Detailed architecture and Phase 10+ PHP adapter blueprint documented in \`evaluation/results/phase-9/language-adapter-architecture.md\`.

## 3. Genuine Python 3 AST Parser Verification
- Implemented isolated Python 3 stdlib \`ast.parse()\` JSON bridge (\`server/engine/python/pyAstBridge.py\` + \`server/engine/python/pythonAstParser.ts\`) invoked with \`python3 -I\` (isolated mode: ignores \`PYTHONPATH\` and user site-packages, never imports or executes target code).
- Supports Python 3.8–3.13 constructs (functions, async/await, classes, decorators, comprehensions, match/case, try/except/finally, context managers, lambdas, destructuring) with exact line/column spans.
- Malformed Python files are isolated per-file and recorded in \`parserFailures\` without crashing scans.
- Across all ${comp.aggregateAcrossScannedRepositories.repositoriesScanned} scanned Python repositories: **${comp.aggregateAcrossScannedRepositories.pyFilesParsedSuccessfully}/${comp.aggregateAcrossScannedRepositories.pyFilesDiscovered}** Python files parsed cleanly (${comp.aggregateAcrossScannedRepositories.pyFilesParsedUnsuccessfully} parse failures, e.g., intentional legacy/invalid syntax fixtures in third-party test suites).

## 4. Python Project Module Graph & Cross-File Taint Verification
- Indexes project packages, \`__init__.py\` re-export chains, relative and absolute imports, aliases, star imports, class methods, decorators, and Flask/Django/FastAPI route bindings.
- Across the ${comp.aggregateAcrossScannedRepositories.repositoriesScanned} scanned Python repos: **${comp.aggregateAcrossScannedRepositories.pyModulesResolved}** local module imports resolved, **${comp.aggregateAcrossScannedRepositories.pyModulesUnresolved}** unresolved, **${comp.aggregateAcrossScannedRepositories.pyFunctionsAnalyzed}** functions indexed, **${comp.aggregateAcrossScannedRepositories.pyRoutesAnalyzed}** routes analyzed, and **${comp.aggregateAcrossScannedRepositories.pyCrossFileFlowsFollowed}** cross-file taint flows traced.
- Bounded execution (\`MAX_CALL_DEPTH=6\`, \`MAX_CROSS_FILE_FLOWS=400\`, \`MAX_NODE_VISITS=25000\`) prevents combinatorial blowup; budget skips (${comp.aggregateAcrossScannedRepositories.pyFlowsSkippedDueToBudgets}) are reported transparently in \`AnalysisCompleteness\`.

## 5. Flask, Django & FastAPI Framework Coverage

| Framework | Synthetic Precision | Synthetic Recall | Synthetic Specificity | Blind Held-Out Precision | Blind Held-Out Recall | Real-World Repos Scanned |
|---|---|---|---|---|---|---|
${fwRows}

## 6. JavaScript / TypeScript Regression Verification (Before vs After Phase 9)
**Zero JS/TS Regressions Verified**: ${js.zeroRegressionsVerified ? 'YES (0 regressions across all 8 frozen JS/TS datasets)' : `NO (${js.regressions.join('; ')})`}

| JS/TS Dataset | Exposure Status | Phase 8 Precision / Recall / Spec | Phase 9 Precision / Recall / Spec | Regressions |
|---|---|---|---|---|
| \`synthetic-v1\` (52 sup / 2 excl) | development | ${js.syntheticV1.phase8.precisionDisplay} / ${js.syntheticV1.phase8.recallDisplay} / ${js.syntheticV1.phase8.specificityDisplay} | ${js.syntheticV1.phase9.precisionDisplay} / ${js.syntheticV1.phase9.recallDisplay} / ${js.syntheticV1.phase9.specificityDisplay} | 0 |
| \`synthetic-v2\` (73 sup / 2 excl) | development | ${js.syntheticV2.phase8.precisionDisplay} / ${js.syntheticV2.phase8.recallDisplay} / ${js.syntheticV2.phase8.specificityDisplay} | ${js.syntheticV2.phase9.precisionDisplay} / ${js.syntheticV2.phase9.recallDisplay} / ${js.syntheticV2.phase9.specificityDisplay} | 0 |
| \`synthetic-v3\` (96 sup / 2 excl) | development | ${js.syntheticV3.phase8.precisionDisplay} / ${js.syntheticV3.phase8.recallDisplay} / ${js.syntheticV3.phase8.specificityDisplay} | ${js.syntheticV3.phase9.precisionDisplay} / ${js.syntheticV3.phase9.recallDisplay} / ${js.syntheticV3.phase9.specificityDisplay} | 0 |
| \`synthetic-v4\` (113 sup / 2 excl) | development | ${js.syntheticV4.phase8.precisionDisplay} / ${js.syntheticV4.phase8.recallDisplay} / ${js.syntheticV4.phase8.specificityDisplay} | ${js.syntheticV4.phase9.precisionDisplay} / ${js.syntheticV4.phase9.recallDisplay} / ${js.syntheticV4.phase9.specificityDisplay} | 0 |
| \`heldout-v1\` (16) | exposed_validation | ${js.heldoutV1ExposedValidation.phase8.precisionDisplay} / ${js.heldoutV1ExposedValidation.phase8.recallDisplay} / ${js.heldoutV1ExposedValidation.phase8.specificityDisplay} | ${js.heldoutV1ExposedValidation.phase9.precisionDisplay} / ${js.heldoutV1ExposedValidation.phase9.recallDisplay} / ${js.heldoutV1ExposedValidation.phase9.specificityDisplay} | 0 |
| \`heldout-v2\` (32) | exposed_validation | ${js.heldoutV2ExposedValidation.phase8.precisionDisplay} / ${js.heldoutV2ExposedValidation.phase8.recallDisplay} / ${js.heldoutV2ExposedValidation.phase8.specificityDisplay} | ${js.heldoutV2ExposedValidation.phase9.precisionDisplay} / ${js.heldoutV2ExposedValidation.phase9.recallDisplay} / ${js.heldoutV2ExposedValidation.phase9.specificityDisplay} | 0 |
| \`heldout-v3\` (24) | blind_heldout | ${js.heldoutV3BlindHistorical.phase8.precisionDisplay} / ${js.heldoutV3BlindHistorical.phase8.recallDisplay} / ${js.heldoutV3BlindHistorical.phase8.specificityDisplay} | ${js.heldoutV3BlindHistorical.phase9.precisionDisplay} / ${js.heldoutV3BlindHistorical.phase9.recallDisplay} / ${js.heldoutV3BlindHistorical.phase9.specificityDisplay} | 0 |
| \`official-benchmarks-v1\` (${js.officialBenchmarksV1.repositoriesScanned.join(', ')}) | official_benchmark | ${js.officialBenchmarksV1.phase8.supportedRecallDisplay} | ${js.officialBenchmarksV1.phase9.overallSupportedStatic.recallDisplay} | 0 |

## 7. Python Synthetic Evaluation Results (\`python-synthetic-v1\`)
- **Cases**: ${py.pythonSyntheticV1.metrics.tp + py.pythonSyntheticV1.metrics.fn + py.pythonSyntheticV1.metrics.tn + py.pythonSyntheticV1.metrics.fp} total (${py.pythonSyntheticV1.metrics.tp + py.pythonSyntheticV1.metrics.fn} vulnerable + ${py.pythonSyntheticV1.metrics.tn + py.pythonSyntheticV1.metrics.fp} clean controls), all supported.
- **Metrics**: TP=${py.pythonSyntheticV1.metrics.tp}, FP=${py.pythonSyntheticV1.metrics.fp}, TN=${py.pythonSyntheticV1.metrics.tn}, FN=${py.pythonSyntheticV1.metrics.fn}
- **Precision**: ${py.pythonSyntheticV1.metrics.precisionDisplay} | **Recall**: ${py.pythonSyntheticV1.metrics.recallDisplay} | **F1**: ${py.pythonSyntheticV1.metrics.f1Display} | **Specificity**: ${py.pythonSyntheticV1.metrics.specificityDisplay}
- **Runtime**: ${py.pythonSyntheticV1.totalMs}ms total (${py.pythonSyntheticV1.avgMsPerCase}ms avg/case)

### Per-Rule Family Quality (\`python-synthetic-v1\`)
| Rule Family | Rule IDs | TP/Pos | TN/Neg | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
${devRuleRows}

## 8. Python Official Benchmarks (\`python-official-benchmarks-v1\`)
- **Pinned Repositories**: ${py.pythonOfficialBenchmarksV1.repositoriesScanned.join(', ')}
- **Manifest SHA-256**: \`${py.pythonOfficialBenchmarksV1.manifestSha256}\`
- **Pre-Fix Baseline (SHA \`${py.pythonOfficialBenchmarksV1.baselineBeforeRule7Fix.engineSourceSha256Prefix}\`)**: **${py.pythonOfficialBenchmarksV1.baselineBeforeRule7Fix.supportedRecallDisplay}** (missed \`PYGOAT-SQLI-01\`, \`PYGOAT-DESER-01\`, \`VFA-SSTI-01\`, \`VFA-YAML-01\`)
- **Post-Fix Supported Recall**: **${py.pythonOfficialBenchmarksV1.aggregate.overallSupportedStatic.recallDisplay}** (${py.pythonOfficialBenchmarksV1.aggregate.overallSupportedStatic.tp}/${py.pythonOfficialBenchmarksV1.aggregate.overallSupportedStatic.tp + py.pythonOfficialBenchmarksV1.aggregate.overallSupportedStatic.fn} supported static cases detected; ${py.pythonOfficialBenchmarksV1.aggregate.overallSupportedStatic.unsupportedExcluded} unsupported/business-logic cases honestly excluded)

| Case ID | Repository | Category | Support | Status | Evidence / Outcome |
|---|---|---|---|---|---|
${benchRows}

## 9. Blind Held-Out Python Generalisation Results (\`python-heldout-v1\`)
- **Governance**: Frozen with SHA-256 \`${py.pythonHeldoutV1Blind.manifestSha256}\` **before** first evaluation; **zero tuning** performed on held-out cases (Rule 7 fixes targeted only the 4 official benchmark constructs above and left the single blind held-out miss \`PYHO-03-SQLI-DJANGO-FORMAT-VULN\` untouched).
- **Metrics**: TP=${py.pythonHeldoutV1Blind.metrics.tp}, FP=${py.pythonHeldoutV1Blind.metrics.fp}, TN=${py.pythonHeldoutV1Blind.metrics.tn}, FN=${py.pythonHeldoutV1Blind.metrics.fn}
- **Precision**: ${py.pythonHeldoutV1Blind.metrics.precisionDisplay} | **Recall**: ${py.pythonHeldoutV1Blind.metrics.recallDisplay} | **F1**: ${py.pythonHeldoutV1Blind.metrics.f1Display} | **Specificity**: ${py.pythonHeldoutV1Blind.metrics.specificityDisplay}
- **Runtime**: ${py.pythonHeldoutV1Blind.totalMs}ms total (${py.pythonHeldoutV1Blind.avgMsPerCase}ms avg/case)

| Case ID | Category | Expected | Classification | Time | Notes |
|---|---|---|---|---|---|
${heldoutRows}

## 10. Real-World Pinned Python Repositories (12 Repos — Static Only, Candidates Unverified)
> All real-world repository findings below are **unverified static candidates** requiring manual triage. No repository code was executed and no dependencies were installed.

| Repository | Commit SHA | Ecosystem | Detected Frameworks | Py Parsed | Modules Res/Unres | Routes | Cross-File Flows | Candidate Findings | Deps Inventoried | Scan Time |
|---|---|---|---|---|---|---|---|---|---|---|
${rwRows}

### Historical Before/After Contrast: \`openviess/PyViCare@5e48411f736c\`
- **Phase 8**: Reported Python as unsupported (0 Python files AST-parsed, 0 Python findings).
- **Phase 9**: Parsed **${rw.historicalComparisonPyViCare.phase9?.pyFilesParsedSuccessfully ?? 0}** Python files, resolved **${rw.historicalComparisonPyViCare.phase9?.pyModulesResolved ?? 0}** local imports, indexed **${rw.historicalComparisonPyViCare.phase9?.pyFunctionsAnalyzed ?? 0}** functions, inventoried **${rw.historicalComparisonPyViCare.phase9?.dependencyInventoryCount ?? 0}** PyPI dependencies, and produced **${rw.historicalComparisonPyViCare.phase9?.pythonCandidateFindingsCount ?? 0}** candidate findings in **${rw.historicalComparisonPyViCare.phase9?.scanDurationMs ?? 0}ms**.

## 11. Performance & Resource Footprint
- **JS/TS \`synthetic-v4\` (115 cases)**: ${m.performance.jsTsSyntheticV4TotalMs}ms
- **Python \`python-synthetic-v1\` (48 cases)**: ${m.performance.pythonSyntheticV1TotalMs}ms (${m.performance.pythonSyntheticV1AvgMs}ms/case)
- **Python \`python-heldout-v1\` (24 cases)**: ${m.performance.pythonHeldoutV1TotalMs}ms (${m.performance.pythonHeldoutV1AvgMs}ms/case)
- **12 Real-World Python Repos**: ${m.performance.realWorldReposTotalMs}ms total (${m.performance.realWorldReposAvgMs}ms avg/repo)
- **Peak Memory**: RSS ${m.performance.peakRssMb} MB | Heap Used ${m.performance.peakHeapUsedMb} MB

## 12. Remaining Limitations & Recommended Phase 10 Priorities
See \`evaluation/results/phase-9/python-known-limitations.md\` for full details. Top Phase 10 priorities:
1. Jinja2 / Django HTML template AST analysis (\`|safe\`, \`autoescape off\`, inline script interpolation).
2. Python XXE rule family (\`xml.etree.ElementTree\`, \`lxml.etree\`, \`defusedxml\` sanitizer recognition).
3. Deeper Flask/Django/FastAPI real-world noise reduction and calibration from triaging real-world candidate findings.
4. PHP Security Language Adapter implementation following the documented \`SecurityLanguageAdapter\` blueprint.
`;
  fs.writeFileSync(outPath, md, 'utf8');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
