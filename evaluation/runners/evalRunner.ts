import fs from 'fs';
import path from 'path';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import type { Severity } from '../../shared/types';
import {
  checkDynamicIsolationCapability,
  detectExternalTools,
  runAvailableExternalToolsOnSnapshot,
} from '../adapters/externalToolAdapters';
import { BENCHMARK_CATALOG, findBenchmarkSpec } from '../config/benchmarkCatalog';
import {
  DEFAULT_EVAL_CONFIG,
  getProfileSettings,
  type EvalLabConfig,
} from '../config/evalConfig';
import { getFixturesByCategory } from '../fixtures/syntheticCorpus';
import {
  computeScannerIdentity,
  ensureVersionedDatasetManifests,
  getHeldoutV1Fixtures,
  getSyntheticV1Fixtures,
} from '../datasets/datasetRegistry';
import { getGroundTruthForRepository } from '../ground-truth/benchmarkGroundTruth';
import {
  acquireRepositoryAtCommit,
  discoverAndAcquireRandomRepositories,
  loadManifest,
  loadSnapshotAsIngestionResult,
} from '../repositories/acquisitionEngine';
import type {
  AcquiredRepositoryRecord,
  BenchmarkCaseOutcome,
  EvalProfile,
  EvaluationRunReport,
  ExternalToolAvailability,
  FixtureCaseOutcome,
  RepositoryScanEvaluation,
} from '../types';
import {
  aggregateBenchmarkMetrics,
  aggregateSyntheticMetrics,
  buildCategoryCoverage,
  buildPrioritizedWeaknesses,
  evaluateBenchmarkGroundTruth,
  evaluateSyntheticFixtureOutcome,
} from './metricsEngine';
import { writeEvaluationReportBundle } from './reportGenerator';
import { discoverRepositorySecurityTests } from './securityTestDiscovery';

export interface RunEvaluationOptions {
  profile: EvalProfile;
  label?: string;
  seed?: number;
  repository?: string; // owner/repo for targeted mode
  category?: string; // filter synthetic fixtures by category
  enableLiveOsv?: boolean;
  config?: EvalLabConfig;
  abortSignal?: AbortSignal;
}

function makeRunId(label: string): string {
  const now = new Date();
  const stamp = now
    .toISOString()
    .replace(/[-:]/g, '')
    .replace('T', '-')
    .slice(0, 15);
  const slug = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return `${stamp}-${slug || 'eval'}`;
}

function emptySeverityTotals(): Record<Severity, number> {
  return { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
}

async function scanAcquiredRepository(
  rec: AcquiredRepositoryRecord,
  toolAvailability: ExternalToolAvailability[],
  config: EvalLabConfig,
  enableLiveOsv: boolean,
  log: (msg: string) => void,
): Promise<RepositoryScanEvaluation> {
  const gtCases = rec.dataset === 'benchmark' ? getGroundTruthForRepository(rec.fullName) : [];
  const groundTruthStatus =
    rec.dataset === 'benchmark' && gtCases.length > 0
      ? 'verified_benchmark'
      : 'unverified_discovery_candidates';

  if (rec.status !== 'acquired' || !rec.snapshotDir || !fs.existsSync(rec.snapshotDir)) {
    return {
      repository: rec.fullName,
      url: rec.url,
      dataset: rec.dataset,
      commitSha: rec.commitSha,
      language: rec.language,
      sizeKb: rec.sizeKb,
      stars: rec.stars,
      status: rec.status === 'skipped' ? 'skipped' : 'failed',
      error: rec.error || 'Repository snapshot not available on disk.',
      ingestionDurationMs: 0,
      scanDurationMs: 0,
      memoryDeltaBytes: 0,
      filesDiscovered: 0,
      filesAnalyzed: 0,
      filesSkipped: 0,
      skippedReasons: rec.skippedReasons,
      rulesExecutedSummary: [],
      uniqueFindingsCount: 0,
      findingsWithUsableEvidence: 0,
      findingsWithActionableRemediation: 0,
      severityTotals: emptySeverityTotals(),
      findings: [],
      benchmarkOutcomes:
        gtCases.length > 0 ? evaluateBenchmarkGroundTruth(gtCases, []) : undefined,
      groundTruthStatus,
    };
  }

  const memBefore = process.memoryUsage().heapUsed;
  const tIngestStart = Date.now();
  const ingestion = loadSnapshotAsIngestionResult(rec, config);
  const ingestionDurationMs = Math.max(1, Date.now() - tIngestStart);

  log(
    `[scan] Running Sentinel production pipeline on ${rec.fullName}@${rec.commitSha.slice(0, 10)} (${ingestion.files.length} analyzable files, ${ingestion.skippedFiles} skipped)`,
  );

  // Discover security tests statically (never executes downloaded repo code)
  const securityTestInventory = discoverRepositorySecurityTests(
    rec.snapshotDir,
    rec.fullName,
    rec.commitSha,
  );

  const tScanStart = Date.now();
  try {
    const scanResult = await Promise.race([
      runScanPipeline(ingestion, 'fullstack', {
        fastMode: true,
        osvOptions: enableLiveOsv
          ? { allowOfflineFallback: true }
          : {
              fetchImpl: async () => {
                throw new Error('offline-eval-mode');
              },
              allowOfflineFallback: true,
              retryDelayMs: 0,
            },
      }),
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error(`Scan timed out after ${config.perRepoScanTimeoutMs}ms`)),
          config.perRepoScanTimeoutMs,
        ),
      ),
    ]);

    const scanDurationMs = Math.max(1, Date.now() - tScanStart);
    const memAfter = process.memoryUsage().heapUsed;

    const externalToolResults = await runAvailableExternalToolsOnSnapshot(
      toolAvailability,
      rec.snapshotDir,
      rec.fullName,
    );

    const benchmarkOutcomes =
      gtCases.length > 0 ? evaluateBenchmarkGroundTruth(gtCases, scanResult.findings) : undefined;

    const findingsWithUsableEvidence = scanResult.findings.filter(
      (f) => f.primaryFile && f.primaryLine > 0 && f.evidence.length > 0 && f.evidence[0].snippet.trim().length > 0,
    ).length;

    const findingsWithActionableRemediation = scanResult.findings.filter(
      (f) => f.recommendedRemediation && f.recommendedRemediation.trim().length >= 20,
    ).length;

    log(
      `[scan] Completed ${rec.fullName}: ${scanResult.findings.length} unique finding(s) in ${scanDurationMs}ms (security test artifacts: ${securityTestInventory.totalArtifacts})`,
    );

    return {
      repository: rec.fullName,
      url: rec.url,
      dataset: rec.dataset,
      commitSha: rec.commitSha,
      language: rec.language,
      sizeKb: rec.sizeKb,
      stars: rec.stars,
      status: scanResult.status === 'failed' ? 'failed' : scanResult.status === 'partial' ? 'partial' : 'completed',
      ingestionDurationMs,
      scanDurationMs,
      memoryDeltaBytes: Math.max(0, memAfter - memBefore),
      filesDiscovered: ingestion.totalFilesSeen,
      filesAnalyzed: ingestion.files.length,
      filesSkipped: ingestion.skippedFiles,
      skippedReasons: ingestion.skippedReasons,
      rulesExecutedSummary: scanResult.engines.map(
        (e) => `${e.id}:${e.status}(files=${e.filesAnalyzed},raw=${e.findingsProduced})`,
      ),
      uniqueFindingsCount: scanResult.findings.length,
      findingsWithUsableEvidence,
      findingsWithActionableRemediation,
      severityTotals: scanResult.severityTotals,
      findings: scanResult.findings,
      scanMeta: {
        languages: scanResult.project.languages,
        frameworks: scanResult.project.frameworks,
        engines: scanResult.engines,
        limitations: scanResult.limitations,
        coverage: scanResult.coverage,
      },
      securityTestInventory,
      benchmarkOutcomes,
      externalToolResults,
      groundTruthStatus,
    };
  } catch (err) {
    const scanDurationMs = Math.max(1, Date.now() - tScanStart);
    const msg = err instanceof Error ? err.message : String(err);
    log(`[scan] FAILED ${rec.fullName}: ${msg}`);
    return {
      repository: rec.fullName,
      url: rec.url,
      dataset: rec.dataset,
      commitSha: rec.commitSha,
      language: rec.language,
      sizeKb: rec.sizeKb,
      stars: rec.stars,
      status: 'failed',
      error: msg,
      ingestionDurationMs,
      scanDurationMs,
      memoryDeltaBytes: 0,
      filesDiscovered: ingestion.totalFilesSeen,
      filesAnalyzed: ingestion.files.length,
      filesSkipped: ingestion.skippedFiles,
      skippedReasons: ingestion.skippedReasons,
      rulesExecutedSummary: [],
      uniqueFindingsCount: 0,
      findingsWithUsableEvidence: 0,
      findingsWithActionableRemediation: 0,
      severityTotals: emptySeverityTotals(),
      findings: [],
      securityTestInventory,
      benchmarkOutcomes:
        gtCases.length > 0 ? evaluateBenchmarkGroundTruth(gtCases, []) : undefined,
      groundTruthStatus,
    };
  }
}

export async function runEvaluationLab(
  options: RunEvaluationOptions,
): Promise<{ report: EvaluationRunReport; outputDir: string; writtenFiles: string[] }> {
  const config = options.config ?? DEFAULT_EVAL_CONFIG;
  const seed = options.seed ?? config.defaultRandomSeed;
  const enableLiveOsv = options.enableLiveOsv ?? config.enableLiveOsvInEval;
  const startedAt = new Date().toISOString();
  const runStartMs = Date.now();
  const label =
    options.label ||
    (options.repository
      ? `repo-${options.repository.replace('/', '-')}`
      : options.category
        ? `category-${options.category}`
        : options.profile);
  const runId = makeRunId(label);
  const outputDir = path.join(config.resultsDir, runId);
  const executionLogs: string[] = [];

  const log = (msg: string) => {
    const line = `[${new Date().toISOString()}] ${msg}`;
    executionLogs.push(line);
    console.log(line);
  };

  log(`Starting Sentinel Security Evaluation Lab (runId=${runId}, profile=${options.profile}, seed=${seed})`);

  // 1. Detect independent security tools & dynamic isolation capability
  const toolAvailability = await detectExternalTools();
  const dynamicStatus = await checkDynamicIsolationCapability();
  const availableToolNames = toolAvailability.filter((t) => t.available).map((t) => t.name);
  log(
    `External tools detected: ${availableToolNames.length > 0 ? availableToolNames.join(', ') : 'none (Sentinel-only static baseline)'}`,
  );

  // 2. Run controlled synthetic fixture corpus
  const settings = getProfileSettings(options.profile, config);
  const fixtureOutcomes: FixtureCaseOutcome[] = [];

  const { manifests } = ensureVersionedDatasetManifests();
  const scannerIdentity = computeScannerIdentity();

  const runFixtureBatch = async (
    fixturesList: ReturnType<typeof getFixturesByCategory>,
  ): Promise<FixtureCaseOutcome[]> => {
    const out: FixtureCaseOutcome[] = [];
    for (const fixture of fixturesList) {
      if (options.abortSignal?.aborted) {
        log('Cancellation requested; preserving completed fixture outcomes.');
        break;
      }
      const t0 = Date.now();
      const fixtureFiles = fixture.files.map((f) => ({
        path: f.path.replace(/\\/g, '/').replace(/^\/+/, ''),
        content: f.content,
        size: Buffer.byteLength(f.content, 'utf8'),
      }));
      const ingestion = {
        projectName: fixture.id,
        sourceType: 'fixture' as const,
        sourceLabel: `synthetic:${fixture.id}`,
        files: fixtureFiles,
        totalFilesSeen: fixtureFiles.length,
        skippedFiles: 0,
        skippedReasons: [],
        totalBytes: fixtureFiles.reduce((sum, f) => sum + f.size, 0),
      };
      const result = await runScanPipeline(ingestion, fixture.scanMode || 'fullstack', {
        fastMode: true,
        osvOptions: {
          fetchImpl: async () => {
            throw new Error('offline-eval-mode');
          },
          allowOfflineFallback: true,
          retryDelayMs: 0,
        },
      });
      out.push(evaluateSyntheticFixtureOutcome(fixture, result.findings, Date.now() - t0));
    }
    return out;
  };

  let heldoutOutcomes: FixtureCaseOutcome[] = [];

  const shouldRunFixtures =
    !options.repository && (settings.runSyntheticFixtures || Boolean(options.category));
  if (shouldRunFixtures) {
    const fixtures = getFixturesByCategory(options.category);
    log(`Evaluating ${fixtures.length} controlled synthetic fixtures (synthetic-v2)...`);
    fixtureOutcomes.push(...(await runFixtureBatch(fixtures)));
    const synthSummary = aggregateSyntheticMetrics(fixtureOutcomes).overallSupported;
    log(
      `Synthetic-v2 complete: TP=${synthSummary.tp}, FP=${synthSummary.fp}, TN=${synthSummary.tn}, FN=${synthSummary.fn}, Unsupported=${synthSummary.unsupportedExcluded} | Precision=${synthSummary.precisionDisplay}, Recall=${synthSummary.recallDisplay}, F1=${synthSummary.f1Display}`,
    );

    if (!options.category) {
      const heldoutFixtures = getHeldoutV1Fixtures();
      log(`Evaluating ${heldoutFixtures.length} independent held-out fixtures (heldout-v1)...`);
      heldoutOutcomes = await runFixtureBatch(heldoutFixtures);
      const hoSummary = aggregateSyntheticMetrics(heldoutOutcomes).overallSupported;
      log(
        `Heldout-v1 complete: TP=${hoSummary.tp}, FP=${hoSummary.fp}, TN=${hoSummary.tn}, FN=${hoSummary.fn} | Precision=${hoSummary.precisionDisplay}, Recall=${hoSummary.recallDisplay}, F1=${hoSummary.f1Display}`,
      );
    }
  }

  // 3. Acquire & scan target / benchmark / random repositories
  const targetRecords: AcquiredRepositoryRecord[] = [];
  const manifestBefore = loadManifest(config.manifestPath);

  if (options.repository) {
    const [owner, repo] = options.repository.split('/');
    if (!owner || !repo) {
      throw new Error(`Invalid repository specifier "${options.repository}". Use <owner>/<repo>.`);
    }
    const benchSpec = findBenchmarkSpec(options.repository);
    const existing = manifestBefore.repositories.find(
      (r) => r.fullName.toLowerCase() === options.repository!.toLowerCase() && r.status === 'acquired',
    );
    const rec = await acquireRepositoryAtCommit({
      owner,
      repo,
      dataset: benchSpec ? 'benchmark' : 'targeted',
      pinnedCommitSha: existing?.commitSha,
      maxArchiveBytes: benchSpec?.maxArchiveBytesOverride,
      config,
      log,
    });
    targetRecords.push(rec);
  } else if (!options.category) {
    // Benchmarks
    if (settings.runBenchmarks) {
      const selectedBenchmarks = BENCHMARK_CATALOG.filter((b) =>
        settings.includeAllBenchmarks ? b.downloadInFullProfile : b.downloadInQuickProfile,
      );
      for (const b of selectedBenchmarks) {
        if (options.abortSignal?.aborted) break;
        const fullName = `${b.owner}/${b.repo}`;
        // For regression runs (or resume), pin to previously recorded commit SHA if present
        const existing = manifestBefore.repositories.find(
          (r) => r.fullName.toLowerCase() === fullName.toLowerCase() && r.status === 'acquired',
        );
        const rec = await acquireRepositoryAtCommit({
          owner: b.owner,
          repo: b.repo,
          dataset: 'benchmark',
          pinnedCommitSha: existing?.commitSha,
          maxArchiveBytes: b.maxArchiveBytesOverride,
          config,
          log,
        });
        targetRecords.push(rec);
      }
    }

    // Random real-world repositories (reproducible seed)
    if (settings.runRandomSample && !options.abortSignal?.aborted) {
      const excludeNames = new Set(targetRecords.map((r) => r.fullName.toLowerCase()));
      for (const b of BENCHMARK_CATALOG) {
        excludeNames.add(`${b.owner}/${b.repo}`.toLowerCase());
      }
      const randomRecs = await discoverAndAcquireRandomRepositories({
        seed,
        targetCount: settings.randomSampleCount,
        excludeFullNames: excludeNames,
        config,
        log,
      });
      targetRecords.push(...randomRecs);
    }
  }

  // Scan acquired repositories with bounded concurrency & incremental checkpointing
  const repoEvaluations: RepositoryScanEvaluation[] = [];
  const queue = [...targetRecords];
  let peakRssBytes = process.memoryUsage().rss;

  const workers = Array.from(
    { length: Math.min(config.maxConcurrentScans, Math.max(1, queue.length)) },
    async () => {
      while (queue.length > 0 && !options.abortSignal?.aborted) {
        const rec = queue.shift();
        if (!rec) break;
        const ev = await scanAcquiredRepository(
          rec,
          toolAvailability,
          config,
          enableLiveOsv,
          log,
        );
        repoEvaluations.push(ev);
        peakRssBytes = Math.max(peakRssBytes, process.memoryUsage().rss);
      }
    },
  );
  await Promise.all(workers);

  // Preserve deterministic order matching targetRecords
  const orderMap = new Map(targetRecords.map((r, i) => [r.fullName.toLowerCase(), i]));
  repoEvaluations.sort(
    (a, b) =>
      (orderMap.get(a.repository.toLowerCase()) ?? 999) -
      (orderMap.get(b.repository.toLowerCase()) ?? 999),
  );

  // 4. Aggregate metrics & technology coverage
  const syntheticAgg = aggregateSyntheticMetrics(fixtureOutcomes);
  const allBenchmarkOutcomes: BenchmarkCaseOutcome[] = [];
  for (const r of repoEvaluations) {
    if (r.benchmarkOutcomes) allBenchmarkOutcomes.push(...r.benchmarkOutcomes);
  }
  const benchmarkAgg = aggregateBenchmarkMetrics(allBenchmarkOutcomes);
  const coverageByCategory = buildCategoryCoverage(
    fixtureOutcomes,
    allBenchmarkOutcomes,
    repoEvaluations,
  );

  const coverageByTechnology: EvaluationRunReport['coverageByTechnology'] = {};
  for (const r of repoEvaluations) {
    const lang = r.language || 'Unknown';
    if (!coverageByTechnology[lang]) {
      const isSupported = /^(JavaScript|TypeScript)$/i.test(lang);
      coverageByTechnology[lang] = {
        repositoriesScanned: 0,
        filesAnalyzed: 0,
        findingsProduced: 0,
        sentinelSupport: isSupported ? 'Primary (AST + Taint + Config/Deps)' : 'Unsupported AST (Config/Secrets/Deps only)',
      };
    }
    coverageByTechnology[lang].repositoriesScanned++;
    coverageByTechnology[lang].filesAnalyzed += r.filesAnalyzed;
    coverageByTechnology[lang].findingsProduced += r.uniqueFindingsCount;
  }

  const limitations: string[] = [
    'Sentinel V1 static AST and inter-procedural taint analysis supports JavaScript/TypeScript/Node.js/React/Express only; Python, Java, PHP, Go, and template languages (Swig/Pug/Angular HTML) are unsupported or partial.',
    `External security tools unavailable in this environment: ${toolAvailability.filter((t) => !t.available).map((t) => t.name).join(', ') || 'None'}.`,
    dynamicStatus.reason,
    enableLiveOsv
      ? 'Live OSV.dev queries were enabled for dependency intelligence.'
      : 'Evaluation ran with deterministic offline advisory matching (enableLiveOsv=false) to guarantee repeatable offline results without flaky external API variance; pass --live-osv to query live OSV.dev.',
  ];
  for (const r of repoEvaluations) {
    if (r.status === 'failed' || r.status === 'skipped') {
      limitations.push(`Repository ${r.repository} (${r.status}): ${r.error}`);
    } else if (r.skippedReasons.some((s) => s.includes('analyzable files limit'))) {
      limitations.push(
        `Repository ${r.repository} hit Sentinel's ${config.maxFilesPerRepo} analyzable-files safety ceiling (${r.filesDiscovered} total files seen).`,
      );
    }
  }

  const prioritizedWeaknesses = buildPrioritizedWeaknesses(
    fixtureOutcomes,
    allBenchmarkOutcomes,
    repoEvaluations,
  );

  const v1Ids = new Set(getSyntheticV1Fixtures().map((f) => f.id));
  const frozenV1Outcomes = fixtureOutcomes.filter((o) => v1Ids.has(o.fixtureId));
  const frozenV1Agg = aggregateSyntheticMetrics(frozenV1Outcomes);
  const heldoutAgg = aggregateSyntheticMetrics(heldoutOutcomes);

  const completedAt = new Date().toISOString();
  const report: EvaluationRunReport = {
    schemaVersion: 2,
    runId,
    label,
    profile: options.profile,
    startedAt,
    completedAt,
    totalDurationMs: Math.max(1, Date.now() - runStartMs),
    randomSeed: seed,
    sentinelVersion: scannerIdentity.sentinelVersion,
    scannerIdentity,
    datasetProvenance: {
      syntheticDatasetId: manifests['synthetic-v2'].datasetId,
      syntheticVersion: manifests['synthetic-v2'].version,
      syntheticManifestSha256: manifests['synthetic-v2'].manifestSha256,
      syntheticGroundTruthVersion: manifests['synthetic-v2'].groundTruthVersion,
      frozenBaselineDatasetId: manifests['synthetic-v1'].datasetId,
      frozenBaselineManifestSha256: manifests['synthetic-v1'].manifestSha256,
      heldoutDatasetId: manifests['heldout-v1'].datasetId,
      heldoutManifestSha256: manifests['heldout-v1'].manifestSha256,
      benchmarkDatasetId: manifests['official-benchmarks-v1'].datasetId,
      benchmarkManifestSha256: manifests['official-benchmarks-v1'].manifestSha256,
      benchmarkGroundTruthVersion: manifests['official-benchmarks-v1'].groundTruthVersion,
    },
    nodeVersion: process.version,
    platform: `${process.platform}-${process.arch}`,
    dynamicAnalysisStatus: dynamicStatus,
    externalToolAvailability: toolAvailability,
    syntheticMetrics: {
      overallSupported: syntheticAgg.overallSupported,
      byCategory: syntheticAgg.byCategory,
      byComplexity: syntheticAgg.byComplexity,
      totalFixtures: fixtureOutcomes.length,
      supportedFixtures: fixtureOutcomes.filter((f) => f.supportStatus === 'supported').length,
      unsupportedFixtures: fixtureOutcomes.filter((f) => f.supportStatus === 'unsupported').length,
      cases: fixtureOutcomes,
    },
    frozenV1SyntheticMetrics:
      frozenV1Outcomes.length > 0
        ? {
            datasetId: manifests['synthetic-v1'].datasetId,
            datasetVersion: manifests['synthetic-v1'].version,
            groundTruthVersion: manifests['synthetic-v1'].groundTruthVersion,
            manifestSha256: manifests['synthetic-v1'].manifestSha256,
            frozen: true,
            overallSupported: frozenV1Agg.overallSupported,
            byCategory: frozenV1Agg.byCategory,
            byComplexity: frozenV1Agg.byComplexity,
            totalFixtures: frozenV1Outcomes.length,
            supportedFixtures: frozenV1Outcomes.filter((f) => f.supportStatus === 'supported').length,
            unsupportedFixtures: frozenV1Outcomes.filter((f) => f.supportStatus === 'unsupported').length,
            excludedCases: manifests['synthetic-v1'].excludedReasons,
            cases: frozenV1Outcomes,
          }
        : undefined,
    heldoutMetrics:
      heldoutOutcomes.length > 0
        ? {
            datasetId: manifests['heldout-v1'].datasetId,
            datasetVersion: manifests['heldout-v1'].version,
            groundTruthVersion: manifests['heldout-v1'].groundTruthVersion,
            manifestSha256: manifests['heldout-v1'].manifestSha256,
            frozen: true,
            overallSupported: heldoutAgg.overallSupported,
            byCategory: heldoutAgg.byCategory,
            byComplexity: heldoutAgg.byComplexity,
            totalFixtures: heldoutOutcomes.length,
            supportedFixtures: heldoutOutcomes.filter((f) => f.supportStatus === 'supported').length,
            unsupportedFixtures: heldoutOutcomes.filter((f) => f.supportStatus === 'unsupported').length,
            excludedCases: manifests['heldout-v1'].excludedReasons,
            cases: heldoutOutcomes,
          }
        : undefined,
    benchmarkMetrics: {
      overallSupportedStatic: benchmarkAgg.overallSupportedStatic,
      byRepository: benchmarkAgg.byRepository,
      totalCases: allBenchmarkOutcomes.length,
      staticSupportedCases: allBenchmarkOutcomes.filter(
        (b) => b.classification === 'TP' || b.classification === 'FN',
      ).length,
      excludedNonStaticOrUnsupportedCases: allBenchmarkOutcomes.filter(
        (b) => b.classification === 'UNSUPPORTED' || b.classification === 'NOT_STATICALLY_EVALUABLE',
      ).length,
      outcomes: allBenchmarkOutcomes,
    },
    repositories: repoEvaluations,
    coverageByCategory,
    coverageByTechnology,
    operationalStats: {
      totalReposAttempted: repoEvaluations.length,
      totalReposCompleted: repoEvaluations.filter(
        (r) => r.status === 'completed' || r.status === 'partial',
      ).length,
      totalReposFailed: repoEvaluations.filter((r) => r.status === 'failed').length,
      totalFilesDiscovered: repoEvaluations.reduce((s, r) => s + r.filesDiscovered, 0),
      totalFilesAnalyzed: repoEvaluations.reduce((s, r) => s + r.filesAnalyzed, 0),
      totalFilesSkipped: repoEvaluations.reduce((s, r) => s + r.filesSkipped, 0),
      totalScanDurationMs: repoEvaluations.reduce((s, r) => s + r.scanDurationMs, 0),
      peakRssBytes,
      crashes: repoEvaluations.filter((r) => r.status === 'failed' && !r.error?.includes('timed out')).length,
      timeouts: repoEvaluations.filter((r) => r.error?.includes('timed out')).length,
    },
    limitations,
    prioritizedWeaknesses,
  };

  const finalManifest = loadManifest(config.manifestPath);
  const writtenFiles = writeEvaluationReportBundle({
    outputDir,
    report,
    manifest: finalManifest,
    executionLogs,
  });

  log(`Evaluation report written to ${outputDir} (${writtenFiles.length} artifacts).`);
  return { report, outputDir, writtenFiles };
}
