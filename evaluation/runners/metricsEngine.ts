import type { Finding } from '../../shared/types';
import type {
  BenchmarkCaseOutcome,
  BenchmarkGroundTruthCase,
  BinaryClassificationMetrics,
  CategoryCoverageSummary,
  EvaluationRunReport,
  FixtureCaseOutcome,
  RegressionComparisonReport,
  RepositoryScanEvaluation,
  SyntheticFixtureCase,
} from '../types';

function safeRatio(num: number, den: number): number | null {
  if (den <= 0) return null;
  return Number((num / den).toFixed(4));
}

function formatRatio(val: number | null, num: number, den: number): string {
  if (val === null) return `N/A (${num}/${den})`;
  return `${(val * 100).toFixed(1)}% (${num}/${den})`;
}

export function computeBinaryMetrics(counts: {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  unsupportedExcluded?: number;
}): BinaryClassificationMetrics {
  const { tp, fp, tn, fn } = counts;
  const unsupportedExcluded = counts.unsupportedExcluded ?? 0;

  const precision = safeRatio(tp, tp + fp);
  const recall = safeRatio(tp, tp + fn);
  const f1 =
    precision !== null && recall !== null && precision + recall > 0
      ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4))
      : null;
  const specificity = safeRatio(tn, tn + fp);
  const fpr = safeRatio(fp, fp + tn);
  const fnr = safeRatio(fn, fn + tp);

  return {
    tp,
    fp,
    tn,
    fn,
    unsupportedExcluded,
    precision,
    recall,
    f1,
    specificity,
    fpr,
    fnr,
    precisionDisplay: formatRatio(precision, tp, tp + fp),
    recallDisplay: formatRatio(recall, tp, tp + fn),
    f1Display:
      f1 === null ? 'N/A (0 denominator)' : `${(f1 * 100).toFixed(1)}%`,
    specificityDisplay: formatRatio(specificity, tn, tn + fp),
    fprDisplay: formatRatio(fpr, fp, fp + tn),
    fnrDisplay: formatRatio(fnr, fn, fn + tp),
  };
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();
}

function findingMatchesExpectation(
  finding: Finding,
  expected: {
    expectedFile?: string;
    expectedVulnFamilies: string[];
    expectedCwe?: string;
    lineRange?: [number, number];
  },
): boolean {
  const fpLower = finding.fingerprint.toLowerCase();
  const candidateLocations: Array<{ file: string; line: number }> = [
    { file: normalizePath(finding.primaryFile), line: finding.primaryLine },
    ...(finding.evidence || []).map((ev) => ({
      file: normalizePath(ev.file),
      line: ev.line,
    })),
  ];

  let matchedLocations = candidateLocations;
  if (expected.expectedFile) {
    const expFile = normalizePath(expected.expectedFile);
    matchedLocations = candidateLocations.filter(
      (loc) => loc.file === expFile || loc.file.endsWith(`/${expFile}`),
    );
    if (matchedLocations.length === 0) {
      return false;
    }
  }

  if (expected.lineRange) {
    const [minL, maxL] = expected.lineRange;
    const inRange = matchedLocations.some((loc) => loc.line >= minL && loc.line <= maxL);
    if (!inRange) {
      return false;
    }
  }

  if (expected.expectedVulnFamilies.length > 0) {
    const familyHit = expected.expectedVulnFamilies.some((fam) => {
      const famLower = fam.toLowerCase();
      return (
        fpLower.includes(`::${famLower}`) ||
        fpLower.includes(famLower) ||
        finding.vulnerabilityCategory.toLowerCase().includes(famLower.replace(/-/g, ' '))
      );
    });
    if (familyHit) return true;
  }

  if (
    expected.expectedCwe &&
    finding.cweId &&
    finding.cweId.toUpperCase() === expected.expectedCwe.toUpperCase()
  ) {
    return true;
  }

  return false;
}

export function evaluateSyntheticFixtureOutcome(
  fixture: SyntheticFixtureCase,
  findings: Finding[],
  durationMs: number,
): FixtureCaseOutcome {
  const mapBrief = (f: Finding) => ({
    id: f.id,
    title: f.title,
    file: f.primaryFile,
    line: f.primaryLine,
    cweId: f.cweId,
    severity: f.severity,
    fingerprint: f.fingerprint,
  });

  if (fixture.supportStatus === 'unsupported' || fixture.expectedResult === 'unsupported') {
    const matched = findings.filter((f) =>
      findingMatchesExpectation(f, {
        expectedFile: fixture.expectedFile,
        expectedVulnFamilies: fixture.expectedVulnFamilies,
        expectedCwe: fixture.expectedCwe,
      }),
    );
    return {
      fixtureId: fixture.id,
      title: fixture.title,
      category: fixture.category,
      subcategory: fixture.subcategory,
      complexity: fixture.complexity,
      supportStatus: 'unsupported',
      expectedResult: 'unsupported',
      classification: 'UNSUPPORTED',
      matchedFindings: matched.map(mapBrief),
      unexpectedFindings: [],
      durationMs,
      notes:
        fixture.unsupportedReason ||
        'Explicitly marked unsupported in Sentinel V1; excluded from FN/FP counts.',
    };
  }

  const matched = findings.filter((f) =>
    findingMatchesExpectation(f, {
      expectedFile: fixture.expectedFile,
      expectedVulnFamilies: fixture.expectedVulnFamilies,
      expectedCwe: fixture.expectedCwe,
    }),
  );

  // Findings in the same target file matching the tested vulnerability family on a CLEAN fixture count as FP
  if (fixture.expectedResult === 'vulnerable') {
    if (matched.length > 0) {
      return {
        fixtureId: fixture.id,
        title: fixture.title,
        category: fixture.category,
        subcategory: fixture.subcategory,
        complexity: fixture.complexity,
        supportStatus: 'supported',
        expectedResult: 'vulnerable',
        classification: 'TP',
        matchedFindings: matched.map(mapBrief),
        unexpectedFindings: [],
        durationMs,
        notes: `Detected expected vulnerability (${matched[0].title} at ${matched[0].primaryFile}:${matched[0].primaryLine}).`,
      };
    }
    return {
      fixtureId: fixture.id,
      title: fixture.title,
      category: fixture.category,
      subcategory: fixture.subcategory,
      complexity: fixture.complexity,
      supportStatus: 'supported',
      expectedResult: 'vulnerable',
      classification: 'FN',
      matchedFindings: [],
      unexpectedFindings: findings.map(mapBrief),
      durationMs,
      notes: `Missed expected vulnerability (${fixture.expectedVulnFamilies.join(', ')}) in ${fixture.expectedFile}. Total findings produced: ${findings.length}.`,
    };
  }

  // Clean control fixture: should NOT trigger any finding of the tested family/CWE (nor unrelated high-severity findings in the isolated file)
  if (matched.length > 0) {
    return {
      fixtureId: fixture.id,
      title: fixture.title,
      category: fixture.category,
      subcategory: fixture.subcategory,
      complexity: fixture.complexity,
      supportStatus: 'supported',
      expectedResult: 'clean',
      classification: 'FP',
      matchedFindings: [],
      unexpectedFindings: matched.map(mapBrief),
      durationMs,
      notes: `False positive on clean control: triggered "${matched[0].title}" at ${matched[0].primaryFile}:${matched[0].primaryLine}.`,
    };
  }

  return {
    fixtureId: fixture.id,
    title: fixture.title,
    category: fixture.category,
    subcategory: fixture.subcategory,
    complexity: fixture.complexity,
    supportStatus: 'supported',
    expectedResult: 'clean',
    classification: 'TN',
    matchedFindings: [],
    unexpectedFindings: [],
    durationMs,
    notes: 'Clean control produced zero false positives for the tested vulnerability class.',
  };
}

export function evaluateBenchmarkGroundTruth(
  cases: BenchmarkGroundTruthCase[],
  findings: Finding[],
): BenchmarkCaseOutcome[] {
  return cases.map((gt) => {
    if (gt.supportStatus === 'unsupported') {
      return {
        caseId: gt.id,
        repository: gt.repository,
        title: gt.title,
        category: gt.category,
        kind: gt.kind,
        supportStatus: 'unsupported',
        classification: 'UNSUPPORTED',
        matchedFindingIds: [],
        matchedLocations: [],
        evidenceSource: gt.evidenceSource,
        notes:
          gt.unsupportedReason ||
          'Unsupported language or category in Sentinel V1; excluded from FN counts.',
      };
    }

    if (gt.kind === 'runtime_only' || gt.kind === 'business_logic') {
      return {
        caseId: gt.id,
        repository: gt.repository,
        title: gt.title,
        category: gt.category,
        kind: gt.kind,
        supportStatus: gt.supportStatus,
        classification: 'NOT_STATICALLY_EVALUABLE',
        matchedFindingIds: [],
        matchedLocations: [],
        evidenceSource: gt.evidenceSource,
        notes: `${gt.kind} vulnerability is not statically verifiable; excluded from static SAST FN counts.`,
      };
    }

    // Match either in the exact file (if known) OR anywhere in the repo for config/family checks if exact file wasn't pinned
    const matched = findings.filter((f) =>
      findingMatchesExpectation(f, {
        expectedFile: gt.file,
        expectedVulnFamilies: gt.expectedVulnFamilies,
        expectedCwe: gt.expectedCwe,
        lineRange: gt.lineRange,
      }),
    );

    if (matched.length > 0) {
      return {
        caseId: gt.id,
        repository: gt.repository,
        title: gt.title,
        category: gt.category,
        kind: gt.kind,
        supportStatus: 'supported',
        classification: 'TP',
        matchedFindingIds: matched.map((m) => m.id),
        matchedLocations: matched.map((m) => `${m.primaryFile}:${m.primaryLine}`),
        evidenceSource: gt.evidenceSource,
        notes: `Detected ${matched.length} matching finding(s): ${matched[0].title} (${matched[0].primaryFile}:${matched[0].primaryLine}).`,
      };
    }

    // Secondary diagnostic: did Sentinel detect this vulnerability family elsewhere in the same repo?
    const repoWide = findings.filter((f) =>
      findingMatchesExpectation(f, {
        expectedVulnFamilies: gt.expectedVulnFamilies,
        expectedCwe: gt.expectedCwe,
      }),
    );

    return {
      caseId: gt.id,
      repository: gt.repository,
      title: gt.title,
      category: gt.category,
      kind: gt.kind,
      supportStatus: 'supported',
      classification: 'FN',
      matchedFindingIds: [],
      matchedLocations: repoWide.slice(0, 3).map((m) => `other:${m.primaryFile}:${m.primaryLine}`),
      evidenceSource: gt.evidenceSource,
      notes:
        repoWide.length > 0
          ? `Missed in expected target file (${gt.file || 'any'}), though ${repoWide.length} finding(s) of this family appeared elsewhere in repo.`
          : `Missed expected static vulnerability (${gt.expectedVulnFamilies.join(', ')}) in ${gt.file || gt.repository}.`,
    };
  });
}

export function aggregateSyntheticMetrics(outcomes: FixtureCaseOutcome[]): {
  overallSupported: BinaryClassificationMetrics;
  byCategory: Record<string, BinaryClassificationMetrics>;
  byComplexity: Record<string, BinaryClassificationMetrics>;
} {
  const tally = (list: FixtureCaseOutcome[]) => {
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;
    let unsupportedExcluded = 0;
    for (const o of list) {
      if (o.classification === 'TP') tp++;
      else if (o.classification === 'FP') fp++;
      else if (o.classification === 'TN') tn++;
      else if (o.classification === 'FN') fn++;
      else unsupportedExcluded++;
    }
    return computeBinaryMetrics({ tp, fp, tn, fn, unsupportedExcluded });
  };

  const overallSupported = tally(outcomes);

  const byCatMap = new Map<string, FixtureCaseOutcome[]>();
  const byCompMap = new Map<string, FixtureCaseOutcome[]>();
  for (const o of outcomes) {
    byCatMap.set(o.category, [...(byCatMap.get(o.category) || []), o]);
    byCompMap.set(o.complexity, [...(byCompMap.get(o.complexity) || []), o]);
  }

  const byCategory: Record<string, BinaryClassificationMetrics> = {};
  for (const [k, v] of byCatMap.entries()) byCategory[k] = tally(v);

  const byComplexity: Record<string, BinaryClassificationMetrics> = {};
  for (const [k, v] of byCompMap.entries()) byComplexity[k] = tally(v);

  return { overallSupported, byCategory, byComplexity };
}

export function aggregateBenchmarkMetrics(outcomes: BenchmarkCaseOutcome[]): {
  overallSupportedStatic: BinaryClassificationMetrics;
  byRepository: Record<string, BinaryClassificationMetrics>;
} {
  const tally = (list: BenchmarkCaseOutcome[]) => {
    let tp = 0;
    let fn = 0;
    let unsupportedExcluded = 0;
    for (const o of list) {
      if (o.classification === 'TP') tp++;
      else if (o.classification === 'FN') fn++;
      else unsupportedExcluded++;
    }
    return computeBinaryMetrics({ tp, fp: 0, tn: 0, fn, unsupportedExcluded });
  };

  const overallSupportedStatic = tally(outcomes);
  const byRepo = new Map<string, BenchmarkCaseOutcome[]>();
  for (const o of outcomes) {
    byRepo.set(o.repository, [...(byRepo.get(o.repository) || []), o]);
  }
  const byRepository: Record<string, BinaryClassificationMetrics> = {};
  for (const [k, v] of byRepo.entries()) byRepository[k] = tally(v);

  return { overallSupportedStatic, byRepository };
}

export function buildCategoryCoverage(
  fixtureOutcomes: FixtureCaseOutcome[],
  benchmarkOutcomes: BenchmarkCaseOutcome[],
  repositories: RepositoryScanEvaluation[],
): CategoryCoverageSummary[] {
  const categories = new Set<string>();
  for (const f of fixtureOutcomes) categories.add(f.category);
  for (const b of benchmarkOutcomes) categories.add(b.category);

  const randomRepos = repositories.filter((r) => r.groundTruthStatus === 'unverified_discovery_candidates');

  const out: CategoryCoverageSummary[] = [];
  for (const cat of Array.from(categories).sort()) {
    const fList = fixtureOutcomes.filter((f) => f.category === cat);
    const bList = benchmarkOutcomes.filter((b) => b.category === cat);

    let tp = 0, fp = 0, tn = 0, fn = 0, unsupportedFixtures = 0;
    for (const f of fList) {
      if (f.classification === 'TP') tp++;
      else if (f.classification === 'FP') fp++;
      else if (f.classification === 'TN') tn++;
      else if (f.classification === 'FN') fn++;
      else unsupportedFixtures++;
    }

    let benchmarkTp = 0, benchmarkFn = 0, benchmarkExcluded = 0;
    for (const b of bList) {
      if (b.classification === 'TP') benchmarkTp++;
      else if (b.classification === 'FN') benchmarkFn++;
      else benchmarkExcluded++;
    }

    let randomCandidateFindings = 0;
    const catKeyword = cat.toLowerCase().split(/\s+/)[0];
    for (const rr of randomRepos) {
      for (const finding of rr.findings) {
        if (finding.vulnerabilityCategory.toLowerCase().includes(catKeyword)) {
          randomCandidateFindings++;
        }
      }
    }

    out.push({
      category: cat,
      supportedFixtures: fList.length - unsupportedFixtures,
      unsupportedFixtures,
      tp,
      fp,
      tn,
      fn,
      metrics: computeBinaryMetrics({ tp, fp, tn, fn, unsupportedExcluded: unsupportedFixtures }),
      benchmarkTp,
      benchmarkFn,
      benchmarkExcluded,
      randomCandidateFindings,
    });
  }

  return out;
}

export function buildPrioritizedWeaknesses(
  fixtureOutcomes: FixtureCaseOutcome[],
  benchmarkOutcomes: BenchmarkCaseOutcome[],
  repositories: RepositoryScanEvaluation[],
): EvaluationRunReport['prioritizedWeaknesses'] {
  const weaknesses: Omit<EvaluationRunReport['prioritizedWeaknesses'][number], 'rank'>[] = [];

  const fnFixtures = fixtureOutcomes.filter((f) => f.classification === 'FN');
  for (const fn of fnFixtures) {
    weaknesses.push({
      area: `${fn.category} / ${fn.subcategory} (${fn.fixtureId})`,
      impact: 'High',
      evidence: fn.notes,
      recommendedAction: `Add or strengthen AST/taint sink coverage for ${fn.subcategory} and keep ${fn.fixtureId} as a permanent regression guard.`,
    });
  }

  const fpFixtures = fixtureOutcomes.filter((f) => f.classification === 'FP');
  for (const fp of fpFixtures) {
    weaknesses.push({
      area: `False Positive: ${fp.category} / ${fp.subcategory} (${fp.fixtureId})`,
      impact: 'High',
      evidence: fp.notes,
      recommendedAction: `Tighten sanitizer/context guard so clean control ${fp.fixtureId} does not trigger false alarms.`,
    });
  }

  const fnBenchmarks = benchmarkOutcomes.filter((b) => b.classification === 'FN');
  for (const bn of fnBenchmarks) {
    weaknesses.push({
      area: `Benchmark Miss: ${bn.repository} — ${bn.title} (${bn.caseId})`,
      impact: bn.category === 'Injection' || bn.category === 'Auth & Authz' ? 'Critical' : 'High',
      evidence: `${bn.notes} (Source: ${bn.evidenceSource})`,
      recommendedAction: `Inspect exact pattern in ${bn.repository} (${bn.evidenceSource}) and extend Sentinel AST/taint rules without inflating FPs.`,
    });
  }

  const truncatedRepos = repositories.filter((r) =>
    r.skippedReasons.some((s) => s.includes('analyzable files limit')),
  );
  if (truncatedRepos.length > 0) {
    weaknesses.push({
      area: 'Ingestion File Ceiling Truncation on Large Repositories',
      impact: 'Medium',
      evidence: `${truncatedRepos.length} repository/repositories hit the 800 analyzable-files limit (${truncatedRepos.map((r) => r.repository).join(', ')}).`,
      recommendedAction:
        'Prioritize backend/route/auth/config source files before test/i18n/docs files when approaching the 800-file ingestion ceiling.',
    });
  }

  const impactOrder = { Critical: 4, High: 3, Medium: 2, Low: 1 };
  weaknesses.sort((a, b) => impactOrder[b.impact] - impactOrder[a.impact]);

  return weaknesses.map((w, idx) => ({ rank: idx + 1, ...w }));
}

export function compareEvaluationRuns(
  baseline: EvaluationRunReport,
  candidate: EvaluationRunReport,
): RegressionComparisonReport {
  const baseFixMap = new Map(baseline.syntheticMetrics.cases.map((c) => [c.fixtureId, c]));
  const candFixMap = new Map(candidate.syntheticMetrics.cases.map((c) => [c.fixtureId, c]));

  const baselineOnlyFixtureIds: string[] = [];
  const candidateOnlyFixtureIds: string[] = [];
  const changedLabelFixtureIds: string[] = [];
  const matchedBaselineCases: FixtureCaseOutcome[] = [];
  const matchedCandidateCases: FixtureCaseOutcome[] = [];

  for (const [id, base] of baseFixMap.entries()) {
    const cand = candFixMap.get(id);
    if (!cand) {
      baselineOnlyFixtureIds.push(id);
      continue;
    }
    if (
      base.expectedResult !== cand.expectedResult ||
      base.supportStatus !== cand.supportStatus ||
      base.category !== cand.category
    ) {
      changedLabelFixtureIds.push(id);
      continue;
    }
    matchedBaselineCases.push(base);
    matchedCandidateCases.push(cand);
  }
  for (const id of candFixMap.keys()) {
    if (!baseFixMap.has(id)) candidateOnlyFixtureIds.push(id);
  }

  const matchedBefore = aggregateSyntheticMetrics(matchedBaselineCases).overallSupported;
  const matchedAfter = aggregateSyntheticMetrics(matchedCandidateCases).overallSupported;

  const matchedNewlyDetected: string[] = [];
  const matchedNewlyMissed: string[] = [];
  const matchedNewlyIntroducedFp: string[] = [];
  const matchedEliminatedFp: string[] = [];
  for (let i = 0; i < matchedBaselineCases.length; i++) {
    const base = matchedBaselineCases[i];
    const cand = matchedCandidateCases[i];
    if (base.classification === 'FN' && cand.classification === 'TP') matchedNewlyDetected.push(base.fixtureId);
    else if (base.classification === 'TP' && cand.classification === 'FN') matchedNewlyMissed.push(base.fixtureId);
    else if (base.classification === 'TN' && cand.classification === 'FP') matchedNewlyIntroducedFp.push(base.fixtureId);
    else if (base.classification === 'FP' && cand.classification === 'TN') matchedEliminatedFp.push(base.fixtureId);
  }

  const corpusSizeMismatchWarning =
    baselineOnlyFixtureIds.length > 0 ||
    candidateOnlyFixtureIds.length > 0 ||
    changedLabelFixtureIds.length > 0
      ? `Corpus size/label difference detected (baseline-only=${baselineOnlyFixtureIds.length}, candidate-only=${candidateOnlyFixtureIds.length}, changed-labels=${changedLabelFixtureIds.length}). Use matchedSyntheticDelta (${matchedBaselineCases.length - matchedBefore.unsupportedExcluded} identical supported cases) for apples-to-apples comparison.`
      : undefined;

  const newlyDetectedFixtures: string[] = [];
  const newlyMissedFixtures: string[] = [];
  const newlyIntroducedFpFixtures: string[] = [];
  const eliminatedFpFixtures: string[] = [];

  for (const [id, cand] of candFixMap.entries()) {
    const base = baseFixMap.get(id);
    if (!base) {
      if (cand.classification === 'TP') newlyDetectedFixtures.push(`${id} (new regression fixture)`);
      if (cand.classification === 'FP') newlyIntroducedFpFixtures.push(`${id} (new fixture FP)`);
      continue;
    }
    if (base.classification === 'FN' && cand.classification === 'TP') {
      newlyDetectedFixtures.push(id);
    } else if (base.classification === 'TP' && cand.classification === 'FN') {
      newlyMissedFixtures.push(id);
    } else if (base.classification === 'TN' && cand.classification === 'FP') {
      newlyIntroducedFpFixtures.push(id);
    } else if (base.classification === 'FP' && cand.classification === 'TN') {
      eliminatedFpFixtures.push(id);
    }
  }

  const baseBenchMap = new Map(baseline.benchmarkMetrics.outcomes.map((o) => [o.caseId, o]));
  const candBenchMap = new Map(candidate.benchmarkMetrics.outcomes.map((o) => [o.caseId, o]));
  const newlyDetectedCases: string[] = [];
  const newlyMissedCases: string[] = [];

  for (const [id, cand] of candBenchMap.entries()) {
    const base = baseBenchMap.get(id);
    if (!base) continue;
    if (base.classification === 'FN' && cand.classification === 'TP') newlyDetectedCases.push(id);
    if (base.classification === 'TP' && cand.classification === 'FN') newlyMissedCases.push(id);
  }

  const baseRepoMap = new Map(baseline.repositories.map((r) => [r.repository.toLowerCase(), r]));
  const repositoryDeltas: RegressionComparisonReport['repositoryDeltas'] = [];

  for (const candRepo of candidate.repositories) {
    const baseRepo = baseRepoMap.get(candRepo.repository.toLowerCase());
    if (!baseRepo) continue;
    const baseFps = new Set(baseRepo.findings.map((f) => f.fingerprint));
    const candFps = new Set(candRepo.findings.map((f) => f.fingerprint));
    const added = Array.from(candFps).filter((fp) => !baseFps.has(fp));
    const removed = Array.from(baseFps).filter((fp) => !candFps.has(fp));

    repositoryDeltas.push({
      repository: candRepo.repository,
      sameCommitSha: baseRepo.commitSha === candRepo.commitSha,
      baselineSha: baseRepo.commitSha,
      candidateSha: candRepo.commitSha,
      findingsBefore: baseRepo.uniqueFindingsCount,
      findingsAfter: candRepo.uniqueFindingsCount,
      durationBeforeMs: baseRepo.scanDurationMs,
      durationAfterMs: candRepo.scanDurationMs,
      newlyDetectedFingerprints: added.slice(0, 50),
      noLongerDetectedFingerprints: removed.slice(0, 50),
    });
  }

  const bSynth = baseline.syntheticMetrics.overallSupported;
  const cSynth = candidate.syntheticMetrics.overallSupported;
  const bBench = baseline.benchmarkMetrics.overallSupportedStatic;
  const cBench = candidate.benchmarkMetrics.overallSupportedStatic;

  return {
    baselineRunId: baseline.runId,
    candidateRunId: candidate.runId,
    comparedAt: new Date().toISOString(),
    sameSeed: baseline.randomSeed === candidate.randomSeed,
    baselineSeed: baseline.randomSeed,
    candidateSeed: candidate.randomSeed,
    matchedSyntheticDelta: {
      matchedTotalCases: matchedBaselineCases.length,
      matchedSupportedCases: matchedBaselineCases.length - matchedBefore.unsupportedExcluded,
      matchedUnsupportedExcluded: matchedBefore.unsupportedExcluded,
      baselineOnlyFixtureIds,
      candidateOnlyFixtureIds,
      changedLabelFixtureIds,
      corpusSizeMismatchWarning,
      before: matchedBefore,
      after: matchedAfter,
      tpDelta: matchedAfter.tp - matchedBefore.tp,
      fpDelta: matchedAfter.fp - matchedBefore.fp,
      tnDelta: matchedAfter.tn - matchedBefore.tn,
      fnDelta: matchedAfter.fn - matchedBefore.fn,
      newlyDetectedFixtures: matchedNewlyDetected,
      newlyMissedFixtures: matchedNewlyMissed,
      newlyIntroducedFpFixtures: matchedNewlyIntroducedFp,
      eliminatedFpFixtures: matchedEliminatedFp,
    },
    syntheticDelta: {
      tpDelta: cSynth.tp - bSynth.tp,
      fpDelta: cSynth.fp - bSynth.fp,
      tnDelta: cSynth.tn - bSynth.tn,
      fnDelta: cSynth.fn - bSynth.fn,
      precisionBefore: bSynth.precision,
      precisionAfter: cSynth.precision,
      recallBefore: bSynth.recall,
      recallAfter: cSynth.recall,
      f1Before: bSynth.f1,
      f1After: cSynth.f1,
      newlyDetectedFixtures,
      newlyMissedFixtures,
      newlyIntroducedFpFixtures,
      eliminatedFpFixtures,
    },
    benchmarkDelta: {
      tpDelta: cBench.tp - bBench.tp,
      fnDelta: cBench.fn - bBench.fn,
      newlyDetectedCases,
      newlyMissedCases,
    },
    repositoryDeltas,
    performanceDelta: {
      totalScanDurationBeforeMs: baseline.operationalStats.totalScanDurationMs,
      totalScanDurationAfterMs: candidate.operationalStats.totalScanDurationMs,
      durationDeltaMs:
        candidate.operationalStats.totalScanDurationMs -
        baseline.operationalStats.totalScanDurationMs,
    },
  };
}
