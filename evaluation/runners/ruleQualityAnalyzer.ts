import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import type { Confidence, Finding, IngestionResult, Severity, VerificationStatus } from '../../shared/types';
import type { SyntheticFixtureCase } from '../types';
import { evaluateSyntheticFixtureOutcome } from './metricsEngine';

export type RuleDiagnosticFlag =
  | 'noisy_false_positives'
  | 'misses_positive_variations'
  | 'insufficient_negative_tests'
  | 'insufficient_positive_tests'
  | 'cross_file_gap'
  | 'async_flow_gap'
  | 'sanitizer_recognition_gap'
  | 'severity_mismatch'
  | 'low_evidence_quality';

export interface RuleQualityMetrics {
  ruleFamily: string;
  ruleIds: string[];
  category: string;
  positiveCases: number;
  tp: number;
  fn: number;
  negativeCases: number;
  tn: number;
  fp: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  precisionDisplay: string;
  recallDisplay: string;
  f1Display: string;
  sufficientGroundTruth: boolean;
  evidenceQualityRate: number | null;
  severityCalibration: {
    expectedMatches: number;
    expectedTotal: number;
    matchRate: number | null;
    emittedDistribution: Record<Severity, number>;
  };
  confidenceCalibration: {
    confidenceDistribution: Record<Confidence, number>;
    verificationDistribution: Record<VerificationStatus, number>;
  };
  avgAttributableDurationMs: number;
  diagnosticFlags: RuleDiagnosticFlag[];
  missedCaseIds: string[];
  falsePositiveCaseIds: string[];
  sampleCaseIds: string[];
}

export interface RuleQualityReport {
  generatedAt: string;
  scannerVersion: string;
  datasetsIncluded: string[];
  totalCasesEvaluated: number;
  totalRuleFamiliesEvaluated: number;
  summary: {
    rulesWithSufficientGroundTruth: number;
    rulesWithFalsePositives: number;
    rulesWithMissedPositives: number;
    rulesWithInsufficientNegatives: number;
    overallMicroPrecision: number | null;
    overallMicroRecall: number | null;
    overallMicroF1: number | null;
  };
  rules: RuleQualityMetrics[];
}

function pct(n: number | null): string {
  if (n === null || Number.isNaN(n)) return 'N/A';
  return `${(n * 100).toFixed(1)}%`;
}

function fixtureToIngestion(f: SyntheticFixtureCase): IngestionResult {
  const files = f.files.map((ff) => ({
    path: ff.path,
    content: ff.content,
    size: Buffer.byteLength(ff.content, 'utf8'),
  }));
  return {
    projectName: f.id,
    sourceType: 'fixture',
    sourceLabel: f.id,
    files,
    totalFilesSeen: files.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: files.reduce((s, x) => s + x.size, 0),
  };
}

function isUsableEvidence(finding: Finding): boolean {
  return Boolean(
    finding.primaryFile &&
      finding.primaryLine > 0 &&
      finding.evidence.length > 0 &&
      finding.evidence[0].snippet.trim().length > 0,
  );
}

/**
 * Evaluates Sentinel at rule-family granularity across any ground-truth fixture suite(s).
 * Measures TP/FP/TN/FN, precision, recall, F1, evidence quality, severity & confidence calibration,
 * attributable analysis latency, and actionable diagnostic flags.
 */
export async function runRuleQualityAnalysis(options: {
  datasets: { name: string; fixtures: SyntheticFixtureCase[] }[];
  scannerVersion: string;
}): Promise<RuleQualityReport> {
  const allCases: { dataset: string; fixture: SyntheticFixtureCase }[] = [];
  const seenIds = new Set<string>();
  for (const ds of options.datasets) {
    for (const f of ds.fixtures) {
      if (f.supportStatus === 'unsupported' || f.expectedResult === 'unsupported') continue;
      const key = `${ds.name}:${f.id}`;
      if (seenIds.has(key)) continue;
      seenIds.add(key);
      allCases.push({ dataset: ds.name, fixture: f });
    }
  }

  interface Accumulator {
    ruleFamily: string;
    ruleIds: Set<string>;
    category: string;
    positiveCases: number;
    tp: number;
    fn: number;
    negativeCases: number;
    tn: number;
    fp: number;
    evidenceUsableCount: number;
    evidenceTotalCount: number;
    sevExpectedMatches: number;
    sevExpectedTotal: number;
    emittedSeverity: Record<Severity, number>;
    emittedConfidence: Record<Confidence, number>;
    emittedVerification: Record<VerificationStatus, number>;
    totalAttributableMs: number;
    evalCount: number;
    missedCaseIds: string[];
    missedCrossFile: boolean;
    missedAsync: boolean;
    fpSanitizerControl: boolean;
    falsePositiveCaseIds: string[];
    sampleCaseIds: string[];
  }

  const accMap = new Map<string, Accumulator>();
  const getOrCreate = (family: string, category: string, ruleIds: string[]): Accumulator => {
    let acc = accMap.get(family);
    if (!acc) {
      acc = {
        ruleFamily: family,
        ruleIds: new Set(ruleIds),
        category,
        positiveCases: 0,
        tp: 0,
        fn: 0,
        negativeCases: 0,
        tn: 0,
        fp: 0,
        evidenceUsableCount: 0,
        evidenceTotalCount: 0,
        sevExpectedMatches: 0,
        sevExpectedTotal: 0,
        emittedSeverity: { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 },
        emittedConfidence: { High: 0, Medium: 0, Low: 0 },
        emittedVerification: { Confirmed: 0, 'Strong Evidence': 0, 'Needs Review': 0, 'Not Tested': 0 },
        totalAttributableMs: 0,
        evalCount: 0,
        missedCaseIds: [],
        missedCrossFile: false,
        missedAsync: false,
        fpSanitizerControl: false,
        falsePositiveCaseIds: [],
        sampleCaseIds: [],
      };
      accMap.set(family, acc);
    } else {
      for (const r of ruleIds) acc.ruleIds.add(r);
    }
    return acc;
  };

  for (const { fixture } of allCases) {
    const ingestion = fixtureToIngestion(fixture);
    const t0 = performance.now();
    const scanResult = await runScanPipeline(ingestion, fixture.scanMode || 'fullstack', {
      fastMode: true,
      osvOptions: {
        fetchImpl: async () => {
          throw new Error('offline-rule-quality-eval');
        },
        allowOfflineFallback: true,
        retryDelayMs: 0,
      },
    });
    const elapsedMs = Math.max(0.1, performance.now() - t0);
    const outcome = evaluateSyntheticFixtureOutcome(fixture, scanResult.findings, Math.round(elapsedMs));

    // Primary family is first declared expectedVulnFamily (or subcategory slug)
    const primaryFamily =
      fixture.expectedVulnFamilies[0] ||
      fixture.subcategory.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const acc = getOrCreate(primaryFamily, fixture.category, fixture.expectedRuleIds);
    acc.evalCount++;
    acc.totalAttributableMs += elapsedMs;
    if (acc.sampleCaseIds.length < 8) acc.sampleCaseIds.push(fixture.id);

    const isCrossFile = fixture.files.length > 1 || fixture.complexity === 'cross_file' || fixture.complexity === 'multi_file';
    const hasAsync = fixture.files.some((ff) => /\basync\b|\bawait\b|\.then\s*\(/.test(ff.content));

    if (fixture.expectedResult === 'vulnerable') {
      acc.positiveCases++;
      if (outcome.classification === 'TP') {
        acc.tp++;
        const matchedIds = new Set(outcome.matchedFindings.map((m) => m.id));
        const matchedFull = scanResult.findings.filter((f) => matchedIds.has(f.id));
        for (const mf of matchedFull) {
          acc.evidenceTotalCount++;
          if (isUsableEvidence(mf)) acc.evidenceUsableCount++;
          acc.emittedSeverity[mf.severity]++;
          acc.emittedConfidence[mf.confidence]++;
          acc.emittedVerification[mf.verificationStatus]++;
        }
        if (fixture.expectedSeverity && matchedFull.length > 0) {
          acc.sevExpectedTotal++;
          if (matchedFull.some((mf) => mf.severity === fixture.expectedSeverity)) {
            acc.sevExpectedMatches++;
          }
        }
      } else {
        acc.fn++;
        acc.missedCaseIds.push(fixture.id);
        if (isCrossFile) acc.missedCrossFile = true;
        if (hasAsync) acc.missedAsync = true;
      }
    } else if (fixture.expectedResult === 'clean') {
      acc.negativeCases++;
      if (outcome.classification === 'TN') {
        acc.tn++;
      } else {
        acc.fp++;
        acc.falsePositiveCaseIds.push(fixture.id);
        if (fixture.complexity === 'sanitizer_valid') acc.fpSanitizerControl = true;
        const unexpectedIds = new Set(outcome.unexpectedFindings.map((m) => m.id));
        const fpFull = scanResult.findings.filter((f) => unexpectedIds.has(f.id));
        for (const ff of fpFull) {
          acc.emittedSeverity[ff.severity]++;
          acc.emittedConfidence[ff.confidence]++;
          acc.emittedVerification[ff.verificationStatus]++;
        }
      }
    }
  }

  let microTp = 0;
  let microFp = 0;
  let microFn = 0;

  const rules: RuleQualityMetrics[] = Array.from(accMap.values())
    .sort((a, b) => a.ruleFamily.localeCompare(b.ruleFamily))
    .map((acc) => {
      microTp += acc.tp;
      microFp += acc.fp;
      microFn += acc.fn;

      const precision = acc.tp + acc.fp > 0 ? acc.tp / (acc.tp + acc.fp) : null;
      const recall = acc.tp + acc.fn > 0 ? acc.tp / (acc.tp + acc.fn) : null;
      const f1 =
        precision !== null && recall !== null && precision + recall > 0
          ? (2 * precision * recall) / (precision + recall)
          : null;
      const evidenceQualityRate =
        acc.evidenceTotalCount > 0 ? acc.evidenceUsableCount / acc.evidenceTotalCount : null;
      const sevMatchRate =
        acc.sevExpectedTotal > 0 ? acc.sevExpectedMatches / acc.sevExpectedTotal : null;

      const flags: RuleDiagnosticFlag[] = [];
      if (acc.fp > 0) flags.push('noisy_false_positives');
      if (acc.fn > 0) flags.push('misses_positive_variations');
      if (acc.negativeCases < 2) flags.push('insufficient_negative_tests');
      if (acc.positiveCases < 2) flags.push('insufficient_positive_tests');
      if (acc.missedCrossFile) flags.push('cross_file_gap');
      if (acc.missedAsync) flags.push('async_flow_gap');
      if (acc.fpSanitizerControl) flags.push('sanitizer_recognition_gap');
      if (sevMatchRate !== null && sevMatchRate < 0.8) flags.push('severity_mismatch');
      if (evidenceQualityRate !== null && evidenceQualityRate < 0.9) flags.push('low_evidence_quality');

      return {
        ruleFamily: acc.ruleFamily,
        ruleIds: Array.from(acc.ruleIds).sort(),
        category: acc.category,
        positiveCases: acc.positiveCases,
        tp: acc.tp,
        fn: acc.fn,
        negativeCases: acc.negativeCases,
        tn: acc.tn,
        fp: acc.fp,
        precision,
        recall,
        f1,
        precisionDisplay: pct(precision),
        recallDisplay: pct(recall),
        f1Display: pct(f1),
        sufficientGroundTruth: acc.positiveCases >= 2 && acc.negativeCases >= 2,
        evidenceQualityRate,
        severityCalibration: {
          expectedMatches: acc.sevExpectedMatches,
          expectedTotal: acc.sevExpectedTotal,
          matchRate: sevMatchRate,
          emittedDistribution: acc.emittedSeverity,
        },
        confidenceCalibration: {
          confidenceDistribution: acc.emittedConfidence,
          verificationDistribution: acc.emittedVerification,
        },
        avgAttributableDurationMs:
          acc.evalCount > 0 ? Number((acc.totalAttributableMs / acc.evalCount).toFixed(2)) : 0,
        diagnosticFlags: flags,
        missedCaseIds: acc.missedCaseIds,
        falsePositiveCaseIds: acc.falsePositiveCaseIds,
        sampleCaseIds: acc.sampleCaseIds,
      };
    });

  const microP = microTp + microFp > 0 ? microTp / (microTp + microFp) : null;
  const microR = microTp + microFn > 0 ? microTp / (microTp + microFn) : null;
  const microF1 =
    microP !== null && microR !== null && microP + microR > 0
      ? (2 * microP * microR) / (microP + microR)
      : null;

  return {
    generatedAt: new Date().toISOString(),
    scannerVersion: options.scannerVersion,
    datasetsIncluded: options.datasets.map((d) => d.name),
    totalCasesEvaluated: allCases.length,
    totalRuleFamiliesEvaluated: rules.length,
    summary: {
      rulesWithSufficientGroundTruth: rules.filter((r) => r.sufficientGroundTruth).length,
      rulesWithFalsePositives: rules.filter((r) => r.fp > 0).length,
      rulesWithMissedPositives: rules.filter((r) => r.fn > 0).length,
      rulesWithInsufficientNegatives: rules.filter((r) => r.negativeCases < 2).length,
      overallMicroPrecision: microP,
      overallMicroRecall: microR,
      overallMicroF1: microF1,
    },
    rules,
  };
}
