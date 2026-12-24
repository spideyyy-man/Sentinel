import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isScanCoverageIncomplete,
  computeFindingCountConsistency,
  getEngineStatusPresentation,
  getPerspectiveCoveragePresentation,
  getScanCompletionPresentation,
  paginateItems,
  summarizeZeroFindingScope,
} from './coverageTerminology';
import type { Finding, PerspectiveSummary, ScanResult, ThreatPerspectiveId } from '../../shared/types';
import { ALL_PERSPECTIVES } from '../../shared/taxonomy';

function makePerspectiveSummary(
  id: ThreatPerspectiveId,
  count: number,
  status: PerspectiveSummary['coverageStatus'] = 'Evaluated',
): PerspectiveSummary {
  return {
    id,
    uniqueFindingCount: count,
    severityCounts: { Critical: count, High: 0, Medium: 0, Low: 0, Informational: 0 },
    verificationCounts: { Confirmed: count, 'Strong Evidence': 0, 'Needs Review': 0, 'Not Tested': 0 },
    subcategoryCounts: {},
    coverageStatus: status,
    coverageDetail: 'Test coverage detail',
  };
}

function makeFinding(id: string, perspectives: ThreatPerspectiveId[]): Finding {
  return {
    id,
    fingerprint: `fp-${id}`,
    ruleId: `RULE-${id}`,
    title: `Test finding ${id}`,
    description: 'User input reaches SQL query.',
    vulnerabilityCategory: 'Injection',
    severity: 'Critical',
    confidence: 'High',
    verificationStatus: 'Confirmed',
    verificationRationale: 'AST taint trace',
    detectionMethods: ['AST Engine'],
    primaryFile: 'src/app.ts',
    primaryLine: 10,
    evidence: [
      {
        file: 'src/app.ts',
        line: 10,
        snippet: 'db.query(req.body.id)',
        engine: 'AST Engine',
      },
    ],
    userFriendlyExplanation: 'User input reaches SQL query.',
    technicalExplanation: 'Unsanitized parameter concatenated into SQL.',
    attackScenario: 'Attacker injects SQL via req.body.id.',
    potentialImpact: 'Data compromise.',
    recommendedRemediation: 'Use parameterized queries.',
    verificationMethod: 'Static taint analysis',
    perspectives: perspectives.map((p) => ({
      perspective: p,
      categoryCode: 'HT-04',
      categoryName: 'Injection Attacks',
    })),
    references: [],
    affectedComponents: ['src/app.ts'],
    relatedFindingIds: [],
  };
}

function makeMinimalScan(findings: Finding[]): ScanResult {
  const perCounts: Record<ThreatPerspectiveId, number> = {
    hacker: 0,
    user: 0,
    business: 0,
    data: 0,
    infrastructure: 0,
    supply_chain: 0,
  };
  for (const f of findings) {
    const seen = new Set(f.perspectives.map((p) => p.perspective));
    for (const p of seen) perCounts[p] += 1;
  }

  const perspectives = {} as Record<ThreatPerspectiveId, PerspectiveSummary>;
  for (const id of ALL_PERSPECTIVES) {
    perspectives[id] = makePerspectiveSummary(
      id,
      perCounts[id],
      id === 'infrastructure' ? 'Partial (V1 Scope)' : 'Evaluated',
    );
  }

  return {
    scanId: 'scan-test-1',
    createdAt: '2026-11-29T00:00:00Z',
    completedAt: '2026-11-29T00:00:01Z',
    durationMs: 120,
    mode: 'fullstack',
    status: findings.length === 0 ? 'partial' : 'completed',
    aiAvailable: false,
    project: {
      projectName: 'demo-app',
      sourceType: 'sample',
      sourceLabel: 'Built-in sample',
      totalFilesIngested: 5,
      analyzableFiles: 4,
      skippedFiles: 1,
      skippedReasons: ['lockfile'],
      totalBytes: 2048,
      languages: [{ name: 'TypeScript', fileCount: 4, supported: 'full' }],
      frameworks: [{ name: 'Express', layer: 'backend' }],
      databases: [],
      configFiles: [],
      middlewareFiles: [],
      externalIntegrations: [],
      authMechanisms: [],
      routes: [],
      fileOperationCount: 0,
      dependencyCount: 2,
      devDependencyCount: 1,
      lockfiles: [],
      unsupportedEcosystemWarnings: [],
    },
    stages: [],
    engines: [
      {
        id: 'ast-js',
        name: 'JS/TS AST Security Engine',
        layer: 'backend',
        status: 'executed',
        filesAnalyzed: 4,
        findingsProduced: findings.length,
        durationMs: 40,
        notes: 'Completed AST checks.',
      },
      {
        id: 'semgrep-cli',
        name: 'Semgrep CLI',
        layer: 'cross-cutting',
        status: 'unavailable',
        filesAnalyzed: 0,
        findingsProduced: 0,
        durationMs: 0,
        notes: 'Semgrep binary not installed in container.',
      },
    ],
    findings,
    codeQualitySignals: [],
    perspectives,
    severityTotals: {
      Critical: findings.length,
      High: 0,
      Medium: 0,
      Low: 0,
      Informational: 0,
    },
    verificationTotals: {
      Confirmed: findings.length,
      'Strong Evidence': 0,
      'Needs Review': 0,
      'Not Tested': 0,
    },
    coverage: {
      mode: 'fullstack',
      analyzableFilesScanned: 4,
      totalFilesIngested: 5,
      enginesExecuted: 1,
      enginesTotal: 2,
      enginesPartialOrUnavailable: 1,
      testedAreas: ['AST Analysis'],
      untestedOrLimitedAreas: ['Runtime DAST'],
      fileProcessing: {
        totalFilesSeen: 5,
        supportedFilesAnalyzed: 4,
        skippedFiles: 1,
        unsupportedFiles: 0,
        skippedReasons: ['lockfile'],
      },
      engineExecution: {
        totalEngines: 2,
        availableEngines: 1,
        executedEngines: 1,
        partialEngines: 0,
        unavailableEngines: 1,
        skippedEngines: 0,
        failedEngines: 0,
      },
      securityChecks: {
        applicableChecks: 50,
        executedChecks: 48,
        triggeredChecks: findings.length,
        passedChecks: 48 - findings.length,
        notTestedChecks: 2,
        unsupportedChecks: 2,
        denominatorLabel: 'V1 applicable static checks',
      },
      classificationCoverage: ALL_PERSPECTIVES.map((id) => ({
        perspectiveId: id,
        name: id,
        tier: id === 'hacker' || id === 'user' || id === 'business' ? 'primary' : 'secondary',
        implementedCategories: id === 'infrastructure' ? 3 : 10,
        totalCategories: id === 'infrastructure' ? 6 : 10,
        notTestedCategories: id === 'infrastructure' ? 3 : 0,
        status: id === 'infrastructure' ? 'Partial (V1 Scope)' : 'Evaluated',
      })),
    },
    limitations: ['Static analysis does not execute runtime tests.'],
  };
}

describe('coverageTerminology', () => {
  it('replaces ambiguous V1 Full and Partial labels with clear human-readable text and tooltips', () => {
    const evaluated = getPerspectiveCoveragePresentation('Evaluated', 10, 10);
    assert.equal(evaluated.fullLabel, 'Full coverage within current V1 supported rules');
    assert.ok(!evaluated.shortLabel.includes('V1 Full'));
    assert.ok(evaluated.tooltip.includes('10/10'));

    const partial = getPerspectiveCoveragePresentation('Partial (V1 Scope)', 3, 6);
    assert.equal(partial.fullLabel, 'Partial coverage — some categories not evaluated');
    assert.equal(partial.tone, 'partial');
    assert.ok(partial.tooltip.includes('3/6'));

    const skipped = getPerspectiveCoveragePresentation('Skipped for Mode');
    assert.equal(skipped.fullLabel, 'Not tested — outside selected scan scope');
    assert.equal(skipped.tone, 'untested');

    const untested = getPerspectiveCoveragePresentation('Not Tested');
    assert.equal(untested.fullLabel, 'Not tested');
  });

  it('never treats partial, failed or untested coverage as complete', () => {
    const scan = (status: string, failedEngines = 0, notTestedChecks = 0) =>
      ({
        status,
        coverage: {
          engineExecution: { unavailableEngines: 0, partialEngines: 0, failedEngines },
          securityChecks: { notTestedChecks },
        },
      }) as unknown as ScanResult;
    assert.equal(isScanCoverageIncomplete(scan('completed')), false);
    assert.equal(isScanCoverageIncomplete(scan('partial')), true);
    assert.equal(isScanCoverageIncomplete(scan('completed', 1)), true);
    assert.equal(isScanCoverageIncomplete(scan('completed', 0, 1)), true);
  });

  it('produces unambiguous engine status and scan completion labels', () => {
    assert.equal(getEngineStatusPresentation('executed').label, 'Full coverage (V1 rules)');
    assert.equal(getEngineStatusPresentation('unavailable').label, 'Not tested (unavailable)');
    assert.equal(getEngineStatusPresentation('failed').label, 'Analysis incomplete (failed)');

    assert.equal(getScanCompletionPresentation('completed', false).heading, 'Analysis complete');
    assert.equal(
      getScanCompletionPresentation('completed', true).heading,
      'Completed with partial coverage',
    );
    assert.equal(getScanCompletionPresentation('cancelled').heading, 'Scan cancelled');
    assert.equal(getScanCompletionPresentation('failed').heading, 'Analysis failed');
  });

  it('disambiguates unique findings from multi-perspective mappings without ever summing mappings as unique', () => {
    const findings = [
      makeFinding('F-1', ['hacker', 'user', 'business']),
      makeFinding('F-2', ['hacker', 'data']),
      makeFinding('F-3', ['supply_chain']),
    ];
    const scan = makeMinimalScan(findings);
    const consistency = computeFindingCountConsistency(scan);

    assert.equal(consistency.uniqueFindingCount, 3);
    assert.equal(consistency.totalPerspectiveMappings, 6);
    assert.equal(consistency.multiPerspectiveFindingCount, 2);
    assert.equal(consistency.summaryMatchesFindings, true);
    assert.deepEqual(consistency.discrepancies, []);
    assert.ok(consistency.relationshipSummary.includes('3 unique findings'));
    assert.ok(consistency.relationshipSummary.includes('6 perspective associations'));
  });

  it('builds honest zero-finding scope disclosures detailing ran engines, skipped engines, and untested perspectives', () => {
    const scan = makeMinimalScan([]);
    const disclosure = summarizeZeroFindingScope(scan);

    assert.ok(disclosure.filesScannedSummary.includes('4 supported source files analyzed'));
    assert.equal(disclosure.enginesRan.length, 1);
    assert.equal(disclosure.enginesRan[0].name, 'JS/TS AST Security Engine');
    assert.equal(disclosure.enginesSkippedOrUnavailable.length, 1);
    assert.equal(disclosure.enginesSkippedOrUnavailable[0].name, 'Semgrep CLI');
    assert.equal(disclosure.untestedPerspectives.length, 1);
    assert.equal(disclosure.untestedPerspectives[0].perspectiveId, 'infrastructure');
    assert.ok(disclosure.outOfScopeReminder.includes('does not guarantee complete security'));
  });

  it('paginates findings cleanly across pages and ALL mode', () => {
    const items = Array.from({ length: 62 }, (_, i) => i + 1);
    const p1 = paginateItems(items, 1, 25);
    assert.equal(p1.pageItems.length, 25);
    assert.equal(p1.totalPages, 3);
    assert.equal(p1.startIndex, 1);
    assert.equal(p1.endIndex, 25);

    const p3 = paginateItems(items, 3, 25);
    assert.equal(p3.pageItems.length, 12);
    assert.equal(p3.startIndex, 51);
    assert.equal(p3.endIndex, 62);

    const clamped = paginateItems(items, 99, 25);
    assert.equal(clamped.currentPage, 3);

    const all = paginateItems(items, 2, 'ALL');
    assert.equal(all.pageItems.length, 62);
    assert.equal(all.totalPages, 1);
  });
});
