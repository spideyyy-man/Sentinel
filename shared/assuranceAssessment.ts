import type { ScanResult } from './types';

/** Local readiness assessment only. It never issues a security certificate. */
export type AssuranceReadiness = 'blocked' | 'incomplete' | 'review-required' | 'ready-for-independent-review';
export interface AssuranceAssessment {
  policyVersion: 'assurance-readiness-v1';
  readiness: AssuranceReadiness;
  verified: false;
  reasons: string[];
  requiredExternalEvidence: string[];
}

export function assessAssurance(scan: Pick<ScanResult,'status'|'findings'|'coverage'>): AssuranceAssessment {
  const reasons: string[] = [];
  const count = (n: unknown) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
  const zero = (n: unknown) => count(n) && n === 0;
  const positive = (n: unknown) => count(n) && Number(n) > 0;
  const e = scan.coverage?.engineExecution;
  const f = scan.coverage?.fileProcessing;
  const c = scan.coverage?.securityChecks;
  const a = scan.coverage?.analysisCompleteness;
  const findings = Array.isArray(scan.findings) ? scan.findings : null;
  if (scan.status !== 'completed') reasons.push('scan-not-completed');
  if (!e || !positive(e.totalEngines) || e.executedEngines !== e.totalEngines ||
      e.availableEngines !== e.totalEngines || ![e.partialEngines,e.unavailableEngines,e.skippedEngines,e.failedEngines].every(zero)) {
    reasons.push('engine-coverage-incomplete');
  }
  if (!f || !positive(f.totalFilesSeen) || f.supportedFilesAnalyzed !== f.totalFilesSeen ||
      !zero(f.skippedFiles) || !zero(f.unsupportedFiles)) {
    reasons.push('file-coverage-incomplete');
  }
  if (!c || !positive(c.applicableChecks) || c.executedChecks !== c.applicableChecks ||
      !zero(c.notTestedChecks) || !zero(c.unsupportedChecks) || !count(c.triggeredChecks) ||
      !count(c.passedChecks) || c.triggeredChecks + c.passedChecks !== c.executedChecks) {
    reasons.push('check-coverage-incomplete');
  }
  if (!a || !positive(a.filesDiscovered) || a.filesFullyAnalyzed !== a.filesDiscovered ||
      ![a.filesFiltered,a.filesParsedUnsuccessfully,a.filesPartiallyAnalyzed,a.modulesUnresolved,a.flowsSkippedDueToBudgets].every(zero) ||
      !Array.isArray(a.budgetExhaustionReasons) || a.budgetExhaustionReasons.length !== 0) {
    reasons.push('analysis-completeness-unestablished');
  }
  if (!Array.isArray(scan.coverage?.untestedOrLimitedAreas) || scan.coverage.untestedOrLimitedAreas.length) {
    reasons.push('scope-limitations-present-or-unknown');
  }
  if (!findings) reasons.push('finding-data-unavailable');
  const blocked = findings?.some(x => (x.severity === 'High' || x.severity === 'Critical') &&
    (x.verificationStatus === 'Confirmed' || x.verificationStatus === 'Strong Evidence')) ?? false;
  const review = !!findings?.length;
  const incomplete = reasons.length > 0;
  if (blocked) reasons.push('serious-evidence-backed-findings');
  if (review) reasons.push('findings-require-independent-disposition');
  return {
    policyVersion:'assurance-readiness-v1',
    readiness:blocked?'blocked':incomplete?'incomplete':review?'review-required':'ready-for-independent-review',
    verified:false,
    reasons,
    requiredExternalEvidence:[
      'Exact assessed version and scope binding',
      'Independent assessment and documented limitations',
      'Human approval of remediation and release evidence',
    ],
  };
}
