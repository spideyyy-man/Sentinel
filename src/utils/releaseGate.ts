import type { ScanResult } from '../../shared/types';

export type ReleaseGateStatus = 'blocked' | 'review-required' | 'no-blockers-detected';

export function evaluateReleaseGate(scan: Pick<ScanResult, 'status' | 'findings' | 'coverage'>) {
  const serious = scan.findings.filter(f => f.severity === 'Critical' || f.severity === 'High');
  const blockers = serious.filter(f => f.verificationStatus === 'Confirmed' || f.verificationStatus === 'Strong Evidence').length;
  const unresolved = scan.findings.filter(f => f.verificationStatus === 'Needs Review' || f.verificationStatus === 'Not Tested').length;
  const e = scan.coverage?.engineExecution;
  const checks = scan.coverage?.securityChecks;
  const zeroCount = (v: unknown) => typeof v === 'number' && Number.isSafeInteger(v) && v === 0;
  const incomplete = scan.status !== 'completed' || !e || !checks ||
    !zeroCount(e.unavailableEngines) || !zeroCount(e.partialEngines) ||
    !zeroCount(e.failedEngines) || !zeroCount(checks.notTestedChecks) ||
    !zeroCount(checks.unsupportedChecks);
  const status: ReleaseGateStatus = blockers > 0 ? 'blocked' :
    incomplete || unresolved > 0 || serious.length > 0 ? 'review-required' : 'no-blockers-detected';
  return { status, blockers, unresolved, incomplete };
}
