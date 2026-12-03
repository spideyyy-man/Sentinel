import type { Finding, ScanResult } from './types';
import { compareDependencyInventories } from './inventoryComparison';
import { compareAssessedSnapshots } from './snapshotIdentity';
export const REVIEW_STATES = ['unreviewed','reviewed','remediation-planned','needs-follow-up'] as const;
export type ReviewState = typeof REVIEW_STATES[number];
export const REVIEW_REASONS = ['not-reviewed','evidence-reviewed','fix-planned','more-evidence-needed'] as const;
export type ReviewReason = typeof REVIEW_REASONS[number];
export interface FindingReview { state: ReviewState; reason: ReviewReason; reviewedAt: string }
export const REVIEW_REASON: Record<ReviewState, ReviewReason> = {
  unreviewed:'not-reviewed', reviewed:'evidence-reviewed', 'remediation-planned':'fix-planned', 'needs-follow-up':'more-evidence-needed',
};
export function parseReviewState(input: unknown): ReviewState | null {
  return typeof input === 'string' && REVIEW_STATES.includes(input as ReviewState) ? input as ReviewState : null;
}
/** Append-only within the lifetime of a finding; never silently evict old annotations. */
export function appendFindingReview(finding: Finding, review: FindingReview): Finding {
  const reviewHistory = [...(finding.reviewHistory ?? (finding.review ? [finding.review] : []))];
  if (reviewHistory.length >= 200) throw new Error('Review history capacity reached.');
  reviewHistory.push(review);
  return { ...finding, review, reviewHistory };
}
export function compareScanFindings(current: ScanResult, baseline: ScanResult) {
  const comparable = current.scanId !== baseline.scanId && current.project.projectName === baseline.project.projectName &&
    current.project.sourceType === baseline.project.sourceType && current.mode === baseline.mode &&
    (current.languageMode ?? 'auto') === (baseline.languageMode ?? 'auto') &&
    ['completed','partial'].includes(current.status) && ['completed','partial'].includes(baseline.status);
  if (!comparable) return null;
  const keys = (fs: Finding[]) => new Set(fs.map(f => f.fingerprint).filter(Boolean));
  const before = keys(baseline.findings), after = keys(current.findings);
  const inventory = compareDependencyInventories(current, baseline);
  const incompleteCoverage = (scan: ScanResult) => {
    const e = scan.coverage?.engineExecution, c = scan.coverage?.securityChecks;
    return scan.status !== 'completed' || !e || !c ||
      [e.unavailableEngines,e.partialEngines,e.failedEngines,c.notTestedChecks,c.unsupportedChecks].some(n => n !== 0);
  };
  return {
    matched: [...after].filter(k => before.has(k)).length,
    newlyObserved: [...after].filter(k => !before.has(k)).length,
    notObserved: [...before].filter(k => !after.has(k)).length,
    incomplete: incompleteCoverage(current) || incompleteCoverage(baseline),
    ...(inventory ? { inventory } : {}),
    ...(current.project.assessedSnapshot || baseline.project.assessedSnapshot ? {
      snapshotComparison: compareAssessedSnapshots(current.project.assessedSnapshot, baseline.project.assessedSnapshot),
    } : {}),
  };
}
