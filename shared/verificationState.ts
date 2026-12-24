import type { ScanResult, ScanStatus } from './types';
import { REASSESS_AFTER_MS } from './evidenceAge';
import { compareAssessedSnapshots } from './snapshotIdentity';

/** Bump whenever scanner behaviour or rules change: older evidence then needs reassessment. */
export const SCANNER_VERSION = 'sentinel-static-v2';

export type VerificationState =
  | 'not-scanned' | 'queued' | 'running' | 'completed' | 'findings-need-review'
  | 'current' | 'stale' | 'reassessment-required' | 'partial' | 'failed' | 'unsupported';

/** Not listed as a required check. Its absence still makes the scan status partial, so it never reads as current. */
const OPTIONAL_CHECKS = new Set(['external-semgrep-gitleaks']);

export interface VerificationRecord {
  scanId: string | null;
  state: VerificationState;
  reasons: string[];
  sourceFingerprint: string | null;
  assessedAt: string | null;
  expiresAt: string | null;
  scannerVersion: string | null;
  advisory: { status: 'queried' | 'not-applicable' | 'unavailable'; checkedAt: string | null };
  coverage: { filesAnalyzed: number; filesSkipped: number; checksExecuted: number; checksApplicable: number } | null;
  unavailableChecks: { id: string; status: string; required: boolean }[];
  findingsAwaitingReview: number;
  reassessmentRequired: boolean;
}

/**
 * Local evidence state, not a certificate. "current" means recent, complete, same scanner version;
 * it never says the live folder is unchanged.
 */
export function deriveVerification(
  input: { scanId?: string; status?: ScanStatus; result?: ScanResult },
  now = Date.now(),
): VerificationRecord {
  const { status, result } = input;
  const record: VerificationRecord = {
    scanId: input.scanId ?? result?.scanId ?? null,
    state: 'not-scanned',
    reasons: [],
    sourceFingerprint: null,
    assessedAt: null,
    expiresAt: null,
    scannerVersion: null,
    advisory: { status: 'unavailable', checkedAt: null },
    coverage: null,
    unavailableChecks: [],
    findingsAwaitingReview: 0,
    reassessmentRequired: false,
  };
  const end = (state: VerificationState): VerificationRecord => ({
    ...record,
    state,
    reassessmentRequired: ['completed', 'stale', 'reassessment-required', 'partial', 'failed', 'unsupported'].includes(state),
  });

  if (!status) return end('not-scanned');
  if (status === 'queued') return end('queued');
  if (status === 'initializing' || status === 'running' || status === 'cancelling') return end('running');
  const coverage = result?.coverage;
  if (status !== 'completed' && status !== 'partial') {
    record.reasons.push('scan-' + status);
    return end('failed');
  }
  if (!result || !coverage?.fileProcessing || !coverage.securityChecks || !Array.isArray(result.engines)) {
    record.reasons.push('result-unavailable');
    return end('failed');
  }

  const identity = result.project?.assessedSnapshot;
  if (identity && compareAssessedSnapshots(identity, identity) === 'matching-ingested-text') {
    record.sourceFingerprint = identity.digest;
  }
  const completed = Date.parse(result.completedAt);
  const validTime = Number.isFinite(completed) && completed <= now;
  record.scannerVersion = coverage.scannerVersion ?? null;
  record.coverage = {
    filesAnalyzed: coverage.fileProcessing.supportedFilesAnalyzed,
    filesSkipped: coverage.fileProcessing.skippedFiles,
    checksExecuted: coverage.securityChecks.executedChecks,
    checksApplicable: coverage.securityChecks.applicableChecks,
  };
  record.findingsAwaitingReview = result.findings.filter(
    f => !f.review || f.review.state === 'unreviewed' || f.review.state === 'needs-follow-up',
  ).length;

  const hasJsTs = !!coverage.languageSelection?.detectedLanguages.some(
    l => l.id === 'javascript_typescript' && l.sourceFiles > 0,
  );
  record.unavailableChecks = result.engines
    .filter(e => e.status !== 'executed')
    // A skipped engine with nothing to analyze (no manifest, no such language) is not a gap.
    .filter(e => e.status !== 'skipped' || e.id === 'python-ast-taint' || e.id === 'layer1-secrets-config' ||
      OPTIONAL_CHECKS.has(e.id) || (hasJsTs && (e.id === 'layer2-ts-ast' || e.id === 'layer3-taint')))
    .map(e => ({ id: e.id, status: e.status, required: !OPTIONAL_CHECKS.has(e.id) }));

  // Advisories are queried live during the scan; Python lookups record their own time.
  const osv = result.engines.find(e => e.id === 'layer4-osv');
  const python = (result.project?.dependencyInventories ?? []).filter(i => i.ecosystem === 'pypi' && i.entries.length);
  const lookupMissing = python.some(i => i.advisoryLookup?.mode !== 'online_osv' || !i.advisoryLookup.completed);
  const times = python.map(i => Date.parse(i.advisoryLookup?.checkedAt ?? '')).filter(Number.isFinite);
  if (!osv || osv.status === 'partial' || osv.status === 'failed' || osv.status === 'unavailable' || lookupMissing) {
    record.advisory = { status: 'unavailable', checkedAt: null };
  } else if (osv.status === 'skipped' && !python.length) {
    record.advisory = { status: 'not-applicable', checkedAt: null };
  } else if (validTime) {
    record.advisory = { status: 'queried', checkedAt: new Date(Math.min(completed, ...times)).toISOString() };
  }

  if (validTime) {
    record.assessedAt = new Date(completed).toISOString();
    const oldest = record.advisory.checkedAt ? Date.parse(record.advisory.checkedAt) : completed;
    record.expiresAt = new Date(Math.min(completed, oldest) + REASSESS_AFTER_MS).toISOString();
  }

  const analysis = coverage.analysisCompleteness;
  const gaps: string[] = [];
  if (status === 'partial' || result.status !== 'completed') gaps.push('scan-partial');
  if (record.unavailableChecks.some(c => c.required)) gaps.push('required-check-not-completed');
  if (record.advisory.status === 'unavailable') gaps.push('advisory-data-unavailable');
  if (!analysis || analysis.filesParsedUnsuccessfully > 0 || analysis.filesPartiallyAnalyzed > 0 ||
      analysis.flowsSkippedDueToBudgets > 0) gaps.push('analysis-incomplete');

  const outdated: string[] = [];
  if (record.scannerVersion !== SCANNER_VERSION) outdated.push('scanner-version-changed-or-unrecorded');
  if (!validTime) outdated.push('assessment-time-unavailable');
  const expired = validTime && now - completed >= REASSESS_AFTER_MS;
  if (!expired && record.advisory.checkedAt && now - Date.parse(record.advisory.checkedAt) >= REASSESS_AFTER_MS) {
    outdated.push('advisory-data-expired');
  }

  const languages = result.project?.languages ?? [];
  const unsupported = !(record.coverage.filesAnalyzed > 0) || !(record.coverage.checksExecuted > 0) ||
    (languages.length > 0 && languages.every(l => l.supported === 'unsupported'));

  record.reasons = [
    ...(unsupported ? ['nothing-supported-to-analyze'] : []),
    ...outdated,
    ...(expired ? ['evidence-expired'] : []),
    ...gaps,
    ...(record.findingsAwaitingReview ? ['findings-await-review'] : []),
    ...(record.sourceFingerprint ? [] : ['source-fingerprint-unavailable']),
  ];
  if (unsupported) return end('unsupported');
  if (outdated.length) return end('reassessment-required');
  if (expired) return end('stale');
  if (gaps.length) return end('partial');
  if (record.findingsAwaitingReview) return end('findings-need-review');
  return end(record.sourceFingerprint ? 'current' : 'completed');
}
