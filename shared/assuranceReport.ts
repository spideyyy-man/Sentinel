import type { ScanResult } from './types';
import { assessEvidenceAge } from './evidenceAge';
import { assessAssurance } from './assuranceAssessment';
import { compareAssessedSnapshots } from './snapshotIdentity';

const numberOrUnknown = (n: unknown): number | null =>
  typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 ? n : null;
const dateOrUnknown = (s: unknown): string | null => {
  if (typeof s !== 'string' || !Number.isFinite(Date.parse(s))) return null;
  return new Date(s).toISOString();
};

/** Aggregate evidence for local review, not a signed or independent assessment. */
export function buildAssuranceReport(scan: ScanResult) {
  const assessment = assessAssurance(scan);
  const e = scan.coverage?.engineExecution, f = scan.coverage?.fileProcessing;
  const c = scan.coverage?.securityChecks, a = scan.coverage?.analysisCompleteness;
  const snapshot = scan.project?.assessedSnapshot;
  const identity = snapshot && compareAssessedSnapshots(snapshot,snapshot) === 'matching-ingested-text'
    ? {format:snapshot.format,digest:snapshot.digest,includedFiles:snapshot.includedFiles,
        reportedFilesSeen:snapshot.reportedFilesSeen,reportedSkippedFiles:snapshot.reportedSkippedFiles}
    : null;
  const m = scan.project?.monitorContent;
  const monitorContent = scan.status === 'completed' && scan.project?.sourceType === 'folder' && identity &&
    identity.reportedSkippedFiles === 0 && identity.includedFiles === identity.reportedFilesSeen &&
    m?.format === 'sentinel-monitor-content-v1' && typeof m.digest === 'string' && /^[a-f0-9]{64}$/.test(m.digest) &&
    m.files === identity.includedFiles && Number.isSafeInteger(m.bytes) && m.bytes >= 0
    ? {format:m.format,digest:m.digest,files:m.files,bytes:m.bytes} : null;
  return {
    format:'sentinel-assurance-evidence-v1',
    assessedAt:dateOrUnknown(scan.completedAt),
    assessment,
    identity,
    monitorContent,
    freshness:'unknown-current-folder',
    evidenceAge:assessEvidenceAge(scan),
    scope:'Recorded ingested text and local reported coverage only; not a live folder or deployment assessment.',
    coverage:{
      engines:{total:numberOrUnknown(e?.totalEngines),executed:numberOrUnknown(e?.executedEngines),
        available:numberOrUnknown(e?.availableEngines),partial:numberOrUnknown(e?.partialEngines),
        skipped:numberOrUnknown(e?.skippedEngines),unavailable:numberOrUnknown(e?.unavailableEngines),failed:numberOrUnknown(e?.failedEngines)},
      files:{seen:numberOrUnknown(f?.totalFilesSeen),analyzed:numberOrUnknown(f?.supportedFilesAnalyzed),
        skipped:numberOrUnknown(f?.skippedFiles),unsupported:numberOrUnknown(f?.unsupportedFiles)},
      checks:{applicable:numberOrUnknown(c?.applicableChecks),executed:numberOrUnknown(c?.executedChecks),
        triggered:numberOrUnknown(c?.triggeredChecks),passed:numberOrUnknown(c?.passedChecks),
        notTested:numberOrUnknown(c?.notTestedChecks),unsupported:numberOrUnknown(c?.unsupportedChecks)},
      analysis:{discovered:numberOrUnknown(a?.filesDiscovered),fullyAnalyzed:numberOrUnknown(a?.filesFullyAnalyzed),
        partiallyAnalyzed:numberOrUnknown(a?.filesPartiallyAnalyzed),parseFailures:numberOrUnknown(a?.filesParsedUnsuccessfully),
        filtered:numberOrUnknown(a?.filesFiltered),unresolvedModules:numberOrUnknown(a?.modulesUnresolved),
        budgetLimitedFlows:numberOrUnknown(a?.flowsSkippedDueToBudgets)},
      limitedAreas:Array.isArray(scan.coverage?.untestedOrLimitedAreas)?scan.coverage.untestedOrLimitedAreas.length:null,
    },
    independentReview:{status:'not-performed',reviewer:null,decision:null,reviewedAt:null,evidenceReference:null},
    limitations:[
      'Null counters are unknown, not zero. Denominators can differ between coverage categories.',
      'The identifier excludes unadmitted files and cannot establish current folder freshness.',
      'Local review annotations do not establish remediation or approval.',
      'Unsigned evidence record. No verification certificate issued.',
      'Review before sharing; the aggregate identifier is not a confidentiality guarantee.',
    ],
  };
}
