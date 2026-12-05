/** Aggregate local identifier of admitted text, not a certificate or complete folder hash. */
export interface AssessedSnapshotIdentity {
  format: 'sentinel-ingested-text-v1';
  digest: string;
  includedFiles: number;
  reportedFilesSeen: number;
  reportedSkippedFiles: number;
}
export type SnapshotComparison = 'matching-ingested-text' | 'different-ingested-text' | 'scope-differs' | 'unavailable';

function valid(value: AssessedSnapshotIdentity | undefined): value is AssessedSnapshotIdentity {
  return !!value && value.format === 'sentinel-ingested-text-v1' &&
    typeof value.digest === 'string' && /^[0-9a-f]{64}$/.test(value.digest) &&
    [value.includedFiles,value.reportedFilesSeen,value.reportedSkippedFiles].every(n=>Number.isSafeInteger(n)&&n>=0) &&
    value.includedFiles > 0 && value.reportedFilesSeen >= value.includedFiles;
}
/** Historical comparison only; cannot establish whether a live folder is unchanged. */
export function compareAssessedSnapshots(a?: AssessedSnapshotIdentity,b?: AssessedSnapshotIdentity): SnapshotComparison {
  if (!valid(a)||!valid(b)) return 'unavailable';
  if (a.reportedSkippedFiles !== b.reportedSkippedFiles || a.reportedFilesSeen !== b.reportedFilesSeen ||
      a.includedFiles !== b.includedFiles) return 'scope-differs';
  return a.digest===b.digest?'matching-ingested-text':'different-ingested-text';
}

/** Aggregate fingerprint of a losslessly represented folder upload. */
export interface MonitorContentIdentity {
  format: 'sentinel-monitor-content-v1';
  digest: string;
  files: number;
  bytes: number;
}
