import type { ScanResult } from './types';
import { compareAssessedSnapshots } from './snapshotIdentity';

export const REASSESS_AFTER_MS = 24 * 60 * 60 * 1000;
export type EvidenceAge = 'expired' | 'recent-historical' | 'unavailable' | 'incomplete';

/** Age is not freshness: even recent evidence does not describe the live folder. */
export function assessEvidenceAge(scan: Pick<ScanResult,'status'|'completedAt'|'project'>, now = Date.now()) {
  const completed = typeof scan.completedAt === 'string' ? Date.parse(scan.completedAt) : NaN;
  const identity = scan.project?.assessedSnapshot;
  const validTime = Number.isFinite(now) && Number.isFinite(completed) && completed <= now;
  const ageMs = validTime ? now - completed : null;
  let status: EvidenceAge;
  if (scan.status !== 'completed') status = 'incomplete';
  else if (!validTime || compareAssessedSnapshots(identity,identity) !== 'matching-ingested-text') status = 'unavailable';
  else status = ageMs! >= REASSESS_AFTER_MS ? 'expired' : 'recent-historical';
  return {
    status, ageMs,
    reassessmentDue: status !== 'recent-historical',
    policyHours: 24,
    liveFolderFreshness: 'unknown' as const,
    verified: false as const,
  };
}
