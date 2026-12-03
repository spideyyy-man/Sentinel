import { createHash } from 'node:crypto';
import type { IngestionResult } from '../../shared/types';
import type { AssessedSnapshotIdentity } from '../../shared/snapshotIdentity';

/** No source contents, paths or per-file hashes are retained by this record.
 * Workspace domain separation is not encryption or a privacy guarantee.
 */
export function identifyIngestedSnapshot(ingestion: IngestionResult, workspaceId: string): AssessedSnapshotIdentity | undefined {
  if (!workspaceId || !ingestion.files.length ||
      ![ingestion.totalFilesSeen,ingestion.skippedFiles].every(n=>Number.isSafeInteger(n)&&n>=0) ||
      ingestion.totalFilesSeen<ingestion.files.length) return undefined;
  const files=[...ingestion.files].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
  const hash=createHash('sha256');
  hash.update(JSON.stringify(['sentinel-ingested-text-v1',workspaceId,ingestion.sourceType])+'\n');
  let previous:string|undefined;
  for (const file of files) {
    if (typeof file.path!=='string'||!file.path||typeof file.content!=='string'||file.path===previous) return undefined;
    previous=file.path;
    hash.update(JSON.stringify([file.path,file.content])+'\n');
  }
  return {format:'sentinel-ingested-text-v1',digest:hash.digest('hex'),includedFiles:files.length,
    reportedFilesSeen:ingestion.totalFilesSeen,reportedSkippedFiles:ingestion.skippedFiles};
}
