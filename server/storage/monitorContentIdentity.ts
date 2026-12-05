import { createHash } from 'node:crypto';
import type { IngestionResult } from '../../shared/types';

export interface MonitorContentIdentity {
  format: 'sentinel-monitor-content-v1';
  digest: string;
  files: number;
  bytes: number;
}

/** Match the monitor's depth-first lexicographic ordering by path component. */
function comparePaths(a: string, b: string): number {
  const left=a.split('/'), right=b.split('/');
  for(let i=0;i<Math.min(left.length,right.length);i++) {
    if(left[i]!==right[i]) return left[i]<right[i]?-1:1;
  }
  return left.length-right.length;
}

/** Only unskipped folder ingestions with losslessly represented UTF-8 are eligible.
 * The digest is aggregate scoped content evidence, not a root identity or certificate.
 */
export function identifyMonitorContent(input: IngestionResult): MonitorContentIdentity | undefined {
  if(input.sourceType!=='folder' || !input.files.length || input.skippedFiles!==0 ||
      input.totalFilesSeen!==input.files.length || input.skippedReasons.length!==0) return undefined;
  const files=[...input.files].sort((a,b)=>comparePaths(a.path,b.path));
  const seen=new Set<string>(), hash=createHash('sha256');
  let bytes=0;
  for(const file of files) {
    if(typeof file.path!=='string'||file.path.includes('\\')||file.path.includes('\0')||
      file.path.split('/').some(p=>!p||p==='.'||p==='..')||seen.has(file.path)||
      typeof file.content!=='string'||file.content.includes('\uFFFD')) return undefined;
    const parts=file.path.split('/');
    if(parts.slice(0,-1).some(p=>['.git','node_modules','dist'].includes(p.toLowerCase()))) return undefined;
    const data=Buffer.from(file.content,'utf8');
    if(data.toString('utf8')!==file.content||file.size!==data.length) return undefined;
    seen.add(file.path);bytes+=data.length;
    hash.update(JSON.stringify([file.path,data.length,createHash('sha256').update(data).digest('hex')])+'\n');
  }
  if(!Number.isSafeInteger(bytes)||bytes!==input.totalBytes) return undefined;
  return {format:'sentinel-monitor-content-v1',digest:hash.digest('hex'),files:files.length,bytes};
}
