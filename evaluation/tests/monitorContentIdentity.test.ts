import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { identifyMonitorContent } from '../../server/storage/monitorContentIdentity';
import { identifyIngestedSnapshot } from '../../server/storage/snapshotIdentity';
import { buildAssuranceReport } from '../../shared/assuranceReport';
import { observeFolder, compareScanObservation, MAX_AGE_MS } from '../../scripts/folder-monitor.mjs';
import type { IngestionResult, ScanResult } from '../../shared/types';

function ingestion(): IngestionResult {
  const files=[{path:'a.txt',content:'hello\n'},{path:'a/nested.txt',content:'nested'},{path:'a-/file.txt',content:'தமிழ்'}].map(f=>({...f,size:Buffer.byteLength(f.content)}));
  return {projectName:'fixture',sourceType:'folder',sourceLabel:'fixture',files,totalFilesSeen:files.length,skippedFiles:0,skippedReasons:[],totalBytes:files.reduce((n,f)=>n+f.size,0)};
}
function report(input: IngestionResult, at: string) {
  const scan={status:'completed',completedAt:at,findings:[],project:{sourceType:'folder',assessedSnapshot:identifyIngestedSnapshot(input,'test-workspace'),monitorContent:identifyMonitorContent(input)}} as unknown as ScanResult;
  return buildAssuranceReport(scan);
}
test('monitor-compatible content identity matches actual folder observations, including nested ordering and UTF-8',async()=>{
  const input=ingestion(), root=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-scan-link-'));
  try {
    for(const file of input.files){const target=path.join(root,file.path);await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,file.content);}
    const current=await observeFolder(root), r=report(input,current.observedAt);
    assert.equal(r.monitorContent?.digest,current.digest);
    assert.equal(compareScanObservation(r,current).status,'matching-scoped-content');
    assert.equal(compareScanObservation(r,current).queueResolutionAllowed,false);
    assert.equal(compareScanObservation(r,current).verified,false);
    await fs.writeFile(path.join(root,'a.txt'),'modified');
    assert.equal(compareScanObservation(r,await observeFolder(root)).status,'different-scoped-content');
  }finally{await fs.rm(root,{recursive:true,force:true});}
});
test('skipped files, lossily decoded text, non-folder input and duplicate paths are ineligible',()=>{
  const a=ingestion();
  assert.equal(identifyMonitorContent({...a,skippedFiles:1}),undefined);
  assert.equal(identifyMonitorContent({...a,totalFilesSeen:a.totalFilesSeen+1}),undefined);
  assert.equal(identifyMonitorContent({...a,sourceType:'zip'}),undefined);
  const b=ingestion();b.files[0].content='\uFFFD';assert.equal(identifyMonitorContent(b),undefined);
  const c=ingestion();c.files[1].path=c.files[0].path;assert.equal(identifyMonitorContent(c),undefined);
  const d=ingestion();d.files[0].path='node_modules/a.txt';assert.equal(identifyMonitorContent(d),undefined);
});
test('legacy and partial evidence never authorizes matching; age policy applies to matching bytes',()=>{
  const input=ingestion(), m=identifyMonitorContent(input)!;
  const now=Date.now(), t=new Date(now-MAX_AGE_MS).toISOString(), r=report(input,t);
  const current={format:'sentinel-folder-observation-v1',observedAt:new Date(now).toISOString(),rootId:'a'.repeat(64),digest:m.digest,files:m.files,bytes:m.bytes,dependencyDigest:'b'.repeat(64),dependencyFiles:0,excludedDirectories:0};
  assert.equal(compareScanObservation(r,current,now).status,'expired-scan-evidence');
  assert.equal(compareScanObservation({...r,monitorContent:null},current,now).status,'unavailable');
  assert.equal(compareScanObservation({...r,identity:{...r.identity,reportedSkippedFiles:1}},current,now).status,'unavailable');
  const partial=buildAssuranceReport({status:'partial',completedAt:t,findings:[],project:{sourceType:'folder',assessedSnapshot:identifyIngestedSnapshot(input,'test-workspace'),monitorContent:m}} as unknown as ScanResult);
  assert.equal(partial.monitorContent,null);
});
