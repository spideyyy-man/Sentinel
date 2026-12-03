import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type { IngestionResult, ScanResult } from '../../shared/types';
import { identifyIngestedSnapshot } from '../../server/storage/snapshotIdentity';
import { compareAssessedSnapshots } from '../../shared/snapshotIdentity';
import { compareScanFindings } from '../../shared/findingReview';
import { SqliteScanRepository } from '../../server/storage/scanRepository';

const fixture=():IngestionResult=>({
  projectName:'synthetic-snapshot',sourceType:'folder',sourceLabel:'Synthetic text',
  files:[{path:'a.txt',content:'hello',size:5},{path:'b.txt',content:'world',size:5}],
  totalFilesSeen:2,skippedFiles:0,skippedReasons:[],totalBytes:10,
});
const identity=(i=fixture())=>identifyIngestedSnapshot(i,'synthetic-owner')!;
test('snapshot identity is deterministic across input enumeration orders',()=>{
  const input=fixture(), first=identity(input);
  assert.deepEqual(identity({...input,files:[...input.files].reverse()}),first);
  assert.equal(compareAssessedSnapshots(first,first),'matching-ingested-text');
  assert.match(first.digest,/^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(first).includes('hello'));
  assert.ok(!JSON.stringify(first).includes('a.txt'));
});
test('changes in admitted text or paths produce different identifiers',()=>{
  const input=fixture(), before=identity(input);
  for(const change of [{...input.files[0],content:'Hello'},{...input.files[0],path:'renamed.txt'}]){
    const after=identity({...input,files:[change,input.files[1]]});
    assert.equal(compareAssessedSnapshots(after,before),'different-ingested-text');
  }
  assert.notEqual(identifyIngestedSnapshot(input,'another-owner')?.digest,before.digest);
});
test('incomplete scope and absent identity are not treated as matching',()=>{
  const input=fixture(), before=identity(input);
  assert.equal(compareAssessedSnapshots(identity({...input,totalFilesSeen:3,skippedFiles:1}),before),'scope-differs');
  assert.equal(compareAssessedSnapshots(undefined,before),'unavailable');
  assert.equal(compareAssessedSnapshots({...before,digest:'invalid'},before),'unavailable');
  assert.equal(identifyIngestedSnapshot({...input,files:[input.files[0],input.files[0]]},'owner'),undefined);
  assert.equal(identifyIngestedSnapshot({...input,files:[]},'owner'),undefined);
});
function result(id:string, snapshot=identity()):ScanResult {
  const now=new Date().toISOString();
  return {scanId:id,status:'partial',mode:'fullstack',createdAt:now,completedAt:now,durationMs:1,
    project:{projectName:'synthetic-snapshot',sourceType:'folder',assessedSnapshot:snapshot},
    findings:[],stages:[],coverage:{},engines:[],perspectives:{},severityTotals:{},verificationTotals:{},codeQualitySignals:[],limitations:[],aiAvailable:false} as unknown as ScanResult;
}
test('scan comparison provides historical identity without inheriting approval',()=>{
  const a=result('a'),b=result('b');
  assert.equal(compareScanFindings(a,b)?.snapshotComparison,'matching-ingested-text');
  b.project.assessedSnapshot=undefined;
  assert.equal(compareScanFindings(a,b)?.snapshotComparison,'unavailable');
  assert.equal(compareScanFindings(a,a),null);
});
test('snapshot identity survives SQLite reopen as project metadata',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sentinel-snapshot-'));
  const db=path.join(dir,'test.sqlite');
  let repo=new SqliteScanRepository(db);
  try{
    const owner=await repo.getOrCreateWorkspaceByTokenHash('synthetic-snapshot-owner');
    const id=crypto.randomUUID(), snapshot=identity();
    await repo.createScan({scanId:id,ownerWorkspaceId:owner,projectName:'synthetic-snapshot',sourceType:'folder',mode:'fullstack',stages:[]});
    await repo.saveScanResult(id,result(id,snapshot));
    await repo.close();repo=new SqliteScanRepository(db);
    assert.deepEqual((await repo.getScan(id))?.result?.project.assessedSnapshot,snapshot);
  }finally{await repo.close();fs.rmSync(dir,{recursive:true,force:true})}
});
