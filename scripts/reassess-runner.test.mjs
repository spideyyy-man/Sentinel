import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { MonitoringHistory } from './monitor-history.mjs';
import { ReassessmentAttempts,runWorker,MAX_ATTEMPTS } from './reassess-runner.mjs';
import { observeFolder } from './folder-monitor.mjs';

const root='a'.repeat(64), other='b'.repeat(64), t='2026-12-05T12:00:00Z';
const change={status:'changed',reassessmentRequired:true,verified:false,contentChanged:true,dependenciesChanged:false};
test('claims require a queued folder and block concurrent attempts',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    const a=new ReassessmentAttempts(h.db);
    assert.throws(()=>a.claim(root));
    h.record(root,t,change);h.record(other,t,change);
    const claim=a.claim(root);
    assert.throws(()=>a.claim(root));assert.throws(()=>a.claim(other));
    a.finish(claim,'failed');
    const retry=a.claim(root);a.finish(retry,'cancelled');
    assert.equal(a.list(root).length,2);
    assert.equal(h.summary().pendingReassessments,2);
  }finally{h.close();}
});
test('retry budget and terminal evidence checks preserve unresolved requests',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    h.record(root,t,change);const a=new ReassessmentAttempts(h.db);
    for(let i=0;i<MAX_ATTEMPTS;i++){
      const c=a.claim(root);
      assert.throws(()=>a.finish(c,'completed',{verified:true}));
      a.finish(c,'failed');
    }
    assert.throws(()=>a.claim(root));
    assert.equal(h.summary().pendingReassessments,1);
    h.record(root,t,change);const next=a.claim(root);
    a.finish(next,'timed-out');assert.equal(a.list(root).length,MAX_ATTEMPTS+1);
  }finally{h.close();}
});
test('interrupted persistent running attempt blocks another claim after reopen',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-attempt-'));
  let h;
  try{
    const file=path.join(dir,'history.sqlite');
    h=new MonitoringHistory(file);h.record(root,t,change);new ReassessmentAttempts(h.db).claim(root);h.close();h=undefined;
    h=new MonitoringHistory(file);assert.throws(()=>new ReassessmentAttempts(h.db).claim(root));
  }finally{h?.close();await fs.rm(dir,{recursive:true,force:true});}
});
test('pre-cancelled worker starts no process',async()=>{
  const controller=new AbortController();controller.abort();
  assert.deepEqual(await runWorker('not-a-folder',root,{signal:controller.signal}),{status:'cancelled'});
});
test('real offline worker returns aggregate scan evidence and keeps queue unresolved',{timeout:150000},async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-reassessment-'));
  const h=new MonitoringHistory(':memory:');
  try{
    await fs.writeFile(path.join(dir,'index.js'),'export const message = "SYNTHETIC_PRIVATE_FIXTURE";\n');
    const observation=await observeFolder(dir);h.record(observation.rootId,t,change);
    const a=new ReassessmentAttempts(h.db), c=a.claim(observation.rootId);
    const result=await runWorker(dir,observation.rootId,{timeoutMs:120000});
    assert.ok(['completed','partial'].includes(result.status),JSON.stringify({status:result.status}));
    assert.equal(result.evidence.verified,false);assert.equal(result.evidence.observationDigest,observation.digest);
    assert.ok(!JSON.stringify(result.evidence).includes('SYNTHETIC_PRIVATE_FIXTURE'));
    a.finish(c,result.status,result.evidence);assert.throws(()=>a.claim(observation.rootId));
    assert.equal(h.summary().pendingReassessments,1);
  }finally{h.close();await fs.rm(dir,{recursive:true,force:true});}
});
