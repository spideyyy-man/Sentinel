import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';
import { MonitoringHistory, MAX_EVENTS } from './monitor-history.mjs';
import { runWorker } from './reassess-runner.mjs';
import { observeFolder } from './folder-monitor.mjs';
import { parseMonitorDashboardSnapshot } from '../shared/monitorDashboard.ts';

const run=promisify(execFile);
const scripts=fileURLToPath(new URL('.',import.meta.url));
async function cli(script,args,expected=0){
  let result,code=0;
  try{result=await run(process.execPath,[path.join(scripts,script),...args],{timeout:145000,maxBuffer:2*1024*1024,windowsHide:true});}
  catch(error){code=error.code;result=error;}
  assert.equal(code,expected, 'Unexpected CLI exit for '+script);
  return result.stdout;
}
async function fixture(fn){
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-v5-acceptance-'));
  try{
    const folder=path.join(dir,'project'), receipts=path.join(dir,'receipts');
    await fs.mkdir(folder);await fs.mkdir(receipts);
    await fs.writeFile(path.join(folder,'index.js'),'export const message = "SYNTHETIC_PRIVATE_FIXTURE";\n');
    await fs.writeFile(path.join(folder,'package.json'),'{"name":"synthetic-fixture","version":"1.0.0"}');
    await fn({folder,receipts,dir});
  }finally{await fs.rm(dir,{recursive:true,force:true});}
}
test('CLI lifecycle records drift, runs a bounded reassessment and exports private historical dashboard evidence',{timeout:180000},()=>fixture(async({folder,receipts})=>{
  const baseline=path.join(receipts,'baseline.json'),dbFile=path.join(receipts,'monitor.sqlite');
  await fs.writeFile(baseline,await cli('folder-monitor.mjs',['capture',folder]));
  await cli('monitor-history.mjs',['tick',folder,baseline,dbFile]);
  await fs.writeFile(path.join(folder,'package.json'),'{"name":"synthetic-fixture","version":"1.0.1"}');
  const changed=JSON.parse(await cli('monitor-history.mjs',['tick',folder,baseline,dbFile],2));
  assert.equal(changed.result.dependenciesChanged,true);
  assert.equal(changed.history.pendingReassessments,1);
  const assessed=JSON.parse(await cli('reassess-runner.mjs',['run',folder,dbFile]));
  assert.ok(['completed','partial'].includes(assessed.status));assert.equal(assessed.queueResolved,false);
  const db=new DatabaseSync(dbFile,{readOnly:true});
  try{
    const saved=db.prepare('SELECT status,evidence FROM reassessment_attempts').get();
    assert.equal(saved.status,assessed.status);
    const evidence=JSON.parse(saved.evidence);
    assert.equal(evidence.verified,false);assert.equal(evidence.report.assessment.verified,false);
    assert.ok(!saved.evidence.includes('SYNTHETIC_PRIVATE_FIXTURE'));
  }finally{db.close();}
  const dashboard=parseMonitorDashboardSnapshot(JSON.parse(await cli('monitor-dashboard.mjs',[dbFile])));
  assert.equal(dashboard.events,2);assert.equal(dashboard.pending,1);assert.equal(dashboard.attempts,1);assert.equal(dashboard.running,0);
  assert.equal(dashboard.verified,false);
  assert.ok(!JSON.stringify(dashboard).includes(folder));
  await cli('reassess-runner.mjs',['run',folder,dbFile],2);
}));
test('wrong-folder baseline and unsupported observation never appear as successful monitoring',()=>fixture(async({folder,receipts,dir})=>{
  const baseline=path.join(receipts,'baseline.json'),dbFile=path.join(receipts,'monitor.sqlite');
  await fs.writeFile(baseline,await cli('folder-monitor.mjs',['capture',folder]));
  const other=path.join(dir,'other');await fs.mkdir(other);await fs.writeFile(path.join(other,'note.txt'),'other');
  await cli('monitor-history.mjs',['tick',other,baseline,dbFile],2);
  await assert.rejects(fs.access(dbFile));
  const large=await fs.open(path.join(folder,'oversized.bin'),'w');
  try{await large.truncate(33*1024*1024);}finally{await large.close();}
  const result=JSON.parse(await cli('monitor-history.mjs',['tick',folder,baseline,dbFile],2));
  assert.equal(result.result.status,'unavailable');assert.equal(result.history.pendingReassessments,1);
}));
test('history capacity is enforced without discarding records or inserting a partial event',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    const root='a'.repeat(64),at='2026-12-05T12:00:00.000Z';
    h.db.prepare("WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<?) INSERT INTO monitor_events(root_id,observed_at,status,content_changed,dependencies_changed) SELECT ?,?,'unchanged-observed',0,0 FROM seq").run(MAX_EVENTS,root,at);
    assert.throws(()=>h.record(root,at,{status:'changed',reassessmentRequired:true,verified:false,contentChanged:true,dependenciesChanged:false}));
    assert.equal(h.summary().events,MAX_EVENTS);assert.equal(h.summary().pendingReassessments,0);
  }finally{h.close();}
});
test('worker timeout returns a non-success terminal state',{timeout:15000},()=>fixture(async({folder})=>{
  const observation=await observeFolder(folder);
  const result=await runWorker(folder,observation.rootId,{timeoutMs:1});
  assert.equal(result.status,'timed-out');assert.equal(result.evidence,undefined);
}));
test('bounded synthetic observation benchmark emits measured latency',()=>fixture(async({folder})=>{
  const data='x'.repeat(4096);
  for(let i=0;i<256;i++)await fs.writeFile(path.join(folder,'sample-'+i+'.txt'),data);
  const start=performance.now(),a=await observeFolder(folder),elapsed=performance.now()-start;
  const b=await observeFolder(folder);
  assert.equal(a.digest,b.digest);assert.equal(a.files,258);
  console.log('SENTINEL_MONITOR_BENCHMARK '+JSON.stringify({files:a.files,bytes:a.bytes,elapsedMs:Math.round(elapsed),platform:process.platform}));
}));
