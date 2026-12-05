import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { MonitoringHistory } from './monitor-history.mjs';
import { observeFolder, compareObservations } from './folder-monitor.mjs';

const unchanged={status:'unchanged-observed',reassessmentRequired:false,verified:false,contentChanged:false,dependenciesChanged:false};
const changed={status:'changed',reassessmentRequired:true,verified:false,contentChanged:true,dependenciesChanged:false};
const unavailable={status:'unavailable',reassessmentRequired:true,verified:false,contentChanged:null,dependenciesChanged:null};
const root='a'.repeat(64), other='b'.repeat(64), t='2026-12-05T10:00:00Z';
test('history survives reopening and never clears pending reassessment on unchanged observation', async ()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-history-'));
  let h;
  try {
    const db=path.join(dir,'history.sqlite');
    h=new MonitoringHistory(db);h.record(root,t,changed);h.close();h=undefined;
    h=new MonitoringHistory(db);h.record(root,t,unchanged);
    assert.equal(h.summary().events,2);assert.equal(h.summary().pendingReassessments,1);
    assert.equal(h.summary().verified,false);
  } finally { h?.close();await fs.rm(dir,{recursive:true,force:true}); }
});
test('repeated triggers are deduplicated by root while preserving all events',()=>{
  const h=new MonitoringHistory(':memory:');
  try {
    h.record(root,t,changed);h.record(root,'2026-12-05T11:00:00Z',unavailable);h.record(other,t,changed);
    const s=h.summary();assert.equal(s.events,3);assert.equal(s.pendingReassessments,2);
    const pending=s.pending.find(p=>p.rootId===root);
    assert.equal(pending.latestTrigger,'unavailable');assert.equal(pending.requestedAt,'2026-12-05T10:00:00.000Z');
  } finally { h.close(); }
});
test('invalid input never appends events or creates queue entries',()=>{
  const h=new MonitoringHistory(':memory:');
  try {
    for (const [id,time,result] of [['bad',t,changed],[root,'bad',changed],[root,t,{...changed,verified:true}],[root,t,{...changed,reassessmentRequired:false}],[root,t,{...unchanged,contentChanged:true}]]) {
      assert.throws(()=>h.record(id,time,result));
    }
    assert.equal(h.summary().events,0);assert.equal(h.summary().pendingReassessments,0);
  } finally { h.close(); }
});
test('history retains only aggregate observation fields and bounds summary output',()=>{
  const h=new MonitoringHistory(':memory:');
  try {
    for(let i=0;i<25;i++) h.record(root,t,{...changed,privateSource:'PRIVATE_SOURCE'});
    const s=h.summary();assert.equal(s.events,25);assert.equal(s.recent.length,20);
    assert.ok(!JSON.stringify(s).includes('PRIVATE_SOURCE'));
  } finally { h.close(); }
});
test('real folder drift creates a durable reassessment request',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-history-integration-'));
  const h=new MonitoringHistory(':memory:');
  try {
    const file=path.join(dir,'package.json');await fs.writeFile(file,'{"name":"first"}');
    const a=await observeFolder(dir);await fs.writeFile(file,'{"name":"second"}');
    const b=await observeFolder(dir);const r=compareObservations(a,b);
    h.record(b.rootId,b.observedAt,r);
    assert.equal(h.summary().pendingReassessments,1);
    assert.equal(h.summary().recent[0].dependenciesChanged,true);
  } finally { h.close();await fs.rm(dir,{recursive:true,force:true}); }
});
