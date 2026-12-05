import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { MonitoringHistory } from '../../scripts/monitor-history.mjs';
import { ReassessmentAttempts } from '../../scripts/reassess-runner.mjs';
import { buildDashboardSnapshot } from '../../scripts/monitor-dashboard.mjs';
import { parseMonitorDashboardSnapshot } from '../../shared/monitorDashboard';

const root='a'.repeat(64),time='2026-12-05T12:00:00Z',now=Date.parse(time);
const change={status:'changed',reassessmentRequired:true,verified:false,contentChanged:true,dependenciesChanged:false};
test('dashboard export combines observation, request and attempt counts without exposing full identifiers or evidence',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    h.record(root,time,change);
    const a=new ReassessmentAttempts(h.db),claim=a.claim(root);
    const running=parseMonitorDashboardSnapshot(buildDashboardSnapshot(h.db,now));
    assert.equal(running.events,1);assert.equal(running.pending,1);assert.equal(running.attempts,1);assert.equal(running.running,1);
    assert.equal(running.requests[0].project,root.slice(0,12));
    assert.ok(!JSON.stringify(running).includes(root));
    a.finish(claim,'failed');
    const finished=parseMonitorDashboardSnapshot(buildDashboardSnapshot(h.db,now));
    assert.equal(finished.running,0);assert.equal(finished.recentAttempts[0].status,'failed');
    assert.equal(finished.pending,1);assert.equal(finished.verified,false);
  }finally{h.close();}
});
test('legacy history reports unknown attempt counts rather than zero',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    const s=parseMonitorDashboardSnapshot(buildDashboardSnapshot(h.db,now));
    assert.equal(s.attempts,null);assert.equal(s.running,null);
    assert.equal(s.events,0);
  }finally{h.close();}
});
test('unrelated databases are rejected without creating monitoring tables',()=>{
  const db=new DatabaseSync(':memory:');
  try{
    assert.throws(()=>buildDashboardSnapshot(db,now));
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table'").get()?.n,0);
  }finally{db.close();}
});
test('import rejects forged verification, invalid rows and inconsistent counts',()=>{
  const h=new MonitoringHistory(':memory:');
  try{
    h.record(root,time,change);
    const s=buildDashboardSnapshot(h.db,now);
    for(const invalid of [{...s,verified:true},{...s,pending:2},{...s,exportedAt:'invalid'},{...s,requests:[{project:root,at:time,status:'changed'}]},{...s,attempts:0,running:1},{...s,recentEvents:Array(21).fill(s.recentEvents[0])}]){
      assert.throws(()=>parseMonitorDashboardSnapshot(invalid));
    }
    const extra=parseMonitorDashboardSnapshot({...s,secret:'PRIVATE',requests:[{...s.requests[0],raw:'PRIVATE'}]});
    assert.ok(!JSON.stringify(extra).includes('PRIVATE'));
  }finally{h.close();}
});
