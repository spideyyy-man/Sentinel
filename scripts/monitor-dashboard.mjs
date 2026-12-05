import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const LIMIT=20;
const rootLabel=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)?s.slice(0,12):'unknown';
const eventStates=new Set(['unchanged-observed','changed','expired','unavailable']);
const attemptStates=new Set(['running','completed','partial','failed','cancelled','timed-out']);
function timestamp(s){
  if(typeof s!=='string'||!Number.isFinite(Date.parse(s)))throw new Error('Invalid timestamp.');
  return new Date(s).toISOString();
}
function count(n){
  if(!Number.isSafeInteger(n)||n<0)throw new Error('Invalid count.');
  return n;
}
export function buildDashboardSnapshot(db,now=Date.now()){
  db.exec('BEGIN');
  try{
    const tables=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('monitor_events','reassessment_queue','reassessment_attempts')").all().map(r=>r.name);
    if(!tables.includes('monitor_events')||!tables.includes('reassessment_queue'))throw new Error('Dedicated monitoring database required.');
    const events=count(db.prepare('SELECT COUNT(*) AS n FROM monitor_events').get().n);
    const pending=count(db.prepare('SELECT COUNT(*) AS n FROM reassessment_queue').get().n);
    const recentEvents=db.prepare('SELECT root_id,observed_at,status FROM monitor_events ORDER BY id DESC LIMIT ?').all(LIMIT).map(r=>{
      if(!eventStates.has(r.status))throw new Error('Invalid event state.');
      return {project:rootLabel(r.root_id),at:timestamp(r.observed_at),status:r.status};
    });
    const requests=db.prepare('SELECT q.root_id,q.last_requested_at,e.status FROM reassessment_queue q JOIN monitor_events e ON e.id=q.last_event ORDER BY q.last_event DESC LIMIT ?').all(LIMIT).map(r=>{
      if(!eventStates.has(r.status)||r.status==='unchanged-observed')throw new Error('Invalid request state.');
      return {project:rootLabel(r.root_id),at:timestamp(r.last_requested_at),status:r.status};
    });
    let attempts=null,running=null,recentAttempts=[];
    if(tables.includes('reassessment_attempts')){
      attempts=count(db.prepare('SELECT COUNT(*) AS n FROM reassessment_attempts').get().n);
      running=count(db.prepare("SELECT COUNT(*) AS n FROM reassessment_attempts WHERE status='running'").get().n);
      recentAttempts=db.prepare('SELECT root_id,started_at,finished_at,status FROM reassessment_attempts ORDER BY rowid DESC LIMIT ?').all(LIMIT).map(r=>{
        if(!attemptStates.has(r.status))throw new Error('Invalid attempt state.');
        return {project:rootLabel(r.root_id),at:timestamp(r.finished_at??r.started_at),status:r.status};
      });
    }
    const result={format:'sentinel-monitor-dashboard-v1',exportedAt:timestamp(new Date(now).toISOString()),verified:false,events,pending,attempts,running,recentEvents,requests,recentAttempts};
    db.exec('COMMIT');return result;
  }catch(e){db.exec('ROLLBACK');throw e;}
}
async function main(){
  const [filename,...extra]=process.argv.slice(2);
  if(!filename||extra.length){console.error('Usage: node scripts/monitor-dashboard.mjs <monitor.sqlite>');process.exitCode=1;return;}
  const target=path.resolve(filename);
  if(!(await fs.lstat(target)).isFile())throw new Error('Dedicated monitoring database required.');
  const db=new DatabaseSync(target,{readOnly:true});
  try{db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;');console.log(JSON.stringify(buildDashboardSnapshot(db),null,2));}
  finally{db.close();}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(()=>{console.error('Monitoring dashboard export unavailable. Check the selected history database.');process.exitCode=2;});
}
