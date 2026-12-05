import { DatabaseSync } from 'node:sqlite';
import { createHash,randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const TIMEOUT_MS=120000, MAX_ATTEMPTS=3;
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const canonical=p=>process.platform==='win32'?p.toLowerCase():p;
const rootIdentity=root=>createHash('sha256').update(canonical(root)).digest('hex');
const worker=fileURLToPath(new URL('./reassess-worker.ts',import.meta.url));

export class ReassessmentAttempts {
  constructor(db){
    this.db=db;
    this.db.exec("CREATE TABLE IF NOT EXISTS reassessment_attempts (id TEXT PRIMARY KEY,root_id TEXT NOT NULL,last_event INTEGER NOT NULL REFERENCES monitor_events(id),started_at TEXT NOT NULL,finished_at TEXT,status TEXT NOT NULL CHECK(status IN ('running','completed','partial','failed','cancelled','timed-out')),evidence TEXT); CREATE INDEX IF NOT EXISTS reassessment_attempt_root ON reassessment_attempts(root_id,last_event);");
  }
  claim(rootId){
    if(!hex(rootId))throw new Error('Invalid root identity.');
    this.db.exec('BEGIN IMMEDIATE');
    try{
      const pending=this.db.prepare('SELECT last_event FROM reassessment_queue WHERE root_id=?').get(rootId);
      if(!pending)throw new Error('No pending request for the selected folder.');
      if(this.db.prepare("SELECT id FROM reassessment_attempts WHERE status='running' LIMIT 1").get())throw new Error('Another reassessment is running or requires manual recovery.');
      const attempts=this.db.prepare('SELECT status FROM reassessment_attempts WHERE root_id=? AND last_event=?').all(rootId,pending.last_event);
      if(attempts.length>=MAX_ATTEMPTS||attempts.some(a=>['completed','partial'].includes(a.status)))throw new Error('Request already assessed or attempt budget exhausted.');
      const id=randomUUID(), startedAt=new Date().toISOString();
      this.db.prepare("INSERT INTO reassessment_attempts(id,root_id,last_event,started_at,status) VALUES (?,?,?,?,'running')").run(id,rootId,pending.last_event,startedAt);
      this.db.exec('COMMIT');
      return {id,rootId,lastEvent:pending.last_event,startedAt};
    }catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  finish(claim,status,evidence=null){
    if(!['completed','partial','failed','cancelled','timed-out'].includes(status))throw new Error('Invalid attempt status.');
    if(['completed','partial'].includes(status)){
      if(!validEvidence(evidence,claim.rootId)||evidence.scanStatus!==status)throw new Error('Invalid assessment evidence.');
    }else if(evidence!==null)throw new Error('Unexpected failure evidence.');
    const payload=evidence===null?null:JSON.stringify(evidence);
    if(payload&&Buffer.byteLength(payload)>65536)throw new Error('Evidence exceeds storage budget.');
    const r=this.db.prepare("UPDATE reassessment_attempts SET status=?,finished_at=?,evidence=? WHERE id=? AND root_id=? AND last_event=? AND status='running'").run(status,new Date().toISOString(),payload,claim.id,claim.rootId,claim.lastEvent);
    if(r.changes!==1)throw new Error('Attempt no longer active.');
  }
  list(rootId){
    return this.db.prepare('SELECT id,root_id AS rootId,last_event AS lastEvent,started_at AS startedAt,finished_at AS finishedAt,status FROM reassessment_attempts WHERE root_id=? ORDER BY rowid DESC LIMIT 20').all(rootId);
  }
}
function validEvidence(value,rootId){
  return value?.format==='sentinel-reassessment-result-v1'&&value.rootId===rootId&&
    value.verified===false&&['completed','partial'].includes(value.scanStatus)&&hex(value.observationDigest)&&
    typeof value.scanId==='string'&&/^[0-9a-f-]{36}$/i.test(value.scanId)&&Number.isFinite(Date.parse(value.completedAt))&&
    value.report?.format==='sentinel-assurance-evidence-v1'&&value.report.assessment?.verified===false;
}

/** Fixed worker invocation; no shell and no caller-controlled executable or scanner flags. */
export function runWorker(folder,rootId,{signal,timeoutMs=TIMEOUT_MS}={}){
  return new Promise(resolve=>{
    if(signal?.aborted){resolve({status:'cancelled'});return;}
    // Keep necessary OS/runtime variables only; do not pass API keys or arbitrary NODE_OPTIONS.
    const env=Object.fromEntries(Object.entries(process.env).filter(([key])=>['PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','LOCALAPPDATA','APPDATA','COMSPEC','PATHEXT','LANG','LC_ALL'].includes(key.toUpperCase())));
    env.SENTINEL_OFFLINE_MODE='true';env.SENTINEL_ENABLE_NATIVE_SCANNERS='false';
    const child=spawn(process.execPath,['--max-old-space-size=768','--import','tsx',worker,folder,rootId],{cwd:path.dirname(path.dirname(worker)),env,stdio:['ignore','pipe','ignore'],shell:false,windowsHide:true});
    let output='', reason=null, settled=false, killTimer;
    const settle=result=>{if(settled)return;settled=true;clearTimeout(timer);clearTimeout(killTimer);signal?.removeEventListener('abort',cancel);resolve(result);};
    const stop=status=>{if(reason)return;reason=status;child.kill('SIGTERM');killTimer=setTimeout(()=>child.kill('SIGKILL'),3000);};
    const cancel=()=>stop('cancelled');
    const timer=setTimeout(()=>stop('timed-out'),timeoutMs);
    signal?.addEventListener('abort',cancel,{once:true});
    if(signal?.aborted)cancel();
    child.stdout.setEncoding('utf8');
    child.stdout.on('data',chunk=>{if(reason)return;output+=chunk;if(Buffer.byteLength(output)>256*1024){output='';stop('failed');}});
    child.on('error',()=>settle({status:reason??'failed'}));
    child.on('close',code=>{
      if(reason||code!==0){settle({status:reason??'failed'});return;}
      try{
        const lines=output.split(/\r?\n/).filter(l=>l.startsWith('SENTINEL_REASSESSMENT_RESULT '));
        if(lines.length!==1)throw new Error();
        const evidence=JSON.parse(lines[0].slice('SENTINEL_REASSESSMENT_RESULT '.length));
        if(!validEvidence(evidence,rootId)||Buffer.byteLength(JSON.stringify(evidence))>65536)throw new Error();
        settle({status:evidence.scanStatus,evidence});
      }catch{settle({status:'failed'});}
    });
  });
}

async function main(){
  const [mode,folder,dbPath,...extra]=process.argv.slice(2);
  if(!['run','status'].includes(mode)||!folder||!dbPath||extra.length){console.error('Usage: node scripts/reassess-runner.mjs run|status <authorized-folder> <monitor.sqlite>');process.exitCode=1;return;}
  const root=await fs.realpath(folder);
  if(!(await fs.lstat(root)).isDirectory()||path.parse(root).root===root)throw new Error('Invalid folder.');
  const dbFile=path.resolve(dbPath);
  if(!(await fs.lstat(dbFile)).isFile())throw new Error('Dedicated monitoring database required.');
  const actual=await fs.realpath(dbFile);
  const rel=path.relative(canonical(root),canonical(actual));
  if(!rel||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep)))throw new Error('Database must be outside the monitored folder.');
  const db=new DatabaseSync(actual,{readOnly:mode==='status'});
  try{
    db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    // Do not initialize the runner inside a database without the monitoring tables.
    if(db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('monitor_events','reassessment_queue')").get().n!==2)throw new Error('Monitoring database required.');
    const rootId=rootIdentity(root);
    if(mode==='status'){
      const exists=db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='reassessment_attempts'").get();
      console.log(JSON.stringify({attempts:exists?db.prepare('SELECT id,last_event AS lastEvent,status,started_at AS startedAt,finished_at AS finishedAt FROM reassessment_attempts WHERE root_id=? ORDER BY rowid DESC LIMIT 20').all(rootId):[],verified:false,queueResolved:false}));
      return;
    }
    const attempts=new ReassessmentAttempts(db), claim=attempts.claim(rootId), controller=new AbortController();
    const cancel=()=>controller.abort();
    process.once('SIGINT',cancel);process.once('SIGTERM',cancel);
    try{
      const result=await runWorker(root,rootId,{signal:controller.signal});
      attempts.finish(claim,result.status,result.evidence??null);
      console.log(JSON.stringify({attemptId:claim.id,status:result.status,verified:false,queueResolved:false}));
      if(!['completed','partial'].includes(result.status))process.exitCode=2;
    }finally{process.removeListener('SIGINT',cancel);process.removeListener('SIGTERM',cancel);}
  }finally{db.close();}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(()=>{console.error('Reassessment unavailable. Check the dedicated history database, pending requests and attempt status.');process.exitCode=2;});
}
