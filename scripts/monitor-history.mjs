import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { observeFolder, compareObservations, FORMAT } from './folder-monitor.mjs';

export const MAX_EVENTS = 10000;
const states = new Set(['unchanged-observed','changed','expired','unavailable']);
const hex = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const validDate = s => typeof s === 'string' && Number.isFinite(Date.parse(s));
const canonical = p => process.platform === 'win32' ? p.toLowerCase() : p;
const inside = (root, candidate) => {
  const r = path.relative(canonical(root),canonical(candidate));
  return !r || (!path.isAbsolute(r) && r !== '..' && !r.startsWith('..'+path.sep));
};

/** Local monitoring records, not a tamper-proof log or a security certificate. */
export class MonitoringHistory {
  constructor(filename) {
    this.db = new DatabaseSync(filename);
    try {
      this.db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
      this.db.exec("CREATE TABLE IF NOT EXISTS monitor_events (id INTEGER PRIMARY KEY, root_id TEXT NOT NULL, observed_at TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('unchanged-observed','changed','expired','unavailable')), content_changed INTEGER, dependencies_changed INTEGER); CREATE TABLE IF NOT EXISTS reassessment_queue (root_id TEXT PRIMARY KEY, first_event INTEGER NOT NULL REFERENCES monitor_events(id), last_event INTEGER NOT NULL REFERENCES monitor_events(id), requested_at TEXT NOT NULL, last_requested_at TEXT NOT NULL);");
    } catch(e) { this.db.close(); throw e; }
  }
  record(rootId, observedAt, result) {
    if (!hex(rootId) || !validDate(observedAt) || !states.has(result?.status) ||
        result.verified !== false || result.reassessmentRequired !== (result.status !== 'unchanged-observed') ||
        ![result.contentChanged,result.dependenciesChanged].every(v=>v===null||typeof v==='boolean') ||
        (['unchanged-observed','expired'].includes(result.status) && (result.contentChanged!==false||result.dependenciesChanged!==false)) ||
        (result.status==='changed' && result.contentChanged!==true && result.dependenciesChanged!==true) ||
        (result.status==='unavailable' && (result.contentChanged!==null||result.dependenciesChanged!==null))) {
      throw new Error('Invalid monitoring observation.');
    }
    const flag = v => v===null?null:Number(v);
    const time = new Date(observedAt).toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const { n } = this.db.prepare('SELECT COUNT(*) AS n FROM monitor_events').get();
      if (n >= MAX_EVENTS) throw new Error('Monitoring history capacity reached. Archive the database before continuing.');
      const insert = this.db.prepare('INSERT INTO monitor_events (root_id, observed_at, status, content_changed, dependencies_changed) VALUES (?, ?, ?, ?, ?)').run(rootId,time,result.status,flag(result.contentChanged),flag(result.dependenciesChanged));
      if (result.reassessmentRequired) {
        this.db.prepare('INSERT INTO reassessment_queue (root_id,first_event,last_event,requested_at,last_requested_at) VALUES (?,?,?,?,?) ON CONFLICT(root_id) DO UPDATE SET last_event=excluded.last_event,last_requested_at=excluded.last_requested_at').run(rootId,insert.lastInsertRowid,insert.lastInsertRowid,time,time);
      }
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  summary() {
    return {
      format:'sentinel-monitor-history-v1',
      verified:false,
      events:this.db.prepare('SELECT COUNT(*) AS n FROM monitor_events').get().n,
      pendingReassessments:this.db.prepare('SELECT COUNT(*) AS n FROM reassessment_queue').get().n,
      recent:this.db.prepare('SELECT root_id AS rootId,observed_at AS observedAt,status,content_changed AS contentChanged,dependencies_changed AS dependenciesChanged FROM monitor_events ORDER BY id DESC LIMIT 20').all().map(row=>({...row,contentChanged:row.contentChanged===null?null:Boolean(row.contentChanged),dependenciesChanged:row.dependenciesChanged===null?null:Boolean(row.dependenciesChanged)})),
      pending:this.db.prepare('SELECT q.root_id AS rootId,q.requested_at AS requestedAt,q.last_requested_at AS lastRequestedAt,e.status AS latestTrigger FROM reassessment_queue q JOIN monitor_events e ON e.id=q.last_event ORDER BY q.last_event DESC LIMIT 20').all(),
      scope:'Local, unbound monitoring history. Pending requests cannot be cleared by a matching observation or a new baseline. No scan has been launched.',
    };
  }
  close() { this.db.close(); }
}

async function privateDatabasePath(filename, root) {
  const absolute=path.resolve(filename), parent=await fs.realpath(path.dirname(absolute));
  const target=path.join(parent,path.basename(absolute));
  if (root && inside(root,target)) throw new Error('History must be outside the monitored folder.');
  for (const candidate of [target,target+'-journal',target+'-wal',target+'-shm']) {
    const stat=await fs.lstat(candidate).catch(e=>{if(e.code==='ENOENT')return null;throw e;});
    if (stat && !stat.isFile()) throw new Error('History path must be a regular local file.');
  }
  return target;
}

async function main() {
  const [mode,...args]=process.argv.slice(2);
  if (!['tick','watch','status'].includes(mode) || args.length!==(mode==='status'?1:3)) {
    console.error('Usage: node scripts/monitor-history.mjs tick|watch <folder> <baseline.json> <history.sqlite> OR status <history.sqlite>');
    process.exitCode=1;return;
  }
  if (mode==='status') {
    const filename=await privateDatabasePath(args[0]);
    await fs.access(filename);
    // Status queries open the existing database read-only and cannot create a new queue.
    const db=new DatabaseSync(filename,{readOnly:true});
    try { console.log(JSON.stringify({events:db.prepare('SELECT COUNT(*) AS n FROM monitor_events').get().n,pendingReassessments:db.prepare('SELECT COUNT(*) AS n FROM reassessment_queue').get().n,verified:false},null,2)); }
    finally { db.close(); }
    return;
  }
  const [folder,baselinePath,historyPath]=args;
  const root=await fs.realpath(folder), receipt=await fs.realpath(baselinePath);
  if (inside(root,receipt)) throw new Error('Baseline must be outside the monitored folder.');
  const stat=await fs.stat(receipt);
  if (!stat.isFile()||stat.size>16384) throw new Error('Invalid baseline.');
  const baseline=JSON.parse((await fs.readFile(receipt,'utf8')).replace(/^\uFEFF/,''));
  const expectedRoot=createHash('sha256').update(canonical(root)).digest('hex');
  if (baseline?.format!==FORMAT||baseline.rootId!==expectedRoot) throw new Error('Invalid baseline or folder identity mismatch.');
  const filename=await privateDatabasePath(historyPath,root);
  if (canonical(filename)===canonical(receipt)) throw new Error('Baseline and history must be separate files.');
  const history=new MonitoringHistory(filename);
  try {
    do {
      const current=await observeFolder(root).catch(()=>null);
      const result=compareObservations(baseline,current??undefined);
      // Bind every observation to the explicitly selected canonical root.
      const rootId=expectedRoot;
      const time=current?.observedAt??new Date().toISOString();
      history.record(rootId,time,result);
      console.log(JSON.stringify({result,history:history.summary()}));
      if (result.reassessmentRequired) { process.exitCode=2;return; }
      if (mode==='watch') await delay(30000);
    } while(mode==='watch');
  } finally { history.close(); }
}

if (process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  main().catch(()=>{console.error('Monitoring history unavailable. Check file locations, permissions, baseline and history capacity.');process.exitCode=2;});
}
