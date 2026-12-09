import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';

// Deliberately bounded, read-only observations; not a scan or an attestation.
export const FORMAT = 'sentinel-folder-observation-v1';
export const MAX_AGE_MS = 24 * 60 * 60 * 1000;
const exclusions = new Set(['.git', 'node_modules', 'dist']);
const dependencyNames = new Set(['package.json','package-lock.json','npm-shrinkwrap.json','bun.lock','bun.lockb','yarn.lock','pnpm-lock.yaml','requirements.txt','pyproject.toml','poetry.lock','uv.lock','pipfile','pipfile.lock','go.mod','go.sum','cargo.toml','cargo.lock','gemfile','gemfile.lock','composer.json','composer.lock','pom.xml','build.gradle','build.gradle.kts','gradle.lockfile']);
const MAX_FILES = 20000, MAX_BYTES = 512 * 1024 * 1024, MAX_FILE_BYTES = 32 * 1024 * 1024;
const digest = value => createHash('sha256').update(value).digest('hex');
const canonical = value => process.platform === 'win32' ? value.toLowerCase() : value;
const stable = (a,b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
const fail = () => new Error('Folder observation unavailable: unsupported, inaccessible, changing or over-budget input.');

export async function observeFolder(folder, options = {}) {
  const concurrency=options.concurrency??1;
  if(!Number.isSafeInteger(concurrency)||concurrency<1||concurrency>4||
      (concurrency>1&&(options.collectFile||options.onFile))) throw fail();
  const profiling = typeof options.onProfile === 'function';
  const clock = () => profiling ? performance.now() : 0;
  const started = clock();
  const timing = {directoryMs:0,fileSetupMs:0,readHashMs:0,fileFinalizeMs:0};
  let readCalls=0, directories=0, collectedBytes=0;
  const root = await fs.realpath(folder);
  if (!(await fs.lstat(root)).isDirectory() || path.parse(root).root === root) throw fail();
  const rootId = digest(canonical(root));
  const all = createHash('sha256'), deps = createHash('sha256');
  // Bounded sibling batches, each with its own scratch buffer. Collection remains sequential.
  const buffers=Array.from({length:concurrency},()=>Buffer.allocUnsafe(64*1024));
  let reservedBytes=0;
  let files=0, bytes=0, dependencyFiles=0, excludedDirectories=0, entriesSeen=0;
  const checkCancelled=()=>{ if(options.signal?.aborted) throw fail(); };
  async function readFile(full,relative,name,buf) {
    checkCancelled();
    const setupStart=clock();
    const initial=await fs.lstat(full);
    if(!initial.isFile()||initial.size>MAX_FILE_BYTES||reservedBytes+initial.size>MAX_BYTES)throw fail();
    // Reserve synchronously before another batch member can reserve its share.
    reservedBytes+=initial.size;
    if(canonical(await fs.realpath(full))!==canonical(full))throw fail();
    const handle=await fs.open(full,constants.O_RDONLY|(constants.O_NOFOLLOW||0));
    try{
      const opened=await handle.stat();
      if(!opened.isFile()||!stable(initial,opened))throw fail();
      const hash=createHash('sha256');
      const collect=options.collectFile?.(relative,initial.size)===true;
      const collected=collect?Buffer.allocUnsafe(initial.size):null;
      let count=0;
      if(profiling)timing.fileSetupMs+=clock()-setupStart;
      const readStart=clock();
      while(true){
        checkCancelled();
        const {bytesRead}=await handle.read(buf,0,buf.length,null);
        if(profiling)readCalls++;
        if(!bytesRead)break;
        count+=bytesRead;
        if(count>initial.size)throw fail();
        hash.update(buf.subarray(0,bytesRead));
        if(collected)buf.copy(collected,count-bytesRead,0,bytesRead);
      }
      if(profiling)timing.readHashMs+=clock()-readStart;
      const finalizeStart=clock();
      if(count!==initial.size||!stable(initial,await handle.stat())||!stable(initial,await fs.lstat(full)))throw fail();
      checkCancelled();
      if(collected){options.onFile(relative,collected);if(profiling)collectedBytes+=count;}
      const record=JSON.stringify([relative,count,hash.digest('hex')])+'\n';
      const dependency=dependencyNames.has(name.toLowerCase())||/^requirements[-_.].+\.txt$/i.test(name);
      if(profiling)timing.fileFinalizeMs+=clock()-finalizeStart;
      return {record,count,dependency};
    }finally{const closeStart=clock();await handle.close();if(profiling)timing.fileFinalizeMs+=clock()-closeStart;}
  }
  async function walk(dir, prefix='', depth=0) {
    checkCancelled();
    if (depth > 64) throw fail();
    const dirStart = clock();
    const before = await fs.lstat(dir);
    if (!before.isDirectory() || canonical(await fs.realpath(dir)) !== canonical(dir)) throw fail();
    const entries = [];
    for await (const entry of await fs.opendir(dir)) {
      if (++entriesSeen > MAX_FILES * 2) throw fail();
      entries.push(entry);
    }
    entries.sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    if(profiling){directories++;timing.directoryMs+=clock()-dirStart;}
    const batch=[];
    async function flush(){
      if(!batch.length)return;
      const jobs=batch.splice(0);
      // Drain every opened handle before reporting failure. Commit only in traversal order.
      const results=await Promise.allSettled(jobs.map((job,i)=>readFile(job.full,job.relative,job.name,buffers[i])));
      if(results.some(r=>r.status!=='fulfilled'))throw fail();
      checkCancelled();
      for(const result of results){
        const {record,count,dependency}=result.value;
        bytes+=count;all.update(record);
        if(dependency){deps.update(record);dependencyFiles++;}
      }
    }
    for (const entry of entries) {
      checkCancelled();
      const full = path.join(dir,entry.name);
      const relative = prefix + entry.name;
      if (entry.isDirectory() && exclusions.has(entry.name.toLowerCase())) { excludedDirectories++; continue; }
      if (entry.isDirectory()) { await flush();await walk(full,relative+'/',depth+1); continue; }
      if (!entry.isFile() || ++files > MAX_FILES) throw fail();
      batch.push({full,relative,name:entry.name});
      if(batch.length===concurrency)await flush();
    }
    await flush();
    const finalDirStart=clock();
    if (!stable(before,await fs.lstat(dir))) throw fail();
    if(profiling)timing.directoryMs+=clock()-finalDirStart;
  }
  await walk(root);
  checkCancelled();
  if (!files) throw fail();
  const observation={ format:FORMAT, observedAt:new Date().toISOString(), rootId, digest:all.digest('hex'), dependencyDigest:deps.digest('hex'), files, bytes, dependencyFiles, excludedDirectories };
  if(profiling){
    const totalMs=clock()-started;
    const accounted=Object.values(timing).reduce((sum,value)=>sum+value,0);
    options.onProfile({format:'sentinel-observation-profile-v1',files,bytes,directories,readCalls,collectedBytes,
      totalMs,...timing,otherMs:Math.max(0,totalMs-accounted),concurrency,phaseTiming:concurrency===1?'sequential-wall':'summed-overlapping-io'});
  }
  return observation;
}

function valid(value) {
  return value && value.format===FORMAT && ['rootId','digest','dependencyDigest'].every(k=>typeof value[k]==='string' && /^[a-f0-9]{64}$/.test(value[k])) &&
    ['files','bytes','dependencyFiles','excludedDirectories'].every(k=>Number.isSafeInteger(value[k])&&value[k]>=0) &&
    value.files>0 && value.dependencyFiles<=value.files && typeof value.observedAt==='string' && Number.isFinite(Date.parse(value.observedAt));
}

export function compareObservations(baseline,current,now=Date.now(),maxAgeMs=MAX_AGE_MS) {
  const unavailable = {status:'unavailable', reassessmentRequired:true, verified:false, contentChanged:null, dependenciesChanged:null};
  if (!valid(baseline) || !valid(current) || baseline.rootId!==current.rootId || !Number.isFinite(now) ||
      !Number.isSafeInteger(maxAgeMs) || maxAgeMs<=0) return unavailable;
  const old=Date.parse(baseline.observedAt), latest=Date.parse(current.observedAt);
  if (old>latest || latest>now || now-latest>maxAgeMs) return unavailable;
  const contentChanged=baseline.digest!==current.digest || baseline.files!==current.files || baseline.bytes!==current.bytes || baseline.excludedDirectories!==current.excludedDirectories;
  const dependenciesChanged=baseline.dependencyDigest!==current.dependencyDigest || baseline.dependencyFiles!==current.dependencyFiles;
  const expired=now-old>=maxAgeMs;
  const status=contentChanged||dependenciesChanged?'changed':expired?'expired':'unchanged-observed';
  return {status,reassessmentRequired:status!=='unchanged-observed',verified:false,contentChanged,dependenciesChanged};
}


/** Compare unsigned scan export to one local observation. Never resolves a queue or issues approval. */
export function compareScanObservation(report,current,now=Date.now()) {
  const answer=(status,contentMatches=null)=>({status,contentMatches,verified:false,queueResolutionAllowed:false});
  const m=report?.monitorContent, identity=report?.identity;
  if(report?.format!=='sentinel-assurance-evidence-v1'||report?.assessment?.verified!==false||
      m?.format!=='sentinel-monitor-content-v1'||typeof m.digest!=='string'||!/^[a-f0-9]{64}$/.test(m.digest)||
      !Number.isSafeInteger(m.files)||m.files<=0||!Number.isSafeInteger(m.bytes)||m.bytes<0||
      identity?.format!=='sentinel-ingested-text-v1'||typeof identity.digest!=='string'||!/^[a-f0-9]{64}$/.test(identity.digest)||
      identity.includedFiles!==m.files||identity.reportedFilesSeen!==m.files||identity.reportedSkippedFiles!==0||
      !valid(current)||!Number.isFinite(now)||typeof report.assessedAt!=='string') return answer('unavailable');
  const assessed=Date.parse(report.assessedAt), observed=Date.parse(current.observedAt);
  if(!Number.isFinite(assessed)||assessed>observed||observed>now||now-observed>=MAX_AGE_MS) return answer('unavailable');
  const matches=m.digest===current.digest&&m.files===current.files&&m.bytes===current.bytes;
  if(!matches) return answer('different-scoped-content',false);
  if(now-assessed>=MAX_AGE_MS) return answer('expired-scan-evidence',true);
  return answer('matching-scoped-content',true);
}

async function main() {
  const [mode,folder,baselinePath,...extra]=process.argv.slice(2);
  if (!folder || extra.length || !['capture','check','watch','match-scan'].includes(mode) || (mode==='capture'?!!baselinePath:!baselinePath)) {
    console.error('Usage: node scripts/folder-monitor.mjs capture <folder> | check <folder> <baseline.json> | watch <folder> <baseline.json> | match-scan <folder> <assurance.json>');
    process.exitCode=1; return;
  }
  if (mode==='capture') { console.log(JSON.stringify(await observeFolder(folder),null,2)); return; }
  const root=await fs.realpath(folder), receipt=await fs.realpath(baselinePath);
  const relative=path.relative(canonical(root),canonical(receipt));
  if (!relative || (!relative.startsWith('..'+path.sep) && relative!=='..' && !path.isAbsolute(relative))) throw new Error('Store the baseline outside the monitored folder.');
  const stat=await fs.stat(receipt);
  if (!stat.isFile() || stat.size>(mode==='match-scan'?65536:16384)) throw fail();
  const baseline=JSON.parse((await fs.readFile(receipt,'utf8')).replace(/^\uFEFF/,''));
  if(mode==='match-scan') {
    const current=await observeFolder(root);
    const result=compareScanObservation(baseline,current);
    console.log(JSON.stringify({...result,observedAt:current.observedAt,files:current.files,excludedDirectories:current.excludedDirectories,scope:'Unsigned scan export compared with observed files only; no canonical folder binding, queue resolution, or security approval.'}));
    if(result.status!=='matching-scoped-content') process.exitCode=2;
    return;
  }
  do {
    const current=await observeFolder(root);
    const result=compareObservations(baseline,current);
    console.log(JSON.stringify({...result,observedAt:current.observedAt,files:current.files,dependencyFiles:current.dependencyFiles,excludedDirectories:current.excludedDirectories}));
    if (result.reassessmentRequired) { process.exitCode=2; return; }
    if (mode==='watch') await delay(30000);
  } while (mode==='watch');
}
if (process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  main().catch(()=>{console.error('Folder observation unavailable. Check the selected folder, baseline location, permissions and scope limits.');process.exitCode=2;});
}
