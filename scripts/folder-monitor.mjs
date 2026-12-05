import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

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
  const root = await fs.realpath(folder);
  if (!(await fs.lstat(root)).isDirectory() || path.parse(root).root === root) throw fail();
  const rootId = digest(canonical(root));
  const all = createHash('sha256'), deps = createHash('sha256');
  // Traversal is sequential. Reuse one read buffer per observation, never across concurrent observations.
  const buf = Buffer.allocUnsafe(64*1024);
  let files=0, bytes=0, dependencyFiles=0, excludedDirectories=0, entriesSeen=0;
  const checkCancelled=()=>{ if(options.signal?.aborted) throw fail(); };
  async function walk(dir, prefix='', depth=0) {
    checkCancelled();
    if (depth > 64) throw fail();
    const before = await fs.lstat(dir);
    if (!before.isDirectory() || canonical(await fs.realpath(dir)) !== canonical(dir)) throw fail();
    const entries = [];
    for await (const entry of await fs.opendir(dir)) {
      if (++entriesSeen > MAX_FILES * 2) throw fail();
      entries.push(entry);
    }
    entries.sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
      checkCancelled();
      const full = path.join(dir,entry.name);
      const relative = prefix + entry.name;
      if (entry.isDirectory() && exclusions.has(entry.name.toLowerCase())) { excludedDirectories++; continue; }
      if (entry.isDirectory()) { await walk(full,relative+'/',depth+1); continue; }
      if (!entry.isFile() || ++files > MAX_FILES) throw fail();
      const initial = await fs.lstat(full);
      if (!initial.isFile() || initial.size > MAX_FILE_BYTES || bytes + initial.size > MAX_BYTES ||
          canonical(await fs.realpath(full)) !== canonical(full)) throw fail();
      const handle = await fs.open(full,constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
      try {
        const opened = await handle.stat();
        if (!opened.isFile() || !stable(initial,opened)) throw fail();
        const hash = createHash('sha256');
        const collect=options.collectFile?.(relative,initial.size)===true;
        // Exact-size independent allocation prevents chunk duplication and avoids exposing the scratch buffer.
        const collected=collect?Buffer.allocUnsafe(initial.size):null;
        let count=0;
        while (true) {
          checkCancelled();
          const { bytesRead } = await handle.read(buf,0,buf.length,null);
          if (!bytesRead) break;
          count += bytesRead;
          if (count > initial.size || bytes + count > MAX_BYTES) throw fail();
          hash.update(buf.subarray(0,bytesRead));
          if(collected) buf.copy(collected,count-bytesRead,0,bytesRead);
        }
        if (count !== initial.size || !stable(initial,await handle.stat()) || !stable(initial,await fs.lstat(full))) throw fail();
        if(collected) options.onFile(relative,collected);
        bytes += count;
        const record = JSON.stringify([relative,count,hash.digest('hex')])+'\n';
        all.update(record);
        if (dependencyNames.has(entry.name.toLowerCase()) || /^requirements[-_.].+\.txt$/i.test(entry.name)) {
          deps.update(record); dependencyFiles++;
        }
      } finally { await handle.close(); }
    }
    if (!stable(before,await fs.lstat(dir))) throw fail();
  }
  await walk(root);
  if (!files) throw fail();
  return { format:FORMAT, observedAt:new Date().toISOString(), rootId, digest:all.digest('hex'), dependencyDigest:deps.digest('hex'), files, bytes, dependencyFiles, excludedDirectories };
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
