import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { observeFolder,compareObservations,MAX_AGE_MS } from './folder-monitor.mjs';

async function fixture(fn) {
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-monitor-'));
  try {
    await fs.writeFile(path.join(root,'app.txt'),'initial');
    await fs.writeFile(path.join(root,'package.json'),'{"name":"fixture"}');
    await fn(root);
  } finally { await fs.rm(root,{recursive:true,force:true}); }
}
test('unchanged observations are not security verification',()=>fixture(async root=>{
  const a=await observeFolder(root), b=await observeFolder(root);
  assert.equal(a.digest,b.digest);
  assert.equal(a.dependencyFiles,1);
  assert.deepEqual(compareObservations(a,b),{status:'unchanged-observed',reassessmentRequired:false,verified:false,contentChanged:false,dependenciesChanged:false});
  assert.ok(!JSON.stringify(a).includes('app.txt'));
  assert.ok(!JSON.stringify(a).includes('initial'));
}));
test('edits, additions, renames and removals trigger reassessment',()=>fixture(async root=>{
  const a=await observeFolder(root);
  await fs.writeFile(path.join(root,'app.txt'),'changed');
  assert.equal(compareObservations(a,await observeFolder(root)).status,'changed');
  await fs.writeFile(path.join(root,'app.txt'),'initial');
  await fs.writeFile(path.join(root,'new.txt'),'new');
  assert.equal(compareObservations(a,await observeFolder(root)).status,'changed');
  await fs.unlink(path.join(root,'new.txt'));
  await fs.rename(path.join(root,'app.txt'),path.join(root,'renamed.txt'));
  assert.equal(compareObservations(a,await observeFolder(root)).status,'changed');
  await fs.unlink(path.join(root,'renamed.txt'));
  assert.equal(compareObservations(a,await observeFolder(root)).status,'changed');
}));
test('dependency drift is distinguished from unrelated edits',()=>fixture(async root=>{
  const a=await observeFolder(root);
  await fs.writeFile(path.join(root,'app.txt'),'changed');
  assert.equal(compareObservations(a,await observeFolder(root)).dependenciesChanged,false);
  await fs.writeFile(path.join(root,'package.json'),'{"name":"changed"}');
  assert.equal(compareObservations(a,await observeFolder(root)).dependenciesChanged,true);
  await fs.writeFile(path.join(root,'bun.lock'),'synthetic');
  assert.equal((await observeFolder(root)).dependencyFiles,2);
}));
test('excluded generated directories do not imply full folder coverage',()=>fixture(async root=>{
  await fs.mkdir(path.join(root,'node_modules'));
  const a=await observeFolder(root);
  await fs.writeFile(path.join(root,'node_modules','ignored'),'ignored');
  const b=await observeFolder(root);
  assert.equal(a.digest,b.digest);
  assert.equal(b.excludedDirectories,1);
}));
test('expiry and invalid observations fail closed',()=>fixture(async root=>{
  const a=await observeFolder(root);
  const t=Date.parse(a.observedAt)+MAX_AGE_MS;
  const b={...a,observedAt:new Date(t).toISOString()};
  assert.equal(compareObservations(a,b,t).status,'expired');
  for(const invalid of [null,{...a,digest:'invalid'},{...a,rootId:'b'.repeat(64)},{...a,observedAt:'bad'}]) {
    assert.equal(compareObservations(invalid,b,t).status,'unavailable');
    assert.equal(compareObservations(invalid,b,t).reassessmentRequired,true);
  }
  assert.equal(compareObservations(a,b,t-1).status,'unavailable');
}));
test('symbolic links and oversized files are not silently omitted',()=>fixture(async root=>{
  const large=await fs.open(path.join(root,'large.bin'),'w');
  try { await large.truncate(33*1024*1024); } finally { await large.close(); }
  await assert.rejects(observeFolder(root));
  await fs.unlink(path.join(root,'large.bin'));
  try { await fs.symlink(path.join(root,'app.txt'),path.join(root,'link.txt'),'file'); }
  catch(error) { if(process.platform==='win32' && ['EPERM','EACCES'].includes(error.code)) return; throw error; }
  await assert.rejects(observeFolder(root));
}));
