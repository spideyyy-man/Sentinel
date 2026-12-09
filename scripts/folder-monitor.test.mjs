import test from 'node:test';
import {createHash} from 'node:crypto';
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

test('reused read buffer preserves exact digests and independent collected file contents',()=>fixture(async root=>{
  const large=Buffer.alloc(150003,0x7a);
  large[65536]=0x31;large[131072]=0x32;
  await fs.writeFile(path.join(root,'large.txt'),large);
  await fs.writeFile(path.join(root,'empty.txt'),'');
  const retained=new Map();
  const observed=await observeFolder(root,{collectFile:()=>true,onFile:(name,data)=>retained.set(name,data)});
  const ordinary=await observeFolder(root);
  assert.equal(observed.digest,ordinary.digest);
  assert.equal(observed.dependencyDigest,ordinary.dependencyDigest);
  const expected=createHash('sha256');
  for(const name of ['app.txt','empty.txt','large.txt','package.json']){
    const bytes=await fs.readFile(path.join(root,name));
    assert.deepEqual(retained.get(name),bytes);
    expected.update(JSON.stringify([name,bytes.length,createHash('sha256').update(bytes).digest('hex')])+'\n');
  }
  assert.equal(observed.digest,expected.digest('hex'));
  assert.equal(retained.get('empty.txt').length,0);
}));
test('concurrent independent observations do not share scratch memory',()=>fixture(async first=>fixture(async second=>{
  await fs.writeFile(path.join(first,'large.txt'),Buffer.alloc(200000,0x61));
  await fs.writeFile(path.join(second,'large.txt'),Buffer.alloc(200000,0x62));
  const [a,b]=await Promise.all([observeFolder(first),observeFolder(second)]);
  assert.notEqual(a.digest,b.digest);
  assert.equal(a.digest,(await observeFolder(first)).digest);
  assert.equal(b.digest,(await observeFolder(second)).digest);
})));
test('cancellation still aborts collection without publishing an incomplete observation',()=>fixture(async root=>{
  const controller=new AbortController();
  await assert.rejects(observeFolder(root,{signal:controller.signal,collectFile:()=>true,onFile:()=>controller.abort()}));
}));

test('bounded parallel observations preserve traversal order and dependency digest',()=>fixture(async root=>{
  await fs.mkdir(path.join(root,'a'));
  await fs.mkdir(path.join(root,'a-'));
  await fs.writeFile(path.join(root,'a','package.json'),'{}');
  await fs.writeFile(path.join(root,'a-','note.txt'),'nested');
  await fs.writeFile(path.join(root,'z-large.txt'),Buffer.alloc(150000,0x61));
  await fs.writeFile(path.join(root,'z-empty.txt'),'');
  const sequential=await observeFolder(root);
  for(const concurrency of [2,4]){
    const actual=await observeFolder(root,{concurrency});
    assert.deepEqual({...actual,observedAt:sequential.observedAt},sequential);
  }
  await fs.writeFile(path.join(root,'a','package.json'),'{"name":"changed"}');
  const changed=await observeFolder(root,{concurrency:4});
  assert.notEqual(changed.digest,sequential.digest);
  assert.notEqual(changed.dependencyDigest,sequential.dependencyDigest);
}));
test('parallel input limits and sequential collection contract remain enforced',()=>fixture(async root=>{
  for(const concurrency of [0,5,1.5,NaN]){
    await assert.rejects(observeFolder(root,{concurrency}));
  }
  await assert.rejects(observeFolder(root,{concurrency:2,collectFile:()=>true,onFile:()=>{}}));
  const large=await fs.open(path.join(root,'oversized.bin'),'w');
  try{await large.truncate(33*1024*1024);}finally{await large.close();}
  let published=false;
  await assert.rejects(observeFolder(root,{concurrency:4,onProfile:()=>{published=true;}}));
  assert.equal(published,false);
  await fs.unlink(path.join(root,'oversized.bin'));
  assert.equal((await observeFolder(root,{concurrency:4})).digest,(await observeFolder(root)).digest);
}));
test('parallel mode rejects pre-cancellation and labels overlapping phase timings',()=>fixture(async root=>{
  const controller=new AbortController();controller.abort();
  let p;
  await assert.rejects(observeFolder(root,{concurrency:4,signal:controller.signal,onProfile:value=>{p=value;}}));
  assert.equal(p,undefined);
  await observeFolder(root,{concurrency:4,onProfile:value=>{p=value;}});
  assert.equal(p.concurrency,4);
  assert.equal(p.phaseTiming,'summed-overlapping-io');
  assert.ok(Number.isFinite(p.totalMs)&&p.totalMs>=0);
}));
