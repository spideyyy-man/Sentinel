import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { observeFolder } from './folder-monitor.mjs';
import { profileSyntheticWorkload, WORKLOADS } from './profile-monitor.mjs';

test('profiling preserves digest, coverage and collected bytes without exposing paths',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-profile-test-'));
  try{
    await fs.writeFile(path.join(dir,'private-fixture.txt'),Buffer.alloc(70000,0x61));
    await fs.mkdir(path.join(dir,'nested'));
    await fs.writeFile(path.join(dir,'nested','package.json'),'{}');
    let p;
    const original=await observeFolder(dir);
    const profiled=await observeFolder(dir,{collectFile:()=>true,onFile:()=>{},onProfile:value=>{p=value;}});
    assert.equal(original.digest,profiled.digest);
    assert.equal(original.dependencyDigest,profiled.dependencyDigest);
    assert.equal(p.files,2);assert.equal(p.directories,2);assert.equal(p.bytes,70002);
    assert.equal(p.collectedBytes,p.bytes);assert.ok(p.readCalls>=5); // Short reads may occur on some filesystems.
    const phases=['directoryMs','fileSetupMs','readHashMs','fileFinalizeMs','otherMs'];
    for(const key of ['totalMs',...phases])assert.ok(Number.isFinite(p[key])&&p[key]>=0,key);
    assert.ok(Math.abs(phases.reduce((sum,key)=>sum+p[key],0)-p.totalMs)<1);
    assert.ok(!JSON.stringify(p).includes('private-fixture'));
    assert.ok(!JSON.stringify(p).includes(dir));
    assert.ok(!('profile' in profiled));
  }finally{await fs.rm(dir,{recursive:true,force:true});}
});
test('cancelled single-file observation publishes no completed profile',async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-profile-cancel-'));
  try{
    await fs.writeFile(path.join(dir,'single.txt'),'synthetic');
    const controller=new AbortController();let published=false;
    await assert.rejects(observeFolder(dir,{signal:controller.signal,collectFile:()=>true,onFile:()=>controller.abort(),onProfile:()=>{published=true;}}));
    assert.equal(published,false);
  }finally{await fs.rm(dir,{recursive:true,force:true});}
});
test('synthetic profiling rejects excessive workloads and invalid repeat counts',async()=>{
  await assert.rejects(profileSyntheticWorkload({name:'oversized',files:2049,fileBytes:1}));
  await assert.rejects(profileSyntheticWorkload({name:'oversized',files:16,fileBytes:4*1024*1024}));
  await assert.rejects(profileSyntheticWorkload({name:'tiny',files:1,fileBytes:1},2));
});
test('repeatable profiling covers file-count and byte-volume workloads',{timeout:120000},async()=>{
  for(const spec of WORKLOADS){
    const report=await profileSyntheticWorkload(spec,3);
    assert.equal(report.files,spec.files);assert.equal(report.bytes,spec.files*spec.fileBytes);
    assert.equal(report.matchingFingerprints,true);assert.equal(report.samples.length,3);
    for(const stats of Object.values(report.summary)){
      assert.ok(stats.min<=stats.median&&stats.median<=stats.p95&&stats.p95<=stats.max);
    }
    console.log('SENTINEL_V6_PROFILE '+JSON.stringify({platform:process.platform,node:process.version,...report}));
  }
});

test('paired synthetic benchmark compares sequential and bounded concurrency on identical input',{timeout:120000},async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-parallel-benchmark-'));
  try{
    for(let i=0;i<512;i++)await fs.writeFile(path.join(dir,'file-'+i+'.txt'),Buffer.alloc(4096,0x61));
    const warm=await observeFolder(dir);
    const samples={1:[],2:[],4:[]};
    for(const order of [[1,2,4],[4,1,2],[2,4,1]]){
      for(const concurrency of order){
        let profile;
        const result=await observeFolder(dir,{concurrency,onProfile:p=>{profile=p;}});
        assert.equal(result.digest,warm.digest);
        assert.equal(result.dependencyDigest,warm.dependencyDigest);
        assert.equal(result.bytes,warm.bytes);
        samples[concurrency].push(Math.round(profile.totalMs*100)/100);
      }
    }
    const medians=Object.fromEntries(Object.entries(samples).map(([k,v])=>[k,[...v].sort((a,b)=>a-b)[1]]));
    console.log('SENTINEL_V6_PARALLEL '+JSON.stringify({platform:process.platform,files:512,bytes:2097152,samples,medians,matchingFingerprints:true}));
  }finally{await fs.rm(dir,{recursive:true,force:true});}
});
