import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { observeFolder } from './folder-monitor.mjs';

export const WORKLOADS=[
  {name:'small-files',files:256,fileBytes:4096},
  {name:'many-files',files:1024,fileBytes:4096},
  {name:'larger-files',files:16,fileBytes:1024*1024},
];
const metrics=['totalMs','directoryMs','fileSetupMs','readHashMs','fileFinalizeMs','otherMs'];
function quantile(values,p){
  const sorted=[...values].sort((a,b)=>a-b);
  return sorted[Math.max(0,Math.ceil(sorted.length*p)-1)];
}
const rounded=n=>Math.round(n*100)/100;
export async function profileSyntheticWorkload(spec,repeats=5){
  if(!Number.isSafeInteger(repeats)||repeats<3||repeats>10||
     typeof spec?.name!=='string'||!/^[a-z0-9-]{1,32}$/.test(spec.name)||
     !Number.isSafeInteger(spec.files)||spec.files<1||spec.files>2048||
     !Number.isSafeInteger(spec.fileBytes)||spec.fileBytes<1||spec.fileBytes>4*1024*1024||
     spec.files*spec.fileBytes>32*1024*1024)throw new Error('Synthetic workload exceeds profiling limits.');
  const folder=await fs.mkdtemp(path.join(os.tmpdir(),'sentinel-profile-'));
  try{
    const payload=Buffer.alloc(spec.fileBytes,0x61);
    for(let i=0;i<spec.files;i++){
      const directory=path.join(folder,'group-'+Math.floor(i/64));
      if(i%64===0)await fs.mkdir(directory);
      await fs.writeFile(path.join(directory,'file-'+i+'.txt'),payload);
    }
    const warmup=await observeFolder(folder);
    const samples=[];
    for(let i=0;i<repeats;i++){
      let profile;
      const observed=await observeFolder(folder,{onProfile:p=>{profile=p;}});
      if(!profile||observed.digest!==warmup.digest||observed.dependencyDigest!==warmup.dependencyDigest||
        observed.files!==spec.files||observed.bytes!==spec.files*spec.fileBytes)throw new Error('Profiling evidence mismatch.');
      samples.push(profile);
    }
    const summary=Object.fromEntries(metrics.map(key=>{
      const values=samples.map(s=>s[key]);
      return [key,{median:rounded(quantile(values,0.5)),p95:rounded(quantile(values,0.95)),min:rounded(Math.min(...values)),max:rounded(Math.max(...values))}];
    }));
    return {name:spec.name,files:spec.files,bytes:spec.files*spec.fileBytes,repeats,warmupRuns:1,
      matchingFingerprints:true,readCalls:samples[0].readCalls,directories:samples[0].directories,
      summary,samples:samples.map(s=>Object.fromEntries(metrics.map(k=>[k,rounded(s[k])])) )};
  }finally{await fs.rm(folder,{recursive:true,force:true});}
}
async function main(){
  if(process.argv.length!==2)throw new Error('Usage: node scripts/profile-monitor.mjs');
  const workloads=[];
  for(const spec of WORKLOADS)workloads.push(await profileSyntheticWorkload(spec));
  console.log(JSON.stringify({format:'sentinel-monitor-benchmark-v1',node:process.version,platform:process.platform,arch:process.arch,workloads,
    scope:'Synthetic warm-cache sequential profiling. Phase measurements include I/O wait and instrumentation overhead; p95 uses nearest rank on a small sample. Not production performance or security assurance.'},null,2));
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(()=>{console.error('Synthetic monitoring profile failed.');process.exitCode=2;});
}
