import fs from 'node:fs/promises';
import path from 'node:path';
import { observeFolder } from './folder-monitor.mjs';
import { classifyPathForIngestion, sanitizeRelativePath, looksLikeBinaryBytes, INGESTION_LIMITS } from '../shared/ingestionFilter';
import type { IngestionResult, IngestedFile } from '../shared/types';
import { runScanPipeline } from '../server/engine/scanOrchestrator';
import { identifyIngestedSnapshot } from '../server/storage/snapshotIdentity';
import { identifyMonitorContent } from '../server/storage/monitorContentIdentity';
import { buildAssuranceReport } from '../shared/assuranceReport';

export async function collectReassessmentInput(folder:string, signal:AbortSignal) {
  const root=await fs.realpath(folder);
  const files:IngestedFile[]=[];
  let acceptedBytes=0, skipped=0;
  const reasons=new Map<string,number>();
  const skip=(reason:string)=>{skipped++;reasons.set(reason,(reasons.get(reason)??0)+1);};
  const observation=await observeFolder(root,{
    signal,
    collectFile(relative:string,bytes:number){
      const safe=sanitizeRelativePath(relative);
      if(!safe.ok||safe.normalized!==relative){skip('Unsupported relative path');return false;}
      const decision=classifyPathForIngestion(relative);
      if(!decision.accepted){skip('Unsupported file or ignored path');return false;}
      if(bytes>INGESTION_LIMITS.maxFileBytes||files.length>=INGESTION_LIMITS.maxFiles||acceptedBytes+bytes>INGESTION_LIMITS.maxUncompressedBytes){
        skip('Analysis input budget exceeded');return false;
      }
      return true;
    },
    onFile(relative:string,buffer:Buffer){
      const content=buffer.toString('utf8');
      if(looksLikeBinaryBytes(buffer)||!Buffer.from(content,'utf8').equals(buffer)){skip('Binary or non-UTF-8 content');return;}
      files.push({path:relative,content,size:buffer.length});acceptedBytes+=buffer.length;
    },
  });
  if(signal.aborted||!files.length)throw new Error('No eligible assessment input.');
  if(observation.excludedDirectories) reasons.set('Generated directories excluded (contents not enumerated)',observation.excludedDirectories);
  const input:IngestionResult={
    projectName:'local-monitored-project',sourceType:'folder',sourceLabel:'local monitored folder',
    files,totalFilesSeen:observation.files,skippedFiles:skipped,skippedReasons:[...reasons].map(([k,n])=>k+' ('+n+')'),
    totalBytes:acceptedBytes,
  };
  return {input,observation};
}

/** Fixed offline static pipeline. Does not execute project code, install dependencies or publish reports. */
async function main(){
  const [folder,expectedRoot]=process.argv.slice(2);
  if(!folder||!/^[a-f0-9]{64}$/.test(expectedRoot??'')||process.argv.length!==4)throw new Error('Invalid reassessment arguments.');
  process.env.SENTINEL_OFFLINE_MODE='true';
  process.env.SENTINEL_ENABLE_NATIVE_SCANNERS='false';
  const controller=new AbortController();
  const cancel=()=>controller.abort();
  process.once('SIGTERM',cancel);process.once('SIGINT',cancel);
  const {input,observation}=await collectReassessmentInput(folder,controller.signal);
  if(observation.rootId!==expectedRoot)throw new Error('Folder identity mismatch.');
  const result=await runScanPipeline(input,'fullstack',{signal:controller.signal,onlinePyPiOsvLookup:false,languageMode:'auto'});
  if(controller.signal.aborted)throw new Error('Cancelled.');
  const after=await observeFolder(folder,{signal:controller.signal});
  if(after.rootId!==observation.rootId||after.digest!==observation.digest||after.files!==observation.files||after.bytes!==observation.bytes||after.excludedDirectories!==observation.excludedDirectories)throw new Error('Folder changed during assessment.');
  const snapshot=identifyIngestedSnapshot(input,'local-monitor:'+expectedRoot);
  if(snapshot)result.project.assessedSnapshot=snapshot;
  const monitorContent=identifyMonitorContent(input);
  if(monitorContent&&result.status==='completed')result.project.monitorContent=monitorContent;
  // Write only aggregate evidence; never include source, snippets, paths or credentials.
  const report=buildAssuranceReport(result);
  console.log('SENTINEL_REASSESSMENT_RESULT '+JSON.stringify({format:'sentinel-reassessment-result-v1',rootId:expectedRoot,scanStatus:result.status,scanId:result.scanId,completedAt:result.completedAt,observationDigest:observation.digest,report,verified:false}));
}
if(process.argv[1] && /(?:^|[\\/])reassess-worker\.ts$/.test(process.argv[1])){
  main().catch(()=>{console.error('Local reassessment unavailable or cancelled.');process.exitCode=2;});
}
