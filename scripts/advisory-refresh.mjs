import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const MAX_COMPONENTS=200, MAX_AGE_MS=24*60*60*1000;
const MAX_RESPONSE=1024*1024, MAX_MATCHES=5000;
const hash=s=>createHash('sha256').update(s).digest('hex');
const advisoryId=s=>typeof s==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(s);
const validCount=n=>Number.isSafeInteger(n)&&n>=0;
const exactNpm=/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const exactPyPI=/^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)*)?$/i;
const property=(properties,name)=>Array.isArray(properties)?properties.find(p=>p?.name===name)?.value:undefined;
export function selectQueries(bom){
  if(bom?.bomFormat!=='CycloneDX'||bom.specVersion!=='1.6'||!Array.isArray(bom.components)||
      bom.components.length>10000||typeof property(bom.metadata?.properties,'sentinel:inventoryScope')!=='string')throw new Error('Expected Sentinel dependency inventory export.');
  const unique=new Map();let skipped=0;
  for(const c of bom.components){
    const ecosystem=property(c?.properties,'sentinel:ecosystem'), name=c?.name, version=c?.version;
    const validName=typeof name==='string'&&name.length<=214&&(ecosystem==='npm'?/^(?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(name):/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(name));
    if(!['npm','pypi'].includes(ecosystem)||!validName||typeof version!=='string'||version.length>100||
      property(c.properties,'sentinel:versionStatus')!=='reported-resolved'||!(ecosystem==='npm'?exactNpm:exactPyPI).test(version)){skipped++;continue;}
    const query={package:{name,ecosystem:ecosystem==='npm'?'npm':'PyPI'},version};
    unique.set(JSON.stringify(query),query);
  }
  const queries=[...unique.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,q])=>q);
  if(queries.length>MAX_COMPONENTS)throw new Error('Inventory exceeds advisory query budget.');
  const omitted=property(bom.metadata.properties,'sentinel:omittedEntries');
  const omittedEntries=typeof omitted==='string'&&/^\d{1,8}$/.test(omitted)?Number(omitted):null;
  return {queries,skipped,omittedEntries,inventoryDigest:hash(JSON.stringify(queries))};
}
async function boundedJSON(response){
  if(!response.ok||!response.body)throw new Error('Advisory service unavailable.');
  const reader=response.body.getReader();let size=0;const chunks=[];
  try{
    while(true){
      const {done,value}=await reader.read();if(done)break;
      size+=value.byteLength;
      if(size>MAX_RESPONSE)throw new Error('Response exceeded budget.');
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}
export async function refreshAdvisories(bom,{online=false,fetchImpl=globalThis.fetch,signal}={}){
  const selected=selectQueries(bom);
  if(!online||process.env.SENTINEL_OFFLINE_MODE==='true')throw new Error('Online advisory refresh is not enabled.');
  if(!selected.queries.length)throw new Error('No exact versions eligible for lookup.');
  const matches=[];
  for(let offset=0;offset<selected.queries.length;offset+=50){
    const queries=selected.queries.slice(offset,offset+50);
    const timeout=AbortSignal.timeout(15000);
    const response=await fetchImpl('https://api.osv.dev/v1/querybatch',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({queries}),redirect:'error',
      signal:signal?AbortSignal.any([signal,timeout]):timeout,
    });
    const body=await boundedJSON(response);
    if(!Array.isArray(body?.results)||body.results.length!==queries.length)throw new Error('Incomplete advisory response.');
    for(let i=0;i<queries.length;i++){
      const row=body.results[i];
      if(!row||typeof row!=='object'||Array.isArray(row)||row.next_page_token||
        (row.vulns!==undefined&&!Array.isArray(row.vulns)))throw new Error('Unsupported advisory response.');
      const ids=new Set();
      for(const advisory of row.vulns??[]){
        if(!advisoryId(advisory?.id))throw new Error('Invalid advisory identifier.');
        ids.add(advisory.id);
      }
      for(const id of ids){
        if(matches.length>=MAX_MATCHES)throw new Error('Advisory match budget exceeded.');
        matches.push({component:hash(JSON.stringify(queries[i])),id});
      }
    }
  }
  matches.sort((a,b)=>JSON.stringify(a)<JSON.stringify(b)?-1:JSON.stringify(a)>JSON.stringify(b)?1:0);
  return {format:'sentinel-advisory-observation-v1',checkedAt:new Date().toISOString(),inventoryDigest:selected.inventoryDigest,
    queried:selected.queries.length,skipped:selected.skipped,omittedEntries:selected.omittedEntries,matches,verified:false,
    scope:'OSV matches for selected exact manifest versions only; not installed dependencies, disclosure dates, complete coverage or security approval.'};
}
function valid(value){
  return value?.format==='sentinel-advisory-observation-v1'&&value.verified===false&&
    typeof value.inventoryDigest==='string'&&/^[a-f0-9]{64}$/.test(value.inventoryDigest)&&
    typeof value.checkedAt==='string'&&Number.isFinite(Date.parse(value.checkedAt))&&
    validCount(value.queried)&&value.queried>0&&value.queried<=MAX_COMPONENTS&&validCount(value.skipped)&&
    (value.omittedEntries===null||validCount(value.omittedEntries))&&Array.isArray(value.matches)&&value.matches.length<=MAX_MATCHES&&
    value.matches.every(m=>typeof m?.component==='string'&&/^[a-f0-9]{64}$/.test(m.component)&&advisoryId(m.id));
}
export function compareAdvisories(previous,current,now=Date.now()){
  const result=(status,newlyObserved=null,noLongerObserved=null)=>({status,newlyObserved,noLongerObserved,reassessmentRequired:status!=='no-new-matches',verified:false});
  if(!valid(previous)||!valid(current)||!Number.isFinite(now))return result('unavailable');
  const before=Date.parse(previous.checkedAt),after=Date.parse(current.checkedAt);
  if(before>after||after>now||now-after>=MAX_AGE_MS)return result('stale-or-unavailable');
  if(previous.inventoryDigest!==current.inventoryDigest||previous.queried!==current.queried||previous.skipped!==current.skipped||previous.omittedEntries!==current.omittedEntries)return result('inventory-differs');
  const key=m=>JSON.stringify([m.component,m.id]);
  const old=new Set(previous.matches.map(key)),latest=new Set(current.matches.map(key));
  const added=[...latest].filter(k=>!old.has(k)).length,removed=[...old].filter(k=>!latest.has(k)).length;
  return result(added?'new-matches':removed?'matches-changed':'no-new-matches',added,removed);
}
async function readJSON(filename){
  const stat=await fs.stat(filename);
  if(!stat.isFile()||stat.size>2*1024*1024)throw new Error('Invalid input file.');
  return JSON.parse((await fs.readFile(filename,'utf8')).replace(/^\uFEFF/,''));
}
async function main(){
  const [mode,a,b,...extra]=process.argv.slice(2);
  if(extra.length||!a||!b||!((mode==='refresh'&&b==='--online')||mode==='compare')){
    console.error('Usage: node scripts/advisory-refresh.mjs refresh <sentinel-sbom.json> --online | compare <previous.json> <current.json>');
    process.exitCode=1;return;
  }
  if(mode==='refresh'){console.log(JSON.stringify(await refreshAdvisories(await readJSON(a),{online:true}),null,2));return;}
  const result=compareAdvisories(await readJSON(a),await readJSON(b));
  console.log(JSON.stringify(result,null,2));
  if(result.reassessmentRequired)process.exitCode=2;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(()=>{console.error('Advisory observation unavailable; do not treat missing results as no risk. Check input, consent, offline setting and service availability.');process.exitCode=2;});
}
