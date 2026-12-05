// Browser-safe validation and comparison of unsigned, local advisory observations.
export const MAX_COMPONENTS=200, MAX_AGE_MS=24*60*60*1000, MAX_MATCHES=5000;
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
export const advisoryId=s=>typeof s==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(s);
const count=n=>Number.isSafeInteger(n)&&n>=0;
export function parseAdvisoryObservation(value){
  if(value?.format!=='sentinel-advisory-observation-v1'||value.verified!==false||
    !hex(value.inventoryDigest)||typeof value.checkedAt!=='string'||!Number.isFinite(Date.parse(value.checkedAt))||
    !count(value.queried)||value.queried===0||value.queried>MAX_COMPONENTS||!count(value.skipped)||
    !(value.omittedEntries===null||count(value.omittedEntries))||!Array.isArray(value.matches)||value.matches.length>MAX_MATCHES)
    throw new Error('Invalid advisory observation.');
  const seen=new Set();
  const matches=value.matches.map(m=>{
    if(!hex(m?.component)||!advisoryId(m?.id))throw new Error('Invalid advisory match.');
    const key=JSON.stringify([m.component,m.id]);
    if(seen.has(key))throw new Error('Duplicate advisory match.');
    seen.add(key);return {component:m.component,id:m.id};
  });
  return {format:'sentinel-advisory-observation-v1',checkedAt:new Date(value.checkedAt).toISOString(),
    inventoryDigest:value.inventoryDigest,queried:value.queried,skipped:value.skipped,omittedEntries:value.omittedEntries,matches,verified:false};
}
export function compareAdvisories(previous,current,now=Date.now()){
  const result=(status,newlyObserved=null,noLongerObserved=null)=>({status,newlyObserved,noLongerObserved,reassessmentRequired:status!=='no-new-matches',verified:false});
  let oldObservation,latestObservation;
  try{oldObservation=parseAdvisoryObservation(previous);latestObservation=parseAdvisoryObservation(current);}
  catch{return result('unavailable');}
  if(!Number.isFinite(now))return result('unavailable');
  const before=Date.parse(oldObservation.checkedAt),after=Date.parse(latestObservation.checkedAt);
  if(before>after||after>now||now-after>=MAX_AGE_MS)return result('stale-or-unavailable');
  if(oldObservation.inventoryDigest!==latestObservation.inventoryDigest||oldObservation.queried!==latestObservation.queried||oldObservation.skipped!==latestObservation.skipped||oldObservation.omittedEntries!==latestObservation.omittedEntries)return result('inventory-differs');
  const key=m=>JSON.stringify([m.component,m.id]);
  const old=new Set(oldObservation.matches.map(key)),latest=new Set(latestObservation.matches.map(key));
  const added=[...latest].filter(k=>!old.has(k)).length,removed=[...old].filter(k=>!latest.has(k)).length;
  return result(added?'new-matches':removed?'matches-changed':'no-new-matches',added,removed);
}
