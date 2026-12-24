import { useEffect, useRef, useState } from 'react';
import { compareAdvisories, parseAdvisoryObservation } from '../../shared/advisoryObservation.mjs';

type Observation=ReturnType<typeof parseAdvisoryObservation>;
const MAX_BYTES=2*1024*1024;

export function AdvisoryComparisonPanel(){
  const [previous,setPrevious]=useState<Observation|null>(null);
  const [current,setCurrent]=useState<Observation|null>(null);
  const [messages,setMessages]=useState({previous:'',current:''});
  const [now,setNow]=useState(Date.now);
  const generations=useRef({previous:0,current:0});
  useEffect(()=>{
    const timer=window.setInterval(()=>setNow(Date.now()),30000);
    return ()=>window.clearInterval(timer);
  },[]);
  async function load(which:'previous'|'current',file:File|undefined){
    if(!file)return;
    const generation=++generations.current[which];
    const set=which==='previous'?setPrevious:setCurrent;
    set(null);setMessages(m=>({...m,[which]:'Reading…'}));
    try{
      if(file.size>MAX_BYTES)throw new Error('File exceeds limit.');
      const next=parseAdvisoryObservation(JSON.parse((await file.text()).replace(/^\uFEFF/,'')));
      if(generation!==generations.current[which])return;
      set(next);setNow(Date.now());setMessages(m=>({...m,[which]:'Loaded local observation.'}));
    }catch{
      if(generation!==generations.current[which])return;
      setMessages(m=>({...m,[which]:'Invalid advisory observation.'}));
    }
  }
  function clear(){
    generations.current.previous++;generations.current.current++;
    setPrevious(null);setCurrent(null);setMessages({previous:'',current:''});
  }
  const result=previous&&current?compareAdvisories(previous,current,now):null;
  return <section aria-label="Dependency advisory comparison" className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-3 space-y-3">
    <h3 className="font-semibold">Dependency advisory comparison</h3>
    <p className="text-xs text-[#B4BDD0]">Import two locally exported observations of the same exact-version inventory. The browser makes no advisory requests and uploads nothing.</p>
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
      {(['previous','current'] as const).map(which=><div key={which}>
        <label className="text-xs">{which==='previous'?'Previous observation':'Current observation'}<input type="file" accept=".json,application/json" className="block mt-1 max-w-full text-xs" onChange={e=>{const file=e.currentTarget.files?.[0];e.currentTarget.value='';void load(which,file);}}/></label>
        <p role="status" className="text-xs text-[#9BB0BA]">{messages[which]}</p>
      </div>)}
    </div>
    <button type="button" onClick={clear} className="rounded border border-[#2C3650] px-3 py-1 text-xs">Clear observations</button>
    {current&&<div className="text-xs text-[#B4BDD0] space-y-1">
      <p>Current observation: {new Date(current.checkedAt).toLocaleString()}</p>
      <p>Exact versions queried: {current.queried} · Skipped entries: {current.skipped} · Omitted: {current.omittedEntries??'Unknown'} · Matches: {current.matches.length}</p>
    </div>}
    {result&&<div role="status" className="rounded border border-[#2C3650] p-2 space-y-1">
      <p className={result.reassessmentRequired?'text-[#F6C177]':'text-[#B4BDD0]'}>{result.status.replaceAll('-',' ')} · {result.reassessmentRequired?'Reassessment recommended':'No additional matches observed'}</p>
      <p className="text-xs">Newly observed: {result.newlyObserved??'Unknown'} · No longer observed: {result.noLongerObserved??'Unknown'}</p>
    </div>}
    <p className="text-xs text-[#8792AB]">Unsigned historical evidence. No new matches does not mean no existing vulnerabilities. Imports never clear pending requests or certify the project.</p>
  </section>;
}
