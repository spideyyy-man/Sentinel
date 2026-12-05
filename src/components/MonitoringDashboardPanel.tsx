import { useRef, useState } from 'react';
import { AdvisoryComparisonPanel } from './AdvisoryComparisonPanel';
import { MONITOR_SNAPSHOT_MAX_BYTES, parseMonitorDashboardSnapshot, type MonitorDashboardSnapshot } from '../../shared/monitorDashboard';

export function MonitoringDashboardPanel(){
  const [snapshot,setSnapshot]=useState<MonitorDashboardSnapshot|null>(null);
  const [message,setMessage]=useState('');
  const request=useRef(0);
  async function load(file:File|undefined){
    if(!file)return;
    const id=++request.current;
    setSnapshot(null);setMessage('Reading local snapshot…');
    try{
      if(file.size>MONITOR_SNAPSHOT_MAX_BYTES)throw new Error('Snapshot too large.');
      const text=(await file.text()).replace(/^\uFEFF/,'');
      const next=parseMonitorDashboardSnapshot(JSON.parse(text));
      if(id!==request.current)return;
      setSnapshot(next);setMessage('Local snapshot loaded. This is not live monitoring.');
    }catch{
      if(id!==request.current)return;
      setMessage('Snapshot rejected. Export a valid monitoring dashboard JSON file.');
    }
  }
  function clear(){request.current++;setSnapshot(null);setMessage('Snapshot cleared.');}
  const groups=snapshot?[{title:'Recent observations',rows:snapshot.recentEvents},{title:'Pending reassessment requests',rows:snapshot.requests},{title:'Recent execution attempts',rows:snapshot.recentAttempts}]:[];
  return <section className="space-y-3" aria-label="Monitoring dashboard">
    <h3 className="font-display text-xs font-semibold uppercase tracking-[0.08em] text-[#9BB0BA]">Monitoring &amp; reassessment</h3>
    <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-3 space-y-3">
      <p className="text-xs text-[#B3C0C6]">Import a local monitoring snapshot. Nothing is uploaded or automatically scanned. Export a new snapshot to refresh this view.</p>
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-xs">Monitoring JSON <input type="file" accept=".json,application/json" className="block mt-1 max-w-full text-xs" onChange={e=>{const file=e.currentTarget.files?.[0];e.currentTarget.value='';void load(file);}}/></label>
        {snapshot&&<button type="button" className="rounded border border-[#30404B] px-3 py-1 text-xs" onClick={clear}>Clear snapshot</button>}
      </div>
      <p role="status" className="text-xs text-[#9BB0BA]">{message||'No monitoring snapshot imported.'}</p>
      {snapshot&&<>
        <p className="text-xs text-[#F6C177]">Historical export: {new Date(snapshot.exportedAt).toLocaleString()} · Unsigned · No verification issued</p>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {[['Observations',snapshot.events],['Pending requests',snapshot.pending],['Attempts',snapshot.attempts],['Running at export',snapshot.running]].map(([label,value])=><div key={label} className="rounded border border-[#263540] p-2"><p className="text-xs text-[#9BB0BA]">{label}</p><p className="text-lg font-semibold">{value??'Unknown'}</p></div>)}
        </div>
        {groups.map(group=><div key={group.title} className="space-y-1">
          <h4 className="text-xs font-semibold">{group.title}</h4>
          {group.rows.length?<div className="max-h-48 overflow-auto"><table className="w-full text-xs text-left"><thead><tr><th>Project label</th><th>Time</th><th>Status</th></tr></thead><tbody>{group.rows.map((row,i)=><tr key={i} className="border-t border-[#263540]"><td className="font-mono py-1">{row.project}</td><td>{new Date(row.at).toLocaleString()}</td><td>{row.status.replaceAll('-',' ')}</td></tr>)}</tbody></table></div>:<p className="text-xs text-[#82939C]">No entries in this export.</p>}
        </div>)}
        <p className="text-xs text-[#82939C]">Up to 20 recent rows per category. Project labels are shortened identifiers, not authenticated project names. Pending requests are not resolved by importing this file.</p>
      </>}
    </div>
    <AdvisoryComparisonPanel />
  </section>;
}
