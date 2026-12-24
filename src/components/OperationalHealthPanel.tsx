import { formatMemory, formatUptime, type RuntimeSample } from '../app/runtimeHistory';
interface Props {
  runtime: { uptimeSec:number; rssMb:number; heapUsedMb:number };
  storage: { ready:boolean; integrityOk:boolean; backupCount:number };
  history: readonly RuntimeSample[];
  lastUpdated: number | null;
  stale: boolean;
}
export function OperationalHealthPanel({runtime,storage,history,lastUpdated,stale}:Props) {
  const max = Math.max(1,...history.map(s=>Math.max(s.rssMb,s.heapUsedMb)));
  const points=(key:'rssMb'|'heapUsedMb')=>history.map((s,i)=>
    (8+i*304/Math.max(1,history.length-1)).toFixed(1)+','+(92-80*s[key]/max).toFixed(1)).join(' ');
  const cards=[
    {label:'Service uptime',value:formatUptime(runtime.uptimeSec)},
    {label:'Process resident memory',value:formatMemory(runtime.rssMb)},
    {label:'JavaScript heap used',value:formatMemory(runtime.heapUsedMb)},
    {label:'Database readiness',value:storage.ready?(storage.integrityOk?'Integrity OK':'Check needed'):'Unavailable'},
  ];
  return <section aria-label="Operational health" className="space-y-3 rounded-xl border border-[#2C3650] bg-[#0B0E17] p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-display text-sm font-semibold">Operational health</h3>
      <span className={stale?'text-xs text-[#F6C177]':'text-xs text-[#9BB0BA]'} role="status">{stale?'Last reading — refresh failed':'Latest diagnostic snapshot'}</span>
    </div>
    <div className="grid grid-cols-2 gap-2">
      {cards.map(c=><div key={c.label} className="rounded-lg border border-[#263540] bg-[#121726] p-3"><p className="text-[11px] text-[#9BB0BA]">{c.label}</p><p className="mt-1 break-words font-mono text-sm font-semibold">{c.value}</p></div>)}
    </div>
    <div className="rounded-lg border border-[#263540] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2"><h4 className="text-xs font-medium">Process memory history</h4><span className="text-[11px] text-[#9BB0BA]">{history.length}/30 snapshots</span></div>
      {history.length>1?<svg viewBox="0 0 320 100" className="mt-2 w-full max-h-32" role="img" aria-label="Process resident memory and JavaScript heap samples">
        {[12,52,92].map(y=><line key={y} x1="8" x2="312" y1={y} y2={y} stroke="#2C3650" strokeDasharray="3 4"/>)}
        <polyline points={points('rssMb')} fill="none" stroke="#75DDB1" strokeWidth="2"/>
        <polyline points={points('heapUsedMb')} fill="none" stroke="#88BCE8" strokeWidth="2"/>
      </svg>:<p className="py-4 text-xs text-[#9BB0BA]">Refresh diagnostics to compare memory snapshots.</p>}
      <p className="text-[11px] text-[#9BB0BA]"><span className="text-[#75DDB1]">Resident memory</span> · <span className="text-[#88BCE8]">JS heap</span> · Scale 0–{max.toFixed(1)} MB. Samples in collection order, not a continuous time series.</p>
    </div>
    <p className="text-[11px] text-[#9BB0BA]">Last successful refresh: {lastUpdated===null?'Unavailable':new Date(lastUpdated).toLocaleTimeString()}. Manual snapshots only; history stays in this dialog. CPU and total system/GPU memory are not measured.</p>
  </section>;
}
