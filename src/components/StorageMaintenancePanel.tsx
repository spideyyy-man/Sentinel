import { summarizeBackups, formatStorageBytes, type BackupSnapshot, type InventoryState } from '../app/storageOverview';
interface Props {
  storage: { ready:boolean; engine:string; sizeBytes:number; walSizeBytes:number; integrityOk:boolean; counts:{ workspaces:number; scans:number; findings:number } | null };
  backups: readonly BackupSnapshot[];
  inventory: InventoryState;
  stale:boolean;
  loading:boolean;
  lastUpdated:number | null;
}
export function StorageMaintenancePanel({storage,backups,inventory,stale,loading,lastUpdated}:Props) {
  const summary=summarizeBackups(inventory,backups,Date.now());
  const latest=summary.latestAt===null?'Unavailable':new Date(summary.latestAt).toLocaleString();
  const cards=[
    ['Database size',storage.ready?formatStorageBytes(storage.sizeBytes):'Unavailable'],
    ['Journal size',storage.ready&&storage.engine.toLowerCase().includes('sqlite')?formatStorageBytes(storage.walSizeBytes):'Not applicable'],
    ['Listed backup count',summary.count===null?'Unavailable':String(summary.count)],
    ['Listed backup size',formatStorageBytes(summary.totalBytes)],
  ];
  return <section aria-label="Storage maintenance" className="space-y-3 rounded-xl border border-[#2C3650] bg-[#0B0E17] p-4">
    <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-display text-sm font-semibold">Storage maintenance</h3><span className="text-xs text-[#9BB0BA]" role="status">{loading?'Refreshing…':stale?'Diagnostics are stale':storage.ready?'Storage snapshot available':'Storage unavailable'}</span></div>
    <div className="grid grid-cols-2 gap-2">{cards.map(([label,value])=><div key={label} className="rounded-lg border border-[#263540] bg-[#121726] p-3"><p className="text-[11px] text-[#9BB0BA]">{label}</p><p className="mt-1 break-words font-mono text-sm">{value}</p></div>)}</div>
    <div className="rounded-lg border border-[#263540] p-3 text-xs space-y-1">
      <p>Backup inventory: {inventory==='ready'?'Available':inventory==='unsupported'?'Not supported by this storage provider':inventory==='unknown'?'Not loaded':'Refresh failed'}</p>
      <p>Latest listed backup: {latest}{summary.ageHours!==null?' ('+summary.ageHours.toFixed(1)+' hours old)':''}</p>
      <p>Stored records: {storage.ready&&storage.counts?storage.counts.workspaces+' workspace(s) · '+storage.counts.scans+' scan(s) · '+storage.counts.findings+' finding(s)':'Unavailable'}</p>
      <p className="text-[#9BB0BA]">Storage reading: {lastUpdated===null?'Unavailable':new Date(lastUpdated).toLocaleTimeString()}. Listed backup metadata does not prove a successful restore. Review before performing maintenance.</p>
    </div>
  </section>;
}
