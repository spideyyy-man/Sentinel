export const MONITOR_SNAPSHOT_MAX_BYTES=65536;
const eventStates=['unchanged-observed','changed','expired','unavailable'] as const;
const attemptStates=['running','completed','partial','failed','cancelled','timed-out'] as const;
type Row={project:string;at:string;status:string};
export interface MonitorDashboardSnapshot {
  format:'sentinel-monitor-dashboard-v1';
  exportedAt:string;
  verified:false;
  events:number;
  pending:number;
  attempts:number|null;
  running:number|null;
  recentEvents:Row[];
  requests:Row[];
  recentAttempts:Row[];
}
const count=(n:unknown):n is number=>typeof n==='number'&&Number.isSafeInteger(n)&&n>=0;
const record=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
function timestamp(value:unknown):string{
  if(typeof value!=='string'||!Number.isFinite(Date.parse(value)))throw new Error('Invalid snapshot timestamp.');
  return new Date(value).toISOString();
}
function rows(value:unknown,states:readonly string[]):Row[]{
  if(!Array.isArray(value)||value.length>20)throw new Error('Invalid snapshot rows.');
  return value.map(item=>{
    if(!record(item)||typeof item.project!=='string'||!(/^[a-f0-9]{12}$/.test(item.project)||item.project==='unknown')||
      typeof item.status!=='string'||!states.includes(item.status))throw new Error('Invalid snapshot row.');
    return {project:item.project,at:timestamp(item.at),status:item.status};
  });
}
export function parseMonitorDashboardSnapshot(value:unknown):MonitorDashboardSnapshot{
  if(!record(value)||value.format!=='sentinel-monitor-dashboard-v1'||value.verified!==false||
    !count(value.events)||!count(value.pending)||value.pending>value.events||
    !(value.attempts===null||count(value.attempts))||!(value.running===null||count(value.running))||
    ((value.attempts===null)!==(value.running===null))||
    (typeof value.attempts==='number'&&typeof value.running==='number'&&value.running>value.attempts))throw new Error('Invalid monitoring snapshot.');
  const recentEvents=rows(value.recentEvents,eventStates),requests=rows(value.requests,eventStates.slice(1)),recentAttempts=rows(value.recentAttempts,attemptStates);
  if(recentEvents.length>value.events||requests.length>value.pending||recentAttempts.length>(value.attempts??0))throw new Error('Inconsistent snapshot counts.');
  return {format:'sentinel-monitor-dashboard-v1',exportedAt:timestamp(value.exportedAt),verified:false,events:value.events,pending:value.pending,attempts:value.attempts,running:value.running,recentEvents,requests,recentAttempts};
}
