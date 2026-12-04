export interface RuntimeReading {
  uptimeSec: number;
  rssMb: number;
  heapUsedMb: number;
}
export interface RuntimeSample extends RuntimeReading { at: number }
export const MAX_RUNTIME_SAMPLES = 30;
export function appendRuntimeSample(history: readonly RuntimeSample[], reading: RuntimeReading, at: number): RuntimeSample[] {
  const sample = { at, uptimeSec: reading.uptimeSec, rssMb: reading.rssMb, heapUsedMb: reading.heapUsedMb };
  if (!Object.values(sample).every(v => typeof v === 'number' && Number.isFinite(v) && v >= 0)) return [...history];
  const last = history[history.length - 1];
  if (last && (at <= last.at || reading.uptimeSec < last.uptimeSec)) return [sample];
  return [...history, sample].slice(-MAX_RUNTIME_SAMPLES);
}
export function formatUptime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Unavailable';
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor(total / 3600) % 24;
  const minutes = Math.floor(total / 60) % 60;
  return days ? days + 'd ' + hours + 'h ' + minutes + 'm' : hours ? hours + 'h ' + minutes + 'm' : minutes + 'm ' + total % 60 + 's';
}
export function formatMemory(value: number): string {
  return Number.isFinite(value) && value >= 0 ? value.toFixed(1) + ' MB' : 'Unavailable';
}
