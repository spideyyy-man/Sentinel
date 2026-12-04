export interface BackupSnapshot { createdAt: string; sizeBytes: number; isRecoveryBackup: boolean }
export type InventoryState = 'unknown' | 'unavailable' | 'unsupported' | 'ready';
export function summarizeBackups(state: InventoryState, backups: readonly BackupSnapshot[], now: number) {
  if (state !== 'ready') return { state, count: null, totalBytes: null, latestAt: null, ageHours: null };
  const dates = backups.map(b => Date.parse(b.createdAt)).filter(t => Number.isFinite(t) && t <= now);
  const latestAt = dates.length ? Math.max(...dates) : null;
  const totalBytes = backups.every(b => Number.isSafeInteger(b.sizeBytes) && b.sizeBytes >= 0)
    ? backups.reduce((total, b) => total + b.sizeBytes, 0) : null;
  return { state, count: backups.length, totalBytes: totalBytes !== null && Number.isSafeInteger(totalBytes) ? totalBytes : null, latestAt, ageHours: latestAt === null ? null : (now - latestAt) / 3600000 };
}
export function formatStorageBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return 'Unavailable';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1048576) return (bytes/1024).toFixed(1) + ' KiB';
  if (bytes < 1073741824) return (bytes/1048576).toFixed(2) + ' MiB';
  return (bytes/1073741824).toFixed(2) + ' GiB';
}
