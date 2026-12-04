import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeBackups, formatStorageBytes } from './storageOverview';
const now = Date.parse('2026-12-04T12:00:00Z');
const backup = { createdAt:'2026-12-04T10:00:00Z',sizeBytes:2048,isRecoveryBackup:false };
test('backup inventory distinguishes unavailable from empty',()=>{
  assert.equal(summarizeBackups('unavailable',[],now).count,null);
  assert.equal(summarizeBackups('unsupported',[backup],now).count,null);
  assert.equal(summarizeBackups('unknown',[],now).totalBytes,null);
  assert.equal(summarizeBackups('ready',[],now).count,0);
  assert.equal(summarizeBackups('ready',[],now).latestAt,null);
});
test('backup summary selects newest valid timestamp regardless of order',()=>{
  const s=summarizeBackups('ready',[backup,{...backup,createdAt:'invalid'},{...backup,createdAt:'2026-12-05T00:00:00Z'},{...backup,createdAt:'2026-12-04T08:00:00Z'}],now);
  assert.equal(s.ageHours,2);assert.equal(s.count,4);assert.equal(s.totalBytes,8192);
});
test('storage sizes do not present invalid values as zero',()=>{
  assert.equal(formatStorageBytes(null),'Unavailable');
  assert.equal(formatStorageBytes(NaN),'Unavailable');
  assert.equal(formatStorageBytes(0),'0 B');
  assert.equal(formatStorageBytes(2048),'2.0 KiB');
  assert.equal(summarizeBackups('ready',[{...backup,sizeBytes:-1}],now).totalBytes,null);
});
