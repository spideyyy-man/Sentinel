import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type { ScanStageState, ScanStatus } from '../../shared/types';
import { SqliteScanRepository } from '../../server/storage/scanRepository';

test('restart recovery persists all unfinished states and preserves terminal metadata',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'sentinel-recovery-state-'));
  const db=path.join(dir,'isolated.sqlite');
  let repo=new SqliteScanRepository(db);
  const active:ScanStatus[]=['queued','initializing','running','cancelling'];
  const terminal:ScanStatus[]=['completed','partial','failed','interrupted','cancelled'];
  const stages:ScanStageState[]=[
    {id:'ingestion',label:'Ingestion',status:'completed',detail:'Finished',startedAt:1,completedAt:2},
    {id:'backend_analysis',label:'Analysis',status:'running',detail:'In progress',startedAt:3}
  ];
  try {
    const owner=await repo.getOrCreateWorkspaceByTokenHash('synthetic-recovery-owner');
    const ids=new Map<ScanStatus,string>();
    for(const status of [...active,...terminal]){
      const id=crypto.randomUUID();ids.set(status,id);
      await repo.createScan({scanId:id,ownerWorkspaceId:owner,projectName:'recovery-control',sourceType:'folder',mode:'fullstack',stages,initialStatus:status});
    }
    const terminalBefore=await Promise.all(terminal.map(s=>repo.getScan(ids.get(s)!)));
    await repo.close();repo=new SqliteScanRepository(db);
    assert.equal(await repo.markInFlightScansInterrupted(),4);
    assert.equal(await repo.countActiveScans(),0);
    for(const status of active){
      const saved=await repo.getScan(ids.get(status)!);
      assert.equal(saved?.status,'interrupted');
      assert.equal(saved?.ownerWorkspaceId,owner);
      assert.deepEqual(saved?.stages[0],stages[0]);
      assert.equal(saved?.stages[1].status,'failed');
      assert.match(saved?.error??'',/restart/);
    }
    assert.deepEqual(await Promise.all(terminal.map(s=>repo.getScan(ids.get(s)!))),terminalBefore);
    const snapshot=await Promise.all([...ids.values()].map(id=>repo.getScan(id)));
    await repo.close();repo=new SqliteScanRepository(db);
    assert.equal(await repo.markInFlightScansInterrupted(),0);
    assert.deepEqual(await Promise.all([...ids.values()].map(id=>repo.getScan(id))),snapshot);
  }finally{await repo.close();fs.rmSync(dir,{recursive:true,force:true})}
});
