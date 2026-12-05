import test from 'node:test';
import assert from 'node:assert/strict';
import type { ScanResult } from '../../shared/types';
import { assessEvidenceAge, REASSESS_AFTER_MS } from '../../shared/evidenceAge';

const now=Date.parse('2026-12-04T12:00:00Z');
const fixture=()=>({status:'completed',completedAt:new Date(now-1000).toISOString(),project:{assessedSnapshot:{format:'sentinel-ingested-text-v1',digest:'a'.repeat(64),includedFiles:1,reportedFilesSeen:1,reportedSkippedFiles:0}}} as Pick<ScanResult,'status'|'completedAt'|'project'>);
test('recent evidence remains historical and never establishes live freshness',()=>{
  assert.deepEqual(assessEvidenceAge(fixture(),now),{status:'recent-historical',ageMs:1000,reassessmentDue:false,policyHours:24,liveFolderFreshness:'unknown',verified:false});
});
test('evidence expires at the policy boundary',()=>{
  const s=fixture();s.completedAt=new Date(now-REASSESS_AFTER_MS).toISOString();
  assert.equal(assessEvidenceAge(s,now).status,'expired');
  assert.equal(assessEvidenceAge(s,now).reassessmentDue,true);
  assert.equal(assessEvidenceAge(s,now-1).status,'recent-historical');
});
test('future, malformed, missing identity and incomplete scan evidence cannot pass age policy',()=>{
  for(const time of ['invalid',new Date(now+1).toISOString()]){
    const s=fixture();s.completedAt=time;assert.equal(assessEvidenceAge(s,now).status,'unavailable');
  }
  const s=fixture();s.project.assessedSnapshot=undefined;assert.equal(assessEvidenceAge(s,now).status,'unavailable');
  s.status='partial';assert.equal(assessEvidenceAge(s,now).status,'incomplete');
  assert.equal(assessEvidenceAge(s,now).verified,false);
  assert.equal(assessEvidenceAge(fixture(),NaN).status,'unavailable');
});
