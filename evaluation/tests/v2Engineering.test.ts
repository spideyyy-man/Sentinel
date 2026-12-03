import test from 'node:test';
import assert from 'node:assert/strict';
import type { Finding, ScanResult } from '../../shared/types';
import { createAdaptiveResolution } from '../../src/three/adaptiveResolution';
import { evaluateReleaseGate } from '../../src/utils/releaseGate';
import { appendFindingReview, REVIEW_REASON, type FindingReview } from '../../shared/findingReview';
import { PostgresScanRepository, type PgPoolLike } from '../../server/storage/postgresScanRepository';

test('adaptive resolution is bounded and recovers only after sustained fast frames',()=>{
  const quality=createAdaptiveResolution(3,false);
  assert.equal(quality.ratio,2);
  for(let i=0;i<59;i++)quality.observe(40);
  assert.equal(quality.ratio,2);
  quality.observe(40);assert.equal(quality.ratio,1.75);
  for(let i=0;i<960;i++)quality.observe(40);
  assert.equal(quality.ratio,0.75);
  for(let i=0;i<120;i++)quality.observe(16);
  assert.equal(quality.ratio,0.75);
  for(let i=0;i<60;i++)quality.observe(16);
  assert.equal(quality.ratio,1);
});
test('adaptive controller ignores invalid timings, resets samples, preserves software mode',()=>{
  const q=createAdaptiveResolution(1.5,false);
  for(let i=0;i<59;i++)q.observe(40);
  q.resetSamples();q.observe(40);assert.equal(q.ratio,1.5);
  for(let i=0;i<100;i++) {q.observe(Infinity);q.observe(1000);q.observe(-1)}
  assert.equal(q.ratio,1.5);
  const software=createAdaptiveResolution(3,true);
  for(let i=0;i<1000;i++)software.observe(90);
  assert.equal(software.ratio,1);
});
test('release gate stays conservative for missing and unsupported coverage',()=>{
  const base={status:'completed',findings:[],coverage:{engineExecution:{unavailableEngines:0,partialEngines:0,failedEngines:0},securityChecks:{notTestedChecks:0,unsupportedChecks:0}}} as unknown as ScanResult;
  assert.equal(evaluateReleaseGate(base).status,'no-blockers-detected');
  for(const coverage of [undefined,{}, {...base.coverage,securityChecks:{notTestedChecks:0,unsupportedChecks:1}}, {...base.coverage,engineExecution:{unavailableEngines:-1,partialEngines:0,failedEngines:0}}]){
    assert.equal(evaluateReleaseGate({...base,coverage} as ScanResult).status,'review-required');
  }
});
const original={id:'SNT-0001',title:'Synthetic review',severity:'High',verificationStatus:'Strong Evidence'} as Finding;
const first:FindingReview={state:'reviewed',reason:REVIEW_REASON.reviewed,reviewedAt:'2026-12-02T10:00:00Z'};
const second:FindingReview={state:'needs-follow-up',reason:REVIEW_REASON['needs-follow-up'],reviewedAt:'2026-12-02T10:01:00Z'};
test('review helper preserves old findings and enforces capacity',()=>{
  const legacy={...original,review:first};
  const next=appendFindingReview(legacy,second);
  assert.deepEqual(next.reviewHistory,[first,second]);
  assert.equal(legacy.reviewHistory,undefined);
  assert.equal(next.severity,original.severity);
  assert.throws(()=>appendFindingReview({...original,reviewHistory:Array(200).fill(first)},second),/capacity reached/);
});
test('PostgreSQL review transaction follows scan-first lock order and rolls back capacity rejection (mock pool)',async()=>{
  let stored:Finding={...original,review:first}; const calls:string[]=[];let releases=0;
  const query=async (sql:string,values?:unknown[])=>{
    calls.push(sql);
    if(sql.startsWith('SELECT scan_id FROM scans'))return {rows:[{scan_id:'audit'}],rowCount:1};
    if(sql.startsWith('SELECT finding_json'))return {rows:[{finding_json:JSON.stringify(stored)}],rowCount:1};
    if(sql.startsWith('UPDATE scan_findings'))stored=JSON.parse(String(values?.[0]));
    return {rows:[],rowCount:0};
  };
  const pool={query,connect:async()=>({query,release:()=>{releases++}}),end:async()=>{}} as unknown as PgPoolLike;
  const repo=new PostgresScanRepository(pool);
  assert.equal(await repo.updateFindingReview('audit',original.id,second),true);
  assert.deepEqual(stored.reviewHistory,[first,second]);
  assert.equal(calls[0],'BEGIN');
  assert.match(calls[1],/scans.*FOR UPDATE/);
  assert.match(calls[2],/scan_findings.*FOR UPDATE/);
  assert.equal(calls.at(-1),'COMMIT');
  stored={...stored,reviewHistory:Array(200).fill(first)};
  const count=calls.length;
  await assert.rejects(()=>repo.updateFindingReview('audit',original.id,second),/capacity reached/);
  assert.equal(calls.at(-1),'ROLLBACK');
  assert.ok(!calls.slice(count).some(c=>c.startsWith('UPDATE')));
  assert.equal(releases,2);
  await repo.close();
});
