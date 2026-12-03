import test from 'node:test';
import assert from 'node:assert/strict';
import type { ScanResult, Finding } from '../../shared/types';
import { assessAssurance } from '../../shared/assuranceAssessment';

function fixture() {
  return {
    status:'completed',findings:[],
    coverage:{
      engineExecution:{totalEngines:2,availableEngines:2,executedEngines:2,partialEngines:0,unavailableEngines:0,skippedEngines:0,failedEngines:0},
      fileProcessing:{totalFilesSeen:3,supportedFilesAnalyzed:3,skippedFiles:0,unsupportedFiles:0,skippedReasons:[]},
      securityChecks:{applicableChecks:4,executedChecks:4,triggeredChecks:0,passedChecks:4,notTestedChecks:0,unsupportedChecks:0},
      analysisCompleteness:{filesDiscovered:3,filesFullyAnalyzed:3,filesFiltered:0,filesParsedUnsuccessfully:0,filesPartiallyAnalyzed:0,modulesUnresolved:0,flowsSkippedDueToBudgets:0,budgetExhaustionReasons:[]},
      untestedOrLimitedAreas:[]
    }
  } as unknown as ScanResult;
}
test('even fully populated local evidence cannot issue verification',()=>{
  const result=assessAssurance(fixture());
  assert.equal(result.readiness,'ready-for-independent-review');
  assert.equal(result.verified,false);
  assert.deepEqual(result.reasons,[]);
  assert.equal(result.requiredExternalEvidence.length,3);
});
test('missing or empty coverage cannot be interpreted as complete',()=>{
  for(const coverage of [undefined,{}, {...fixture().coverage,engineExecution:{totalEngines:0,availableEngines:0,executedEngines:0}}]){
    const result=assessAssurance({...fixture(),coverage} as ScanResult);
    assert.equal(result.readiness,'incomplete');assert.equal(result.verified,false);
  }
});
test('coverage gaps and invalid counters prevent readiness',()=>{
  for(const alter of [
    (s:ScanResult)=>{s.coverage.engineExecution.skippedEngines=1},
    (s:ScanResult)=>{s.coverage.fileProcessing.unsupportedFiles=1},
    (s:ScanResult)=>{s.coverage.securityChecks.executedChecks=3},
    (s:ScanResult)=>{s.coverage.securityChecks.passedChecks=NaN},
    (s:ScanResult)=>{s.coverage.analysisCompleteness!.filesPartiallyAnalyzed=1},
    (s:ScanResult)=>{s.coverage.analysisCompleteness!.flowsSkippedDueToBudgets=1},
    (s:ScanResult)=>{s.coverage.untestedOrLimitedAreas=['Unknown coverage']},
    (s:ScanResult)=>{s.status='partial'}
  ]){
    const s=fixture();alter(s);assert.equal(assessAssurance(s).readiness,'incomplete');
  }
});
test('recorded findings require review regardless of local annotations',()=>{
  const s=fixture();
  s.findings=[{severity:'Low',verificationStatus:'Needs Review',review:{state:'reviewed'}} as unknown as Finding];
  assert.equal(assessAssurance(s).readiness,'review-required');
  assert.equal(assessAssurance(s).verified,false);
});
test('serious evidence-backed finding takes precedence over incomplete coverage',()=>{
  const s=fixture();s.status='partial';
  s.findings=[{severity:'High',verificationStatus:'Strong Evidence'} as Finding];
  const r=assessAssurance(s);
  assert.equal(r.readiness,'blocked');
  assert.ok(r.reasons.includes('scan-not-completed'));
  assert.ok(r.reasons.includes('serious-evidence-backed-findings'));
  assert.equal(r.verified,false);
});
