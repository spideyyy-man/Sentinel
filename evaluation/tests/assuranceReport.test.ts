import test from 'node:test';
import assert from 'node:assert/strict';
import type { ScanResult } from '../../shared/types';
import { buildAssuranceReport } from '../../shared/assuranceReport';

function fixture():ScanResult {
  return {status:'partial',completedAt:'2026-12-02T10:00:00Z',project:{projectName:'PRIVATE_PROJECT',sourceLabel:'PRIVATE_PATH',assessedSnapshot:{
    format:'sentinel-ingested-text-v1',digest:'a'.repeat(64),includedFiles:2,reportedFilesSeen:3,reportedSkippedFiles:1,extra:'PRIVATE_CONTENT'}},
    findings:[],coverage:{engineExecution:{totalEngines:2,executedEngines:1,partialEngines:1},
      fileProcessing:{totalFilesSeen:3,supportedFilesAnalyzed:2,skippedFiles:1,skippedReasons:['PRIVATE_REASON']},
      untestedOrLimitedAreas:['PRIVATE_LIMITATION']}} as unknown as ScanResult;
}
test('assurance report preserves explicit unknowns and does not claim approval',()=>{
  const report=buildAssuranceReport(fixture());
  assert.equal(report.format,'sentinel-assurance-evidence-v1');
  assert.equal(report.assessment.verified,false);
  assert.equal(report.assessment.readiness,'incomplete');
  assert.equal(report.coverage.engines.executed,1);
  assert.equal(report.coverage.engines.failed,null);
  assert.equal(report.coverage.checks.applicable,null);
  assert.equal(report.independentReview.status,'not-performed');
  assert.equal(report.independentReview.decision,null);
  assert.equal(report.freshness,'unknown-current-folder');
});
test('aggregate assurance report omits raw source labels and arbitrary metadata',()=>{
  const report=buildAssuranceReport(fixture());
  assert.equal(report.identity?.digest,'a'.repeat(64));
  assert.equal(report.coverage.limitedAreas,1);
  assert.ok(!JSON.stringify(report).includes('PRIVATE_'));
});
test('legacy records and malformed counters stay unknown',()=>{
  const scan=fixture();
  scan.project.assessedSnapshot=undefined;
  scan.coverage.engineExecution.totalEngines=-1;
  scan.coverage.engineExecution.executedEngines=NaN;
  const report=buildAssuranceReport(scan);
  assert.equal(report.identity,null);
  assert.equal(report.coverage.engines.total,null);
  assert.equal(report.coverage.engines.executed,null);
  assert.equal(report.assessment.verified,false);
});
