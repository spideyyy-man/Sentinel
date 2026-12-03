import test from 'node:test';
import assert from 'node:assert/strict';
import type { ScanResult } from '../../shared/types';
import { evaluateReleaseGate } from '../../src/utils/releaseGate';

function fixture(status: string, findings: object[] = [], unavailableEngines = 0, notTestedChecks = 0) {
  return { status, findings, coverage: { engineExecution: { unavailableEngines, partialEngines: 0, failedEngines: 0 }, securityChecks: { notTestedChecks, unsupportedChecks: 0 } } } as unknown as ScanResult;
}
test('release gate blocks evidence-backed high severity findings', () => {
  assert.equal(evaluateReleaseGate(fixture('completed', [{severity:'High',verificationStatus:'Strong Evidence'}])).status,'blocked');
});
test('release gate does not clear incomplete or unreviewed results', () => {
  for (const scan of [fixture('partial'),fixture('completed',[],1),fixture('completed',[],0,1),fixture('completed',[{severity:'Medium',verificationStatus:'Needs Review'}])]) {
    assert.equal(evaluateReleaseGate(scan).status,'review-required');
  }
});
test('release gate describes scope rather than guaranteeing safety', () => {
  assert.equal(evaluateReleaseGate(fixture('completed')).status,'no-blockers-detected');
});
