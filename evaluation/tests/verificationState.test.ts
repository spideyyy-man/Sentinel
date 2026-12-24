import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type { ScanResult, ScanStatus } from '../../shared/types';
import { deriveVerification, SCANNER_VERSION } from '../../shared/verificationState';
import { SqliteScanRepository } from '../../server/storage/scanRepository';

const DONE = '2026-12-02T10:00:00.000Z';
const NOW = Date.parse(DONE) + 60_000;
const HOUR = 3_600_000;

function fixture(): ScanResult {
  return {
    scanId: crypto.randomUUID(), createdAt: DONE, completedAt: DONE, durationMs: 1, status: 'completed', mode: 'fullstack',
    project: {
      projectName: 'synthetic', sourceType: 'folder', languages: [{ name: 'TypeScript', fileCount: 1, supported: 'full' }],
      assessedSnapshot: { format: 'sentinel-ingested-text-v1', digest: 'a'.repeat(64), includedFiles: 1, reportedFilesSeen: 1, reportedSkippedFiles: 0 },
    },
    findings: [], codeQualitySignals: [], stages: [], limitations: [], aiAvailable: false, perspectives: {},
    severityTotals: { Critical: 0, High: 0 }, verificationTotals: {},
    engines: [
      { id: 'layer1-secrets-config', status: 'executed' },
      { id: 'layer4-osv', status: 'skipped' },
      { id: 'external-semgrep-gitleaks', status: 'skipped' },
    ],
    coverage: {
      scannerVersion: SCANNER_VERSION,
      fileProcessing: { supportedFilesAnalyzed: 1, skippedFiles: 0 },
      securityChecks: { executedChecks: 3, applicableChecks: 5 },
      analysisCompleteness: { filesParsedUnsuccessfully: 0, filesPartiallyAnalyzed: 0, flowsSkippedDueToBudgets: 0 },
    },
  } as unknown as ScanResult;
}
const derive = (result: ScanResult, now = NOW) => deriveVerification({ status: result.status, result }, now);

test('lifecycle statuses map to non-current states', () => {
  assert.equal(deriveVerification({}).state, 'not-scanned');
  const cases: [ScanStatus, string][] = [['queued', 'queued'], ['initializing', 'running'], ['running', 'running'],
    ['cancelling', 'running'], ['failed', 'failed'], ['interrupted', 'failed'], ['cancelled', 'failed'], ['completed', 'failed']];
  for (const [status, state] of cases) assert.equal(deriveVerification({ status }).state, state, status);
});

test('complete recent evidence is current and records its basis', () => {
  const record = derive(fixture());
  assert.equal(record.state, 'current');
  assert.equal(record.reassessmentRequired, false);
  assert.equal(record.sourceFingerprint, 'a'.repeat(64));
  assert.equal(record.expiresAt, '2026-12-03T10:00:00.000Z');
  assert.equal(record.scannerVersion, SCANNER_VERSION);
  assert.equal(record.advisory.status, 'not-applicable');
  assert.deepEqual(record.unavailableChecks, [{ id: 'external-semgrep-gitleaks', status: 'skipped', required: false }]);
});

test('review, age, version and missing fingerprint transitions', () => {
  const scan = fixture();
  scan.findings = [{}] as ScanResult['findings'];
  assert.equal(derive(scan).state, 'findings-need-review');
  scan.findings = [{ review: { state: 'reviewed' } }] as ScanResult['findings'];
  assert.equal(derive(scan).state, 'current');
  assert.equal(derive(scan, Date.parse(DONE) + 24 * HOUR).state, 'stale');
  assert.equal(derive(scan, Date.parse(DONE) - 1).state, 'reassessment-required');
  scan.coverage.scannerVersion = 'older';
  assert.equal(derive(scan).state, 'reassessment-required');
  scan.coverage.scannerVersion = undefined;
  assert.equal(derive(scan).state, 'reassessment-required');
  const legacy = fixture();
  legacy.project.assessedSnapshot = undefined;
  assert.equal(derive(legacy).state, 'completed');
});

test('a skipped or failed required check never reads as current', () => {
  const breakages: ((s: ScanResult) => void)[] = [
    s => { s.status = 'partial'; },
    s => { s.engines[0].status = 'skipped'; },
    s => { s.engines[0].status = 'failed'; },
    s => { s.engines[1].status = 'failed'; },
    s => { s.engines.push({ id: 'python-ast-taint', status: 'skipped' } as ScanResult['engines'][number]); },
    s => { s.coverage.analysisCompleteness!.filesParsedUnsuccessfully = 1; },
    s => { s.project.dependencyInventories = [{ ecosystem: 'pypi', entries: [{}] }] as ScanResult['project']['dependencyInventories']; },
  ];
  for (const breakIt of breakages) {
    const scan = fixture();
    breakIt(scan);
    assert.equal(derive(scan).state, 'partial', breakIt.toString());
    assert.equal(derive(scan).reassessmentRequired, true);
  }
});

test('old advisory data and unsupported input are not current', () => {
  const scan = fixture();
  scan.engines[1].status = 'executed';
  scan.project.dependencyInventories = [{ ecosystem: 'pypi', entries: [{}], advisoryLookup: {
    mode: 'online_osv', completed: true, checkedAt: '2026-12-01T00:00:00.000Z' } }] as ScanResult['project']['dependencyInventories'];
  assert.equal(derive(scan).state, 'reassessment-required');
  const empty = fixture();
  empty.coverage.fileProcessing.supportedFilesAnalyzed = 0;
  assert.equal(derive(empty).state, 'unsupported');
});

test('verification state survives persistence and restart', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-verification-'));
  const db = path.join(dir, 'isolated.sqlite');
  let repo = new SqliteScanRepository(db);
  try {
    const owner = await repo.getOrCreateWorkspaceByTokenHash('synthetic-verification-owner');
    const result = fixture();
    await repo.createScan({ scanId: result.scanId, ownerWorkspaceId: owner, projectName: 'synthetic', sourceType: 'folder', mode: 'fullstack', stages: [], initialStatus: 'running' });
    assert.equal(deriveVerification((await repo.getScan(result.scanId))!, NOW).state, 'running');
    await repo.saveScanResult(result.scanId, result);
    const before = deriveVerification((await repo.getScan(result.scanId))!, NOW);
    assert.equal(before.state, 'current');
    await repo.close();
    repo = new SqliteScanRepository(db);
    assert.deepEqual(deriveVerification((await repo.getScan(result.scanId))!, NOW), before);
  } finally {
    await repo.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
