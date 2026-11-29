import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import {
  ingestFileBatch,
  ingestZipBuffer,
  parseGitHubRepoUrl,
  sanitizeArchivePath,
} from '../ingestion/safeIngest';
import { getVulnerableFixtureFiles, VULNERABLE_FIXTURE_PROJECT_NAME } from '../fixtures/vulnerableAppFixture';
import { runScanPipeline } from './scanOrchestrator';

test('safeIngest rejects path traversal and absolute paths', () => {
  assert.equal(sanitizeArchivePath('../../etc/passwd').ok, false);
  assert.equal(sanitizeArchivePath('/etc/passwd').ok, false);
  assert.equal(sanitizeArchivePath('C:\\Windows\\system32').ok, false);
  assert.equal(sanitizeArchivePath('src/server/index.ts').ok, true);
});

test('safeIngest rejects invalid ZIP headers and corrupted buffers', async () => {
  await assert.rejects(
    () => ingestZipBuffer(Buffer.from('not-a-zip-file'), 'broken.zip'),
    /Invalid ZIP file header/,
  );
  await assert.rejects(
    () => ingestZipBuffer(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0xff, 0xff]), 'corrupt.zip'),
    /Corrupted or unsupported ZIP archive/,
  );
});

test('safeIngest extracts valid ZIP safely and drops traversal/ignored entries', async () => {
  const zip = new JSZip();
  zip.file('demo-app/src/index.ts', 'export const ok = true;');
  zip.file('demo-app/node_modules/pkg/index.js', 'module.exports = 1;');
  const buf = await zip.generateAsync({ type: 'nodebuffer' });

  const result = await ingestZipBuffer(buf, 'demo-app.zip');
  assert.equal(result.files.length, 1);
  assert.equal(result.files[0].path, 'src/index.ts');
  assert.ok(result.skippedFiles >= 1);

  const batch = ingestFileBatch(
    [
      { path: 'src/ok.ts', content: 'export const x = 1;' },
      { path: '../escape.ts', content: 'bad' },
    ],
    'batch-test',
  );
  assert.equal(batch.files.length, 1);
  assert.equal(batch.skippedFiles, 1);
});

test('parseGitHubRepoUrl enforces strict https://github.com allowlist (SSRF protection)', () => {
  assert.deepEqual(parseGitHubRepoUrl('https://github.com/expressjs/express'), {
    owner: 'expressjs',
    repo: 'express',
    branch: undefined,
  });
  assert.throws(() => parseGitHubRepoUrl('http://127.0.0.1:3000/owner/repo'), /Only public https:\/\/github\.com/);
  assert.throws(() => parseGitHubRepoUrl('https://evil.example/owner/repo'), /Only public https:\/\/github\.com/);
  assert.throws(() => parseGitHubRepoUrl('https://github.com/only-owner'), /owner and repository name/);
});

test('scan mode (frontend vs backend vs fullstack) changes executed checks and findings', async () => {
  const fixtureFiles = getVulnerableFixtureFiles();
  const ingestion = ingestFileBatch(
    fixtureFiles.map((f) => ({ path: f.path, content: f.content })),
    VULNERABLE_FIXTURE_PROJECT_NAME,
    'fixture',
  );

  const feScan = await runScanPipeline(ingestion, 'frontend', { fastMode: true });
  const beScan = await runScanPipeline(ingestion, 'backend', { fastMode: true });
  const fsScan = await runScanPipeline(ingestion, 'fullstack', { fastMode: true });

  // Frontend mode skips backend analysis stage and includes Code Quality signals
  assert.equal(feScan.stages.find((s) => s.id === 'backend_analysis')?.status, 'skipped');
  assert.ok(feScan.codeQualitySignals.length > 0, 'Frontend scan should report maintainability signals separately');
  assert.ok(
    feScan.findings.some((f) => f.cweId === 'CWE-79'),
    'Frontend scan should detect dangerouslySetInnerHTML XSS',
  );
  assert.equal(
    feScan.findings.some((f) => f.cweId === 'CWE-89'),
    false,
    'Frontend scan must not execute backend SQLi rules',
  );

  // Backend mode skips frontend analysis stage and detects SQLi, CMDi, Path Traversal, SSRF, BOLA, Weak Hash, JWT
  assert.equal(beScan.stages.find((s) => s.id === 'frontend_analysis')?.status, 'skipped');
  assert.equal(beScan.codeQualitySignals.length, 0, 'Backend-only mode should omit frontend quality signals');
  for (const expectedCwe of ['CWE-89', 'CWE-78', 'CWE-22', 'CWE-918', 'CWE-639', 'CWE-916', 'CWE-347']) {
    assert.ok(
      beScan.findings.some((f) => f.cweId === expectedCwe),
      `Backend scan should detect ${expectedCwe}`,
    );
  }

  // Full stack combines both without duplicating global finding IDs
  assert.ok(fsScan.findings.length > feScan.findings.length);
  assert.ok(fsScan.findings.length > beScan.findings.length);
  const uniqueIds = new Set(fsScan.findings.map((f) => f.id));
  assert.equal(uniqueIds.size, fsScan.findings.length, 'Every global finding ID must be unique');

  // Severity total sum must equal unique global finding count
  const severitySum = Object.values(fsScan.severityTotals).reduce((a, b) => a + b, 0);
  assert.equal(severitySum, fsScan.findings.length);

  // Multi-perspective mapping: sum of perspective counts >= unique total (single finding maps to multiple perspectives)
  const perspectiveAssociations = Object.values(fsScan.perspectives).reduce(
    (sum, p) => sum + p.uniqueFindingCount,
    0,
  );
  assert.ok(
    perspectiveAssociations > fsScan.findings.length,
    'Multi-perspective mapping should link vulnerabilities across multiple perspectives without inflating global count',
  );

  // Static taint findings must not falsely report Confirmed (must be Strong Evidence)
  const sqli = fsScan.findings.find((f) => f.cweId === 'CWE-89');
  assert.ok(sqli, 'SQLi finding must exist');
  assert.equal(sqli.verificationStatus, 'Strong Evidence');
  assert.ok(sqli.taintPath && sqli.taintPath.length >= 2, 'SQLi finding must carry real source-to-sink taint steps');

  // Secrets must be masked in stored evidence snippets
  const secretFinding = fsScan.findings.find((f) => f.cweId === 'CWE-798');
  assert.ok(secretFinding, 'Secret finding must exist');
  assert.equal(
    secretFinding.evidence[0].snippet.includes('99sentinelFixtureKeyExample00123456'),
    false,
    'Raw secret value must be masked in evidence',
  );
});

test('clean project produces zero findings and unsupported language reports honest partial coverage', async () => {
  const cleanIngestion = ingestFileBatch(
    [
      {
        path: 'src/math.ts',
        content: 'export function add(a: number, b: number): number { return a + b; }\n',
      },
    ],
    'clean-lib',
    'folder',
  );
  const cleanRes = await runScanPipeline(cleanIngestion, 'fullstack', { fastMode: true });
  assert.equal(cleanRes.findings.length, 0);

  const goIngestion = ingestFileBatch(
    [{ path: 'main.go', content: 'package main\nfunc hello() string { return "ok" }\n' }],
    'go-service',
    'folder',
  );
  const goRes = await runScanPipeline(goIngestion, 'backend', { fastMode: true });
  assert.equal(goRes.status, 'partial');
  assert.ok(
    goRes.project.unsupportedEcosystemWarnings.some((w) => w.includes('Go')),
    'Must honestly report unsupported Go ecosystem',
  );
});
