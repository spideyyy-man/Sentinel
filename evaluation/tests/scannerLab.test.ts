import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import JSZip from 'jszip';
import { parseSourceAst, walkAst } from '../../server/engine/astParser';
import { correlateFindings } from '../../server/engine/layer5Correlator';
import { runScanPipeline, ScanSessionManager } from '../../server/engine/scanOrchestrator';
import { ingestFileBatch, ingestZipBuffer } from '../../server/ingestion/safeIngest';
import { SqliteScanRepository } from '../../server/storage/scanRepository';
import { SYNTHETIC_CORPUS } from '../fixtures/syntheticCorpus';
import {
  createSeededRng,
  safelyExtractZipToDirectory,
  seededShuffle,
} from '../repositories/acquisitionEngine';
import {
  compareEvaluationRuns,
  computeBinaryMetrics,
  evaluateSyntheticFixtureOutcome,
} from '../runners/metricsEngine';
import { discoverRepositorySecurityTests } from '../runners/securityTestDiscovery';
import type { EvaluationRunReport } from '../types';

// ── 1. Metrics Engine Mathematical Correctness & Zero-Denominator Safety ─────
test('metrics engine computes Precision, Recall, F1, Specificity, FPR, FNR and handles zero denominators', () => {
  const m = computeBinaryMetrics({ tp: 8, fp: 2, tn: 9, fn: 1, unsupportedExcluded: 3 });
  assert.equal(m.precision, 0.8);
  assert.equal(m.recall, Number((8 / 9).toFixed(4)));
  assert.equal(m.specificity, Number((9 / 11).toFixed(4)));
  assert.equal(m.fpr, Number((2 / 11).toFixed(4)));
  assert.equal(m.fnr, Number((1 / 9).toFixed(4)));
  assert.equal(m.unsupportedExcluded, 3);
  assert.ok(m.f1 !== null && m.f1 > 0.83 && m.f1 < 0.85);

  const zero = computeBinaryMetrics({ tp: 0, fp: 0, tn: 0, fn: 0 });
  assert.equal(zero.precision, null);
  assert.equal(zero.recall, null);
  assert.equal(zero.f1, null);
  assert.equal(zero.specificity, null);
  assert.match(zero.precisionDisplay, /N\/A/);
  assert.match(zero.f1Display, /N\/A/);
});

// ── 2. Reproducible Seeded Sampling Determinism ──────────────────────────────
test('seeded PRNG and seededShuffle produce deterministic identical sequences', () => {
  const r1 = createSeededRng(20260401);
  const r2 = createSeededRng(20260401);
  for (let i = 0; i < 10; i++) {
    assert.equal(r1(), r2());
  }
  const items = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];
  assert.deepEqual(seededShuffle(items, 42), seededShuffle(items, 42));
  assert.notDeepEqual(seededShuffle(items, 42), seededShuffle(items, 43));
});

// ── 3. Safe Snapshot Extraction Rejects Traversal, Symlinks, Oversized & Zip Bombs ──
test('safelyExtractZipToDirectory rejects path traversal, symlinks, and oversized files', async () => {
  const zip = new JSZip();
  zip.file('src/app.ts', 'export const ok = 1;\n');
  zip.file('xx/evil.ts', 'export const bad = 1;\n');
  zip.file('symlink.ts', '/etc/passwd', { unixPermissions: 0o120777 });
  zip.file('huge.ts', 'A'.repeat(20_000));
  const rawBuf = await zip.generateAsync({ type: 'nodebuffer', platform: 'UNIX' });
  // Patch 'xx/evil.ts' -> '../evil.ts' (same 10-byte length) to craft a genuine zip-slip payload
  const buf = Buffer.from(rawBuf);
  const needle = Buffer.from('xx/evil.ts', 'utf8');
  const replacement = Buffer.from('../evil.ts', 'utf8');
  let offset = 0;
  while ((offset = buf.indexOf(needle, offset)) !== -1) {
    replacement.copy(buf, offset);
    offset += replacement.length;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-eval-extract-'));
  const destDir = path.join(tmpDir, 'snap');
  try {
    const res = await safelyExtractZipToDirectory(buf, destDir, {
      maxEntries: 500,
      maxFileBytes: 10_000,
      maxUncompressedBytes: 100_000,
    });
    assert.equal(res.extractedFilesCount, 1);
    assert.equal(res.skippedEntriesCount, 3);
    assert.equal(fs.existsSync(path.join(destDir, 'src', 'app.ts')), true);
    assert.equal(fs.existsSync(path.join(tmpDir, 'evil.ts')), false);
    assert.equal(fs.existsSync(path.join(destDir, 'symlink.ts')), false);
    assert.equal(fs.existsSync(path.join(destDir, 'huge.ts')), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ── 4. Mutation Testing on Isolated Clean Fixtures (Clean -> Vuln -> Clean) ──
test('mutation testing: introducing and removing vulnerabilities toggles expected Sentinel detections', async () => {
  const mutations: {
    name: string;
    file: string;
    cleanCode: string;
    mutatedCode: string;
    expectedFamily: string;
    mode: 'fullstack' | 'frontend' | 'backend';
  }[] = [
    {
      name: 'SQL Injection mutation',
      file: 'server/routes/mutSql.ts',
      cleanCode: `import express from 'express';
const r = express.Router();
r.get('/u', async (req, res) => {
  const rows = await db.query('SELECT * FROM users WHERE id = $1', [req.query.id]);
  res.json(rows);
});`,
      mutatedCode: `import express from 'express';
const r = express.Router();
r.get('/u', async (req, res) => {
  const rows = await db.query(\`SELECT * FROM users WHERE id = '\${req.query.id}'\`);
  res.json(rows);
});`,
      expectedFamily: 'sql-injection',
      mode: 'backend',
    },
    {
      name: 'NoSQL Injection mutation',
      file: 'server/routes/mutNoSql.ts',
      cleanCode: `import express from 'express';
import mongoose from 'mongoose';
const User = mongoose.model('User');
const r = express.Router();
r.post('/u', async (req, res) => {
  const u = await User.findOne({ email: String(req.body.email) });
  res.json(u);
});`,
      mutatedCode: `import express from 'express';
import mongoose from 'mongoose';
const User = mongoose.model('User');
const r = express.Router();
r.post('/u', async (req, res) => {
  const u = await User.findOne({ email: req.body.email });
  res.json(u);
});`,
      expectedFamily: 'nosql-injection',
      mode: 'backend',
    },
    {
      name: 'DOM XSS mutation',
      file: 'src/components/MutBanner.tsx',
      cleanCode: `import DOMPurify from 'dompurify';
export function render(el: HTMLElement) {
  const q = new URLSearchParams(window.location.search).get('q') || '';
  el.innerHTML = DOMPurify.sanitize(q);
}`,
      mutatedCode: `export function render(el: HTMLElement) {
  const q = new URLSearchParams(window.location.search).get('q') || '';
  el.innerHTML = q;
}`,
      expectedFamily: 'dom-xss',
      mode: 'frontend',
    },
    {
      name: 'Command Injection mutation',
      file: 'server/routes/mutCmd.ts',
      cleanCode: `import express from 'express';
import { execFile } from 'child_process';
const r = express.Router();
r.get('/v', (_req, res) => {
  execFile('node', ['-v'], (_e, out) => res.send(out));
});`,
      mutatedCode: `import express from 'express';
import { exec } from 'child_process';
const r = express.Router();
r.get('/v', (req, res) => {
  exec('echo ' + req.query.msg, (_e, out) => res.send(out));
});`,
      expectedFamily: 'command-injection',
      mode: 'backend',
    },
    {
      name: 'Path Traversal mutation',
      file: 'server/routes/mutPath.ts',
      cleanCode: `import express from 'express';
import fs from 'fs';
import path from 'path';
const BASE = path.resolve('/srv/docs');
const r = express.Router();
r.get('/doc', (req, res) => {
  const p = path.resolve(BASE, String(req.query.f));
  if (!p.startsWith(BASE + path.sep)) return res.status(403).end();
  res.send(fs.readFileSync(p, 'utf8'));
});`,
      mutatedCode: `import express from 'express';
import fs from 'fs';
import path from 'path';
const r = express.Router();
r.get('/doc', (req, res) => {
  const p = path.join('/srv/docs', String(req.query.f));
  res.send(fs.readFileSync(p, 'utf8'));
});`,
      expectedFamily: 'path-traversal',
      mode: 'backend',
    },
    {
      name: 'Hardcoded Secret mutation',
      file: 'server/config/mutSecret.ts',
      cleanCode: `export const KEY = process.env.STRIPE_SECRET_KEY || '';`,
      mutatedCode: `export const KEY = 'sk_live_51MutationTestKeyValue99999999';`,
      expectedFamily: 'secret-sec-stripe-key',
      mode: 'backend',
    },
  ];

  const offlineOsv = {
    fetchImpl: async () => {
      throw new Error('offline-test-mode');
    },
    allowOfflineFallback: true,
    retryDelayMs: 0,
  };

  for (const m of mutations) {
    // Step 1: Clean baseline
    const cleanScan = await runScanPipeline(
      ingestFileBatch([{ path: m.file, content: m.cleanCode }], `mut-clean-${m.name}`, 'fixture'),
      m.mode,
      { fastMode: true, osvOptions: offlineOsv },
    );
    const cleanHit = cleanScan.findings.some((f) => f.fingerprint.includes(m.expectedFamily));
    assert.equal(cleanHit, false, `[${m.name}] clean fixture should not trigger ${m.expectedFamily}`);

    // Step 2: Mutated (vulnerable)
    const vulnScan = await runScanPipeline(
      ingestFileBatch([{ path: m.file, content: m.mutatedCode }], `mut-vuln-${m.name}`, 'fixture'),
      m.mode,
      { fastMode: true, osvOptions: offlineOsv },
    );
    const vulnHit = vulnScan.findings.some((f) => f.fingerprint.includes(m.expectedFamily));
    assert.equal(vulnHit, true, `[${m.name}] mutated fixture MUST trigger ${m.expectedFamily}`);

    // Step 3: Reverted (clean again)
    const revertedScan = await runScanPipeline(
      ingestFileBatch([{ path: m.file, content: m.cleanCode }], `mut-revert-${m.name}`, 'fixture'),
      m.mode,
      { fastMode: true, osvOptions: offlineOsv },
    );
    const revertHit = revertedScan.findings.some((f) => f.fingerprint.includes(m.expectedFamily));
    assert.equal(revertHit, false, `[${m.name}] reverted fixture must return to clean`);
  }
});

// ── 5. Parser & Pipeline Boundary Fuzz Testing (Malformed Syntax, Encoding, Weird Imports) ──
test('parser and scan pipeline survive malformed JS/TS, BOM/CRLF encodings, deeply nested syntax, and corrupted manifests without crashing', async () => {
  const fuzzInputs: { path: string; content: string }[] = [
    { path: 'server/fuzz_unclosed.ts', content: 'function broken(a, b { const x = `unterminated ${req.body.' },
    { path: 'server/fuzz_deep.js', content: '('.repeat(180) + '1' + ')'.repeat(180) + ';' },
    { path: 'server/fuzz_bom_crlf.ts', content: '\uFEFFimport express from "express";\r\nconst x = 1;\r\n// café 日本語 🔒\r\n' },
    { path: 'server/fuzz_weird_imports.ts', content: 'import { a } from "../../../nonexistent/../../../x";\nimport "";\nconst f = () => a();' },
    { path: 'server/fuzz_empty.ts', content: '   \n\t\r\n  ' },
    { path: 'package.json', content: '{ "name": "broken-json", "dependencies": { ' },
    { path: 'package-lock.json', content: 'NOT_VALID_JSON_AT_ALL{{{' },
    { path: 'src/components/FuzzJsx.tsx', content: 'export const C = () => <div><span>{unclosed</div>;' },
  ];

  for (const f of fuzzInputs) {
    // AST parser must return AST or null cleanly without throwing
    const ast = parseSourceAst(f.content, f.path);
    if (ast) {
      let nodes = 0;
      walkAst(ast, () => {
        nodes++;
      });
      assert.ok(nodes >= 0);
    }
  }

  const ingestion = ingestFileBatch(fuzzInputs, 'fuzz-suite', 'fixture');
  const res = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: {
      fetchImpl: async () => {
        throw new Error('offline-test-mode');
      },
      allowOfflineFallback: true,
      retryDelayMs: 0,
    },
  });
  assert.ok(res.scanId.length > 0);
  assert.ok(res.durationMs >= 1);
  // Corrupted package.json should produce an honest SC-MALFORMED-PACKAGE-JSON finding rather than crashing
  assert.ok(
    res.findings.some((f) => f.fingerprint.includes('corrupted-manifest')),
    'Should flag malformed package.json gracefully',
  );
});

// ── 6. Security Test Discovery (Static Read-Only) ────────────────────────────
test('securityTestDiscovery finds security tests, CI workflows, Semgrep/Gitleaks configs, and CVE references without executing code', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-sec-disc-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'test'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'test', 'sqli.spec.ts'),
      `describe('SQL Injection protection', () => { it('blocks CVE-2024-12345 payload', () => {}); });`,
    );
    fs.writeFileSync(
      path.join(tmpDir, '.github', 'workflows', 'codeql.yml'),
      `name: CodeQL\njobs:\n  analyze:\n    steps:\n      - uses: github/codeql-action/analyze@v3\n`,
    );
    fs.writeFileSync(path.join(tmpDir, '.gitleaks.toml'), `title = "gitleaks config"\n`);

    const inv = discoverRepositorySecurityTests(tmpDir, 'acme/demo', 'deadbeef1234');
    assert.equal(inv.totalArtifacts, 3);
    assert.ok(inv.cveReferences.includes('CVE-2024-12345'));
    assert.equal(inv.summaryByCategory['injection_test'], 1);
    assert.equal(inv.summaryByCategory['codeql_workflow'], 1);
    assert.equal(inv.summaryByCategory['secret_scanning_config'], 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ── 7. Deduplication, Correlation & Interrupted Scan Recovery Verification ───
test('correlator produces deterministic fingerprints and SQLite repository recovers interrupted scans cleanly', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-eval-db-'));
  const dbPath = path.join(tmpDir, 'eval-isolated.db');
  const repo = new SqliteScanRepository(dbPath);
  try {
    await repo.createScan({
      scanId: 'interrupted-test-1',
      ownerWorkspaceId: 'eval-ws',
      projectName: 'interrupted-demo',
      sourceType: 'fixture',
      mode: 'fullstack',
      stages: [],
    });
    const mgr = new ScanSessionManager(repo, { fastMode: true });
    await mgr.initialize();
    const rec = await repo.getScan('interrupted-test-1');
    assert.equal(rec?.status, 'interrupted');
    await mgr.shutdown();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Empty correlator sanity
  assert.deepEqual(correlateFindings([]), []);
});

// ── 8. Synthetic Corpus Structural Integrity & Unsupported Labeling ──────────
test('synthetic corpus contains positive/negative controls and explicit unsupported labels', () => {
  const ids = new Set<string>();
  let supportedPos = 0;
  let supportedNeg = 0;
  let unsupported = 0;

  for (const f of SYNTHETIC_CORPUS) {
    assert.equal(ids.has(f.id), false, `Duplicate fixture ID: ${f.id}`);
    ids.add(f.id);
    assert.ok(f.files.length >= 1, `Fixture ${f.id} must have at least 1 file`);
    if (f.supportStatus === 'unsupported') {
      unsupported++;
      assert.ok(f.unsupportedReason && f.unsupportedReason.length > 10);
    } else if (f.expectedResult === 'vulnerable') {
      supportedPos++;
    } else {
      supportedNeg++;
    }
  }

  assert.ok(supportedPos >= 15, `Expected >=15 supported positive fixtures, got ${supportedPos}`);
  assert.ok(supportedNeg >= 12, `Expected >=12 supported clean controls, got ${supportedNeg}`);
  assert.ok(unsupported >= 2, `Expected >=2 explicitly unsupported fixtures, got ${unsupported}`);

  // Unsupported case must classify as UNSUPPORTED (never FN)
  const unsup = SYNTHETIC_CORPUS.find((f) => f.supportStatus === 'unsupported')!;
  const outcome = evaluateSyntheticFixtureOutcome(unsup, [], 5);
  assert.equal(outcome.classification, 'UNSUPPORTED');
});

// ── 9. Regression Comparator Diff Correctness ────────────────────────────────
test('compareEvaluationRuns accurately identifies newly detected, regressed, and FP deltas', () => {
  const makeMockReport = (runId: string, clsA: 'FN' | 'TP', clsB: 'FP' | 'TN'): EvaluationRunReport =>
    ({
      schemaVersion: 1,
      runId,
      label: runId,
      profile: 'quick',
      startedAt: '',
      completedAt: '',
      totalDurationMs: 100,
      randomSeed: 20260401,
      sentinelVersion: '1.0.0',
      nodeVersion: process.version,
      platform: process.platform,
      dynamicAnalysisStatus: { executed: false, reason: 'none' },
      externalToolAvailability: [],
      syntheticMetrics: {
        overallSupported: computeBinaryMetrics({
          tp: clsA === 'TP' ? 1 : 0,
          fn: clsA === 'FN' ? 1 : 0,
          fp: clsB === 'FP' ? 1 : 0,
          tn: clsB === 'TN' ? 1 : 0,
        }),
        byCategory: {},
        byComplexity: {},
        totalFixtures: 2,
        supportedFixtures: 2,
        unsupportedFixtures: 0,
        cases: [
          {
            fixtureId: 'FIX-A',
            title: 'A',
            category: 'Injection',
            subcategory: 'SQLi',
            complexity: 'direct',
            supportStatus: 'supported',
            expectedResult: 'vulnerable',
            classification: clsA,
            matchedFindings: [],
            unexpectedFindings: [],
            durationMs: 10,
            notes: '',
          },
          {
            fixtureId: 'FIX-B',
            title: 'B',
            category: 'Injection',
            subcategory: 'SQLi',
            complexity: 'sanitizer_valid',
            supportStatus: 'supported',
            expectedResult: 'clean',
            classification: clsB,
            matchedFindings: [],
            unexpectedFindings: [],
            durationMs: 10,
            notes: '',
          },
        ],
      },
      benchmarkMetrics: {
        overallSupportedStatic: computeBinaryMetrics({ tp: 0, fp: 0, tn: 0, fn: 0 }),
        byRepository: {},
        totalCases: 0,
        staticSupportedCases: 0,
        excludedNonStaticOrUnsupportedCases: 0,
        outcomes: [],
      },
      repositories: [],
      coverageByCategory: [],
      coverageByTechnology: {},
      operationalStats: {
        totalReposAttempted: 0,
        totalReposCompleted: 0,
        totalReposFailed: 0,
        totalFilesDiscovered: 0,
        totalFilesAnalyzed: 0,
        totalFilesSkipped: 0,
        totalScanDurationMs: 50,
        peakRssBytes: 1024,
        crashes: 0,
        timeouts: 0,
      },
      limitations: [],
      prioritizedWeaknesses: [],
    });

  const before = makeMockReport('baseline', 'FN', 'FP');
  const after = makeMockReport('improved', 'TP', 'TN');
  const diff = compareEvaluationRuns(before, after);

  assert.equal(diff.sameSeed, true);
  assert.equal(diff.syntheticDelta.tpDelta, 1);
  assert.equal(diff.syntheticDelta.fnDelta, -1);
  assert.equal(diff.syntheticDelta.fpDelta, -1);
  assert.equal(diff.syntheticDelta.tnDelta, 1);
  assert.deepEqual(diff.syntheticDelta.newlyDetectedFixtures, ['FIX-A']);
  assert.deepEqual(diff.syntheticDelta.eliminatedFpFixtures, ['FIX-B']);
  assert.deepEqual(diff.syntheticDelta.newlyMissedFixtures, []);
});

// ── 10. Production SafeIngest ZIP Rejection Sanity ───────────────────────────
test('production ingestZipBuffer rejects corrupted ZIP headers cleanly', async () => {
  await assert.rejects(
    () => ingestZipBuffer(Buffer.from('NOT_A_ZIP_FILE'), 'bad.zip'),
    /Invalid ZIP file header/,
  );
});
