import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { runLayer3SourceToSink } from '../../server/engine/layer3SourceToSink';
import { buildHtmlReport, buildJsonReportObject } from '../../shared/reportBuilder';
import type { IngestionResult, ScanResult } from '../../shared/types';
import {
  compareSentinelVsExternalTool,
  mapExternalFindingToSentinelCategory,
  parseGitleaksJsonOutput,
  parseOsvScannerJsonOutput,
  parseSemgrepJsonOutput,
  parseTrivyJsonOutput,
} from '../adapters/externalToolAdapters';
import {
  ensureVersionedDatasetManifests,
  getDatasetFixtures,
} from '../datasets/datasetRegistry';
import { PHASE7_REGRESSION_FIXTURES } from '../fixtures/phase7Regressions';
import { aggregateSyntheticMetrics, evaluateSyntheticFixtureOutcome } from '../runners/metricsEngine';
import { runRuleQualityAnalysis } from '../runners/ruleQualityAnalyzer';

function makeIngestion(
  projectName: string,
  files: { path: string; content: string }[],
): IngestionResult {
  return {
    projectName,
    sourceType: 'folder',
    sourceLabel: projectName,
    files: files.map((f) => ({
      path: f.path,
      content: f.content,
      size: Buffer.byteLength(f.content, 'utf8'),
    })),
    totalFilesSeen: files.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: files.reduce((s, f) => s + Buffer.byteLength(f.content, 'utf8'), 0),
  };
}

async function scanFiles(
  projectName: string,
  files: { path: string; content: string }[],
  mode: 'frontend' | 'backend' | 'fullstack' = 'fullstack',
): Promise<ScanResult> {
  return runScanPipeline(makeIngestion(projectName, files), mode, {
    fastMode: true,
    osvOptions: { allowOfflineFallback: true },
  });
}

test('Phase 7: Frozen dataset immutability & heldout-v1 exposed_validation classification', () => {
  const { manifests } = ensureVersionedDatasetManifests();
  assert.equal(manifests['synthetic-v1'].frozen, true);
  assert.equal(manifests['synthetic-v1'].supportedCases, 52);
  assert.equal(manifests['synthetic-v2'].frozen, true);
  assert.equal(manifests['synthetic-v2'].supportedCases, 73);
  assert.equal(manifests['heldout-v1'].frozen, true);
  assert.equal(manifests['heldout-v1'].exposureStatus, 'exposed_validation');
  assert.equal(manifests['heldout-v1'].supportedCases, 16);
  assert.equal(manifests['heldout-v2'].frozen, true);
  assert.ok(
    manifests['heldout-v2'].exposureStatus === 'blind_heldout' ||
      manifests['heldout-v2'].exposureStatus === 'exposed_validation',
  );
  assert.equal(manifests['heldout-v2'].supportedCases, 32);
  assert.ok(manifests['synthetic-v3'].supportedCases > manifests['synthetic-v2'].supportedCases);
});

test('Phase 7: HO-05 root-cause fix suppresses Layer 2 DOM XSS FP on cross-file DOMPurify while still catching unsanitized cross-file XSS', async () => {
  const cleanRes = await scanFiles(
    'p7-ho05-clean',
    [
      {
        path: 'src/client/utils/url.ts',
        content: `import DOMPurify from 'dompurify';
export function getSafeHtml(): string {
  const q = new URLSearchParams(window.location.search).get('msg') || '';
  return DOMPurify.sanitize(q);
}
`,
      },
      {
        path: 'src/client/Modal.tsx',
        content: `import React from 'react';
import { getSafeHtml } from './utils/url';
export function Modal() {
  const html = getSafeHtml();
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
`,
      },
    ],
    'frontend',
  );
  assert.equal(
    cleanRes.findings.filter((f) => f.fingerprint.includes('dom-xss')).length,
    0,
    'Cross-file DOMPurify-sanitized dangerouslySetInnerHTML must not trigger DOM XSS FP',
  );

  const vulnRes = await scanFiles(
    'p7-ho05-vuln',
    [
      {
        path: 'src/client/utils/url.ts',
        content: `export function getRawHtml(): string {
  return new URLSearchParams(window.location.search).get('msg') || '';
}
`,
      },
      {
        path: 'src/client/Modal.tsx',
        content: `import React from 'react';
import { getRawHtml } from './utils/url';
export function Modal() {
  const html = getRawHtml();
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
`,
      },
    ],
    'frontend',
  );
  assert.ok(
    vulnRes.findings.some((f) => f.fingerprint.includes('dom-xss')),
    'Unsanitized cross-file dangerouslySetInnerHTML must still be detected',
  );
});

test('Phase 7: HO-06 root-cause fix detects conditional-branch reassignment taint across if/switch/try', async () => {
  const res = await scanFiles(
    'p7-ho06-branch',
    [
      {
        path: 'src/routes/redirect.ts',
        content: `import express from 'express';
const router = express.Router();
router.get('/go', (req, res) => {
  let target = '/home';
  if (req.query.next) {
    target = String(req.query.next);
  }
  return res.redirect(target);
});
export default router;
`,
      },
    ],
    'backend',
  );
  assert.ok(
    res.findings.some((f) => f.fingerprint.includes('open-redirect')),
    'Conditional branch reassignment into res.redirect() must be detected via branch env join',
  );
});

test('Phase 7: Promise.resolve().then() chain & decodeURIComponent propagate taint accurately', async () => {
  const res = await scanFiles(
    'p7-promise-then',
    [
      {
        path: 'src/routes/evalPromise.ts',
        content: `import express from 'express';
const router = express.Router();
router.post('/eval', (req, res) => {
  Promise.resolve(req.body.script).then((code) => {
    const out = eval(code);
    res.json({ out });
  });
});
export default router;
`,
      },
    ],
    'backend',
  );
  assert.ok(
    res.findings.some((f) => f.fingerprint.includes('dynamic-code-execution')),
    'Promise.resolve().then() must propagate taint into eval()',
  );
});

test('Phase 7: Browser & backend AST improvements (postMessage, window.localStorage, JWT alg:none, CORS origin:true)', async () => {
  const res = await scanFiles(
    'p7-ast-rules',
    [
      {
        path: 'src/client/bridge.ts',
        content: `export function listen(cb: (v: string) => void) {
  window.addEventListener('message', (e) => {
    cb(String(e.data));
  });
  window.localStorage.setItem('accessToken', 'tok');
}
`,
      },
      {
        path: 'src/server/auth.ts',
        content: `import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
const app = express();
app.use(cors({ origin: true, credentials: true }));
export function check(t: string) {
  return jwt.verify(t, process.env.SECRET!, { algorithms: ['HS256', 'none'] });
}
`,
      },
    ],
    'fullstack',
  );

  assert.ok(res.findings.some((f) => f.fingerprint.includes('postmessage-origin')), 'Must detect postMessage missing origin check');
  assert.ok(res.findings.some((f) => f.fingerprint.includes('token-in-webstorage')), 'Must detect window.localStorage token storage');
  assert.ok(res.findings.some((f) => f.fingerprint.includes('weak-jwt-verification')), 'Must detect jwt.verify algorithms:["none"]');
  assert.ok(res.findings.some((f) => f.fingerprint.includes('insecure-cors')), 'Must detect cors({ origin: true, credentials: true })');
});

test('Phase 7: Structured AnalysisCompleteness is populated honestly and included in JSON/HTML reports', async () => {
  const res = await scanFiles(
    'p7-completeness',
    [
      {
        path: 'src/app.ts',
        content: `import { helper } from './missingModule';
export function run(x: string) { return helper(x); }
`,
      },
      {
        path: 'src/broken.ts',
        content: `export function oops( { return ;;;`,
      },
      {
        path: 'scripts/worker.go',
        content: `package main\nfunc handle(x string) string { return x }\n`,
      },
    ],
    'fullstack',
  );

  const ac = res.coverage.analysisCompleteness;
  assert.ok(ac, 'coverage.analysisCompleteness must be populated');
  assert.equal(ac.isCompleteAudit, false, 'Static analysis must never claim a complete security audit');
  assert.equal(ac.filesDiscovered, 3);
  assert.ok(ac.filesParsedSuccessfully >= 1);
  assert.ok(ac.filesParsedUnsuccessfully >= 1, 'Broken TS syntax must increment filesParsedUnsuccessfully');
  assert.ok(ac.modulesUnresolved >= 1, 'Missing local import must increment modulesUnresolved');
  assert.ok(ac.unsupportedCategories.some((c) => c.includes('Go')));
  assert.ok(ac.completenessStatement.includes('Incomplete security audit'));

  const jsonObj = buildJsonReportObject(res);
  assert.ok(jsonObj.coverage.analysisCompleteness, 'JSON report must expose analysisCompleteness');
  const html = buildHtmlReport(res);
  assert.ok(html.includes('Analysis Completeness'), 'HTML report must render Analysis Completeness section');
});

test('Phase 7: Layer 3 budget cap increments flowsSkippedDueToBudgets honestly', () => {
  const files = [
    {
      path: 'src/a.ts',
      content: `import { f1 } from './b';
import express from 'express';
const app = express();
app.get('/x', (req, res) => { res.send(f1(req.query.q)); });
`,
      size: 140,
    },
    {
      path: 'src/b.ts',
      content: `import { f2 } from './c';
export function f1(x: any) { return f2(x); }
`,
      size: 70,
    },
    {
      path: 'src/c.ts',
      content: `export function f2(x: any) { return x; }\n`,
      size: 40,
    },
  ];
  const res = runLayer3SourceToSink(files, 'backend', { maxCallDepth: 1 });
  assert.ok(res.metrics.flowsSkippedDueToBudgets >= 1, 'Depth-capped call must increment flowsSkippedDueToBudgets');
});

test('Phase 7: All Phase 7 regression fixtures (positive & negative pairs) pass with 0 FP and 0 FN', async () => {
  const outcomes = [];
  for (const fx of PHASE7_REGRESSION_FIXTURES) {
    const t0 = Date.now();
    const res = await scanFiles(fx.id, fx.files, fx.scanMode || 'fullstack');
    outcomes.push(evaluateSyntheticFixtureOutcome(fx, res.findings, Date.now() - t0));
  }
  const metrics = aggregateSyntheticMetrics(outcomes);
  const failures = outcomes.filter((o) => o.classification === 'FP' || o.classification === 'FN');
  assert.equal(
    failures.length,
    0,
    `Expected 0 failures on Phase 7 regressions, got: ${failures.map((f) => `${f.fixtureId}(${f.classification}): ${f.notes}`).join(' | ')}`,
  );
  assert.equal(metrics.overallSupported.fp, 0);
  assert.equal(metrics.overallSupported.fn, 0);
});

test('Phase 7: External tool JSON parsers, category normalizer, and cross-tool overlap comparison work deterministically', () => {
  assert.equal(
    mapExternalFindingToSentinelCategory({
      toolId: 'semgrep',
      originalRuleId: 'javascript.express.security.audit.sqli',
      title: 'Potential SQL injection',
      cweId: 'CWE-89',
    }),
    'SQL Injection',
  );

  const semgrepFindings = parseSemgrepJsonOutput(
    JSON.stringify({
      results: [
        {
          check_id: 'javascript.lang.security.audit.sqli',
          path: '/snap/src/routes/users.ts',
          start: { line: 12 },
          extra: {
            message: 'Detected SQL injection',
            severity: 'ERROR',
            lines: 'db.query(`SELECT * FROM u WHERE id = ${id}`)',
            metadata: { cwe: ['CWE-89: SQL Injection'] },
          },
        },
      ],
    }),
    '/snap',
  );
  assert.equal(semgrepFindings.length, 1);
  assert.equal(semgrepFindings[0].file, 'src/routes/users.ts');
  assert.equal(semgrepFindings[0].category, 'SQL Injection');

  const gitleaksFindings = parseGitleaksJsonOutput(
    JSON.stringify([{ RuleID: 'aws-access-token', File: '/snap/.env', StartLine: 2, Match: '[REDACTED]' }]),
    '/snap',
  );
  assert.equal(gitleaksFindings.length, 1);
  assert.equal(gitleaksFindings[0].category, 'Exposed Credentials & Secrets');

  const osvFindings = parseOsvScannerJsonOutput(
    JSON.stringify({
      results: [
        {
          source: { path: '/snap/package-lock.json' },
          packages: [{ package: { name: 'lodash', version: '4.17.15' }, vulnerabilities: [{ id: 'GHSA-test', summary: 'Prototype pollution' }] }],
        },
      ],
    }),
    '/snap',
  );
  assert.equal(osvFindings.length, 1);

  const trivyFindings = parseTrivyJsonOutput(
    JSON.stringify({
      Results: [{ Target: '/snap/Dockerfile', Misconfigurations: [{ ID: 'DS002', Title: 'Root user', Severity: 'HIGH' }] }],
    }),
    '/snap',
  );
  assert.equal(trivyFindings.length, 1);

  const cmp = compareSentinelVsExternalTool(
    'demo/repo',
    [
      {
        id: 'F-1',
        title: 'SQL Injection',
        description: '',
        vulnerabilityCategory: 'SQL Injection',
        cweId: 'CWE-89',
        severity: 'Critical',
        confidence: 'High',
        verificationStatus: 'Strong Evidence',
        verificationRationale: '',
        primaryFile: 'src/routes/users.ts',
        primaryLine: 14,
        evidence: [],
        perspectives: [],
        detectionMethods: ['Layer 3'],
        fingerprint: 'sql-injection::src/routes/users.ts',
        userFriendlyExplanation: '',
        technicalExplanation: '',
        attackScenario: '',
        potentialImpact: '',
        recommendedRemediation: '',
        verificationMethod: '',
        references: [],
        affectedComponents: [],
        relatedFindingIds: [],
      },
    ],
    {
      toolId: 'semgrep',
      repository: 'demo/repo',
      status: 'executed',
      durationMs: 100,
      findings: semgrepFindings,
      notes: 'ok',
    },
  );
  assert.equal(cmp.matchedOverlapCount, 1);
  assert.equal(cmp.sentinelOnlyCount, 0);
  assert.equal(cmp.externalOnlyCount, 0);
});

test('Phase 7: Rule-quality analyzer produces valid per-rule metrics on exposed heldout-v1', async () => {
  const report = await runRuleQualityAnalysis({
    datasets: [{ name: 'heldout-v1', fixtures: getDatasetFixtures('heldout-v1') }],
    scannerVersion: '1.2.0-phase7',
  });
  assert.equal(report.totalCasesEvaluated, 16);
  assert.equal(report.summary.rulesWithFalsePositives, 0, 'HO-05 FP must be resolved on heldout-v1');
  assert.equal(report.summary.rulesWithMissedPositives, 0, 'HO-06 FN must be resolved on heldout-v1');
});
