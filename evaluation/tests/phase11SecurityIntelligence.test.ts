import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import test from 'node:test';
import { createApp } from '../../server';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { generateRemediationPlan } from '../../server/engine/remediationIntelligence';
import { verifyRemediationWorkflow } from '../../server/engine/remediationVerifier';
import { loadSampleProjectForScan } from '../../server/samples/sampleRegistry';
import { SECURITY_CONFIG_SYNTHETIC_V1_CORPUS } from '../datasets/security-config-synthetic-v1/corpus';
import { REMEDIATION_REGRESSION_V1_CASES } from '../datasets/remediation-regression-v1/corpus';
import { PYTHON_HELDOUT_V2_CORPUS } from '../datasets/python-heldout-v2/corpus';
import { evaluateSyntheticFixtureOutcome } from '../runners/metricsEngine';
import type { SyntheticFixtureCase } from '../types';
import type { IngestionResult } from '../../shared/types';

async function scanFiles(files: { path: string; content: string }[], projectName = 'p11-test') {
  const ingestion: IngestionResult = {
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
  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    onlinePyPiOsvLookup: false,
  });
  return { ingestion, result };
}

async function evaluateSyntheticCase(fx: SyntheticFixtureCase) {
  const { result } = await scanFiles(fx.files, fx.id);
  const res = evaluateSyntheticFixtureOutcome(fx, result.findings, result.durationMs);
  return {
    ...res,
    outcome: res.classification,
    matchedFindingTitles: [
      ...res.matchedFindings.map((m) => m.title),
      ...res.unexpectedFindings.map((m) => m.title),
    ],
  };
}

test('Phase 11.1: Django template event-handler XSS detects PYHO2-11 and quoted/unquoted handlers while respecting |escapejs', async () => {
  const pyho2Case = PYTHON_HELDOUT_V2_CORPUS.find((c) => c.id === 'PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN');
  assert.ok(pyho2Case, 'PYHO2-11-DJANGO-TMPL-EVENT-HANDLER-VULN must exist in python-heldout-v2');

  const outcome = await evaluateSyntheticCase(pyho2Case);
  assert.equal(
    outcome.outcome,
    'TP',
    `Expected PYHO2-11 to be TP after generalized quote-state-aware context analysis, got ${outcome.outcome}`,
  );

  // Positive + negative regression cases from security-config-synthetic-v1
  const eventCases = SECURITY_CONFIG_SYNTHETIC_V1_CORPUS.filter((c) => c.id.startsWith('REG-P11-'));
  for (const fx of eventCases) {
    const res = await evaluateSyntheticCase(fx);
    const expectedOutcome = fx.expectedResult === 'vulnerable' ? 'TP' : 'TN';
    assert.equal(
      res.outcome,
      expectedOutcome,
      `Regression case ${fx.id} expected ${expectedOutcome}, got ${res.outcome} (findings: ${res.matchedFindingTitles.join('; ')})`,
    );
  }
});

test('Phase 11.2: Partial urlsplit().netloc redirect check is classified honestly as Needs Review (Low) while full guard is suppressed', async () => {
  const { result: partialRes } = await scanFiles([
    {
      path: 'app/auth/routes.py',
      content: `from urllib.parse import urlsplit
from flask import Blueprint, request, redirect, url_for

bp = Blueprint("auth", __name__)

@bp.post("/login")
def login():
    next_page = request.args.get("next")
    if not next_page or urlsplit(next_page).netloc != "":
        next_page = url_for("main.index")
    return redirect(next_page)
`,
    },
  ]);

  const redirectFinding = partialRes.findings.find((f) =>
    f.vulnerabilityCategory.toLowerCase().includes('redirect'),
  );
  assert.ok(redirectFinding, 'Expected partial urlsplit().netloc check to emit a Needs Review finding');
  assert.equal(redirectFinding.verificationStatus, 'Needs Review');
  assert.equal(redirectFinding.severity, 'Low');
  assert.match(redirectFinding.verificationRationale, /backslash|scheme|netloc/i);

  const { result: fullRes } = await scanFiles([
    {
      path: 'app/auth/routes.py',
      content: `from urllib.parse import urlsplit
from flask import Blueprint, request, redirect, url_for

bp = Blueprint("auth", __name__)

@bp.post("/login")
def login():
    next_page = request.args.get("next", "")
    parsed = urlsplit(next_page)
    if not next_page or parsed.netloc != "" or parsed.scheme != "" or "\\\\" in next_page:
        next_page = url_for("main.index")
    return redirect(next_page)
`,
    },
  ]);

  const suppressed = fullRes.findings.filter((f) =>
    f.vulnerabilityCategory.toLowerCase().includes('redirect'),
  );
  assert.equal(suppressed.length, 0, 'Full netloc + scheme + backslash redirect guard must produce 0 redirect findings');
});

test('Phase 11.3: Contextual security configuration analysis evaluates security-config-synthetic-v1 with high precision and reports configurationCoverage', async () => {
  const configCases = SECURITY_CONFIG_SYNTHETIC_V1_CORPUS.filter((c) => !c.id.startsWith('REG-P11-'));
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const failures: string[] = [];

  for (const fx of configCases) {
    const res = await evaluateSyntheticCase(fx);
    if (res.outcome === 'TP') tp++;
    else if (res.outcome === 'FP') {
      fp++;
      failures.push(`FP: ${fx.id} (${res.matchedFindingTitles.join('; ')})`);
    } else if (res.outcome === 'TN') tn++;
    else if (res.outcome === 'FN') {
      fn++;
      failures.push(`FN: ${fx.id}`);
    }
  }

  assert.equal(fp, 0, `Expected 0 false positives on security-config-synthetic-v1, got: ${failures.join(' | ')}`);
  assert.equal(fn, 0, `Expected 0 false negatives on security-config-synthetic-v1, got: ${failures.join(' | ')}`);
  assert.ok(tp >= 10 && tn >= 10, `Expected balanced TP/TN counts, got TP=${tp}, TN=${tn}`);

  // Verify AnalysisCompleteness.configurationCoverage & secret redaction on a Django secret fallback case
  const secretCase = SECURITY_CONFIG_SYNTHETIC_V1_CORPUS.find((c) => c.id === 'CFG-PY-04-SECRET-HARDCODED-FALLBACK-VULN')!;
  const { result } = await scanFiles(secretCase.files, 'secret-check');
  assert.ok(result.coverage.analysisCompleteness?.configurationCoverage, 'configurationCoverage must be populated');
  assert.ok(result.coverage.analysisCompleteness!.configurationCoverage!.configFilesAnalyzed >= 1);
  const serialized = JSON.stringify(result.findings);
  assert.ok(
    !serialized.includes('prod-live-signing-secret-99887766aabb'),
    'Raw secret literal MUST be redacted from contextual configuration metadata and findings',
  );
});

test('Phase 11.4: Evidence-backed remediation intelligence produces safe unified diffs and honestly declines structural refactors', async () => {
  // Auto-patchable finding (Express trust proxy)
  const { ingestion: proxyIng, result: proxyRes } = await scanFiles([
    { path: 'package.json', content: '{"name":"t","dependencies":{"express":"4.19.2","helmet":"7.1.0"}}' },
    {
      path: 'src/app.js',
      content: `const express = require('express');
const helmet = require('helmet');
const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.set('trust proxy', true);
module.exports = app;
`,
    },
  ]);
  const proxyFinding = proxyRes.findings.find((f) => f.title.toLowerCase().includes('proxy'));
  assert.ok(proxyFinding, 'Expected trust proxy finding');
  const proxyPlan = generateRemediationPlan(proxyFinding, proxyIng.files);
  assert.ok(proxyPlan.patchProposal?.canAutoPatch, 'Trust proxy finding should provide safe auto-patch');
  assert.match(proxyPlan.patchProposal!.unifiedDiff, /@@/);
  assert.match(proxyPlan.patchProposal!.proposedCode, /'trust proxy', 1/);

  // Structural refactor (cross-file SQL injection) must honestly set canAutoPatch = false
  const { ingestion: sqliIng, result: sqliRes } = await scanFiles([
    {
      path: 'routes/orders.py',
      content: `from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.get("/orders")
def get_orders():
    q = request.args.get("q", "")
    conn = sqlite3.connect(":memory:")
    return str(conn.execute(f"SELECT * FROM orders WHERE code = '{q}'").fetchall())
`,
    },
  ]);
  const sqliFinding = sqliRes.findings.find((f) => f.vulnerabilityCategory.toLowerCase().includes('sql'));
  assert.ok(sqliFinding, 'Expected SQLi finding');
  const sqliPlan = generateRemediationPlan(sqliFinding, sqliIng.files);
  assert.equal(sqliPlan.patchProposal?.canAutoPatch, false, 'Structural SQLi refactor should not synthesize unsafe blind auto-patch');
  assert.ok(sqliPlan.patchProposal?.uncertaintyReason, 'Must explain why automated patch was declined');
});

test('Phase 11.5: Verified remediation workflow passes all 12 remediation-regression-v1 cases across all 6 statuses', async () => {
  const seenStatuses = new Set<string>();

  for (const rc of REMEDIATION_REGRESSION_V1_CASES) {
    const { ingestion, result } = await scanFiles(rc.files, rc.id);
    const targetFinding = result.findings.find((f) => {
      const fileMatch = f.primaryFile.replace(/\\/g, '/') === rc.targetFindingHint.file;
      const titleMatch = rc.targetFindingHint.titleSubstr
        ? f.title.toLowerCase().includes(rc.targetFindingHint.titleSubstr.toLowerCase()) ||
          f.vulnerabilityCategory.toLowerCase().includes(rc.targetFindingHint.titleSubstr.toLowerCase())
        : true;
      return fileMatch && titleMatch;
    });
    assert.ok(
      targetFinding,
      `Case ${rc.id}: expected initial target finding in ${rc.targetFindingHint.file}, got: ${result.findings.map((f) => `${f.primaryFile}:${f.title}`).join('; ')}`,
    );

    let patches: { file: string; proposedCode: string }[] = [];
    if (rc.customPatch) {
      patches = [rc.customPatch];
    } else if (rc.useAutoPatch) {
      const plan = generateRemediationPlan(targetFinding, ingestion.files);
      assert.ok(
        plan.patchProposal?.canAutoPatch,
        `Case ${rc.id}: expected auto-patch for "${targetFinding.title}" (${targetFinding.ruleId})`,
      );
      patches = [{ file: plan.patchProposal!.file, proposedCode: plan.patchProposal!.proposedCode }];
    }

    const verification = await verifyRemediationWorkflow({
      scanFiles: ingestion,
      originalResult: result,
      targetFinding,
      approved: rc.approved,
      patches,
    });

    seenStatuses.add(verification.status);
    assert.equal(
      verification.status,
      rc.expectedStatus,
      `Case ${rc.id}: expected "${rc.expectedStatus}", got "${verification.status}" — rationale: ${verification.rationale}`,
    );

    if (rc.expectedStatus === 'Verified Fixed') {
      assert.equal(verification.targetFindingResolved, true);
      assert.equal(verification.affectedFileReanalyzed, true);
      assert.equal(verification.coverageMaintained, true);
      assert.equal(verification.regressionChecksPassed, true);
    }
    if (rc.expectedStatus === 'Verification Incomplete') {
      assert.equal(verification.affectedFileReanalyzed, false);
      assert.equal(verification.regressionChecksPassed, false);
    }
  }

  for (const requiredStatus of [
    'Verified Fixed',
    'Finding Still Present',
    'Partially Fixed',
    'New Security Issue Introduced',
    'Verification Incomplete',
    'Unable to Verify',
  ]) {
    assert.ok(seenStatuses.has(requiredStatus), `Missing verification status coverage for "${requiredStatus}"`);
  }
});

test('Phase 11.6: Extended built-in sample projects detect config risks on vulnerable samples and keep secure controls at 0 findings', async () => {
  const vulnExpress = loadSampleProjectForScan('js-vulnerable-express-api');
  const secureExpress = loadSampleProjectForScan('js-secure-express-api');
  const vulnFlask = loadSampleProjectForScan('py-vulnerable-flask-api');
  const secureFlask = loadSampleProjectForScan('py-secure-flask-api');

  const [veRes, seRes, vfRes, sfRes] = await Promise.all([
    runScanPipeline(vulnExpress, 'fullstack', { fastMode: true, onlinePyPiOsvLookup: false }),
    runScanPipeline(secureExpress, 'fullstack', { fastMode: true, onlinePyPiOsvLookup: false }),
    runScanPipeline(vulnFlask, 'fullstack', { fastMode: true, onlinePyPiOsvLookup: false }),
    runScanPipeline(secureFlask, 'fullstack', { fastMode: true, onlinePyPiOsvLookup: false }),
  ]);

  assert.equal(seRes.findings.length, 0, `Secure Express API must have 0 findings, got: ${seRes.findings.map((f) => f.title).join('; ')}`);
  assert.equal(sfRes.findings.length, 0, `Secure Flask API must have 0 findings, got: ${sfRes.findings.map((f) => f.title).join('; ')}`);

  const veConfigFindings = veRes.findings.filter((f) => Boolean(f.configContext));
  const vfConfigFindings = vfRes.findings.filter((f) => Boolean(f.configContext));
  assert.ok(veConfigFindings.length >= 1, 'Vulnerable Express API should produce contextual config findings');
  assert.ok(vfConfigFindings.length >= 1, 'Vulnerable Flask API should produce contextual config findings');

  // Verify live remediation works on a vulnerable Flask sample config finding
  const targetFlask = vfConfigFindings.find((f) => f.title.toLowerCase().includes('debug')) || vfConfigFindings[0];
  const flaskPlan = generateRemediationPlan(targetFlask, vulnFlask.files);
  assert.ok(flaskPlan.patchProposal?.canAutoPatch, 'Vulnerable Flask config finding should be auto-patchable');
  const flaskVerify = await verifyRemediationWorkflow({
    scanFiles: vulnFlask,
    originalResult: vfRes,
    targetFinding: targetFlask,
    approved: true,
    patches: [{ file: flaskPlan.patchProposal!.file, proposedCode: flaskPlan.patchProposal!.proposedCode }],
  });
  assert.equal(flaskVerify.status, 'Verified Fixed');
});

test('Phase 11.7: Remediation HTTP endpoints enforce ownership, CSRF, explicit approval, and live Verified Fixed rescan without mutating disk', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p11-api-'));
  const dbPath = path.join(tmpDir, 'sentinel.db');
  const sampleProdPath = path.resolve(process.cwd(), 'sample-projects/python/vulnerable-flask-api/config/production.py');
  const originalDiskContent = fs.readFileSync(sampleProdPath, 'utf8');

  const app = await createApp({ dbPath, disableFrontendStatic: true });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Bootstrap workspace & CSRF token
    const bootRes = await fetch(`${baseUrl}/api/session`);
    assert.equal(bootRes.status, 200);
    const cookie = (bootRes.headers.get('set-cookie') || '').split(';')[0];
    const bootBody = (await bootRes.json()) as { csrfToken?: string };
    const csrfToken = bootBody.csrfToken || '';
    assert.ok(cookie && csrfToken);

    // 2. Scan vulnerable Flask sample
    const startRes = await fetch(`${baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-Sentinel-CSRF': csrfToken,
        Origin: baseUrl,
      },
      body: JSON.stringify({ sampleId: 'py-vulnerable-flask-api', mode: 'fullstack' }),
    });
    assert.equal(startRes.status, 202);
    const { scanId } = (await startRes.json()) as { scanId: string };

    // Poll until complete
    let scanResult: any = null;
    for (let i = 0; i < 40; i++) {
      const poll = await fetch(`${baseUrl}/api/scan/${scanId}`, { headers: { Cookie: cookie } });
      const data = (await poll.json()) as any;
      if (data.status === 'completed' || data.status === 'partial') {
        scanResult = data.result;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(scanResult, 'Scan should complete cleanly');
    const debugFinding = scanResult.findings.find(
      (f: any) => f.primaryFile === 'config/production.py' && f.title.toLowerCase().includes('debug'),
    );
    assert.ok(debugFinding, 'Expected DEBUG finding in config/production.py');

    // 3. GET remediation plan
    const planRes = await fetch(`${baseUrl}/api/scan/${scanId}/findings/${debugFinding.id}/remediation`, {
      headers: { Cookie: cookie },
    });
    assert.equal(planRes.status, 200);
    const planBody = (await planRes.json()) as any;
    assert.equal(planBody.snapshotAvailable, true);
    assert.equal(planBody.remediationPlan.patchProposal.canAutoPatch, true);

    // 4. Reject CSRF-less POST
    const noCsrf = await fetch(
      `${baseUrl}/api/scan/${scanId}/findings/${debugFinding.id}/remediation/apply-and-verify`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, Origin: baseUrl },
        body: JSON.stringify({ approved: true }),
      },
    );
    assert.equal(noCsrf.status, 403);

    // 5. Reject unapproved request cleanly as Unable to Verify
    const unapprovedRes = await fetch(
      `${baseUrl}/api/scan/${scanId}/findings/${debugFinding.id}/remediation/apply-and-verify`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'X-Sentinel-CSRF': csrfToken,
          Origin: baseUrl,
        },
        body: JSON.stringify({ approved: false }),
      },
    );
    assert.equal(unapprovedRes.status, 200);
    const unapprovedBody = (await unapprovedRes.json()) as any;
    assert.equal(unapprovedBody.verification.status, 'Unable to Verify');

    // 6. Approved live verification -> Verified Fixed
    const verifiedRes = await fetch(
      `${baseUrl}/api/scan/${scanId}/findings/${debugFinding.id}/remediation/apply-and-verify`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'X-Sentinel-CSRF': csrfToken,
          Origin: baseUrl,
        },
        body: JSON.stringify({
          approved: true,
          patches: [
            {
              file: planBody.remediationPlan.patchProposal.file,
              proposedCode: planBody.remediationPlan.patchProposal.proposedCode,
            },
          ],
        }),
      },
    );
    assert.equal(verifiedRes.status, 200);
    const verifiedBody = (await verifiedRes.json()) as any;
    assert.equal(verifiedBody.verification.status, 'Verified Fixed');
    assert.equal(verifiedBody.verification.regressionChecksPassed, true);

    // 7. Verify sample file on disk was NEVER modified
    assert.equal(fs.readFileSync(sampleProdPath, 'utf8'), originalDiskContent);
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    // Close the ScanSessionManager's SQLite repository before removing its temporary database.
    // Windows keeps SQLite file handles locked until the native connection is explicitly closed.
    const shutdown = app.locals.shutdown as (() => Promise<void>) | undefined;
    await shutdown?.();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 11.8: Stress test handles large config trees, circular config imports, dynamic configs, and malformed files gracefully', async () => {
  const stressFiles: { path: string; content: string }[] = [
    // Circular Python config imports
    { path: 'settings/cycle_a.py', content: 'from .cycle_b import *\nDEBUG = False\n' },
    { path: 'settings/cycle_b.py', content: 'from .cycle_a import *\nALLOWED_HOSTS = ["app.example.com"]\n' },
    // Dynamic config loader
    {
      path: 'settings/dynamic_prod.py',
      content: `import importlib, os
mod = importlib.import_module(os.environ.get("DYNAMIC_SETTINGS", "settings.base"))
DEBUG = getattr(mod, "DEBUG", False)
`,
    },
    // Malformed config file (must not crash)
    { path: 'settings/broken_config.py', content: 'DEBUG = ((([\nSECRET_KEY = \n' },
    // Large multi-module config tree (30 clean modules)
    ...Array.from({ length: 30 }, (_, i) => ({
      path: `settings/modules/mod_${i}.py`,
      content: `SERVICE_${i}_TIMEOUT = ${10 + i}\nSERVICE_${i}_RETRIES = 3\n`,
    })),
  ];

  const t0 = Date.now();
  const { result } = await scanFiles(stressFiles, 'config-stress-test');
  const elapsedMs = Date.now() - t0;

  assert.ok(elapsedMs < 15000, `Config stress scan should complete rapidly, took ${elapsedMs}ms`);
  const cfgCov = result.coverage.analysisCompleteness?.configurationCoverage;
  assert.ok(cfgCov, 'configurationCoverage must be populated under stress');
  assert.ok(cfgCov.configFilesDiscovered >= 4);
  assert.ok(
    (cfgCov.circularConfigImportsDetected ?? 0) >= 1,
    'Circular config import cycle_a <-> cycle_b should be detected without infinite recursion',
  );
  assert.ok(
    cfgCov.unresolvedConfigValues >= 1,
    'Dynamic importlib/getattr configuration should be tracked as unresolved rather than fabricated',
  );
});
