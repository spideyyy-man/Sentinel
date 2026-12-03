import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../../server';
import { detectProjectLanguagesAndPlan } from '../../server/engine/languageDetector';
import { detectPythonRuntime } from '../../server/engine/python/pythonAstParser';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { ingestFileBatch } from '../../server/ingestion/safeIngest';
import {
  getSampleProjectDetail,
  listSampleProjects,
  loadSampleProjectForScan,
  resolveSafeSampleFilePath,
  resolveSampleProjectsRoot,
  SAMPLE_PROJECT_DEFINITIONS,
  SampleProjectError,
} from '../../server/samples/sampleRegistry';
import type { ScanResult } from '../../shared/types';

const offlineOsvFetch: typeof fetch = async () =>
  new Response(JSON.stringify({ results: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });

function hashDirectoryTree(rootDir: string): Record<string, string> {
  const hashes: Record<string, string> = {};
  const walk = (dir: string, prefix: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        walk(full, rel);
      } else if (entry.isFile()) {
        const content = fs.readFileSync(full);
        hashes[rel] = crypto.createHash('sha256').update(content).digest('hex');
      }
    }
  };
  walk(rootDir, '');
  return hashes;
}

async function startTestServer(app: Awaited<ReturnType<typeof createApp>>) {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      const shutdown = app.locals.shutdown as (() => Promise<void>) | undefined;
      await shutdown?.();
    },
  };
}

function extractCookieHeader(resp: Response): string {
  const getSetCookie = (resp.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const raw = typeof getSetCookie === 'function'
    ? getSetCookie.call(resp.headers)
    : resp.headers.get('set-cookie')
      ? [resp.headers.get('set-cookie') as string]
      : [];
  return raw.map((c) => c.split(';')[0]).join('; ');
}

async function waitForScanResult(
  baseUrl: string,
  scanId: string,
  cookie: string,
  timeoutMs = 15_000,
): Promise<{ status: string; result?: ScanResult; sourceType?: string }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const resp = await fetch(`${baseUrl}/api/scan/${scanId}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as {
      status: string;
      result?: ScanResult;
      sourceType?: string;
    };
    if (body.status === 'completed' || body.status === 'partial' || body.status === 'failed') {
      return body;
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for scan ${scanId}`);
}

// ── 1. Sample Project Registry & Security Confinement ───────────────────────

test('Phase 9.5: all four built-in sample projects exist, are registered, and are lightweight', () => {
  const samples = listSampleProjects();
  assert.equal(samples.length, 4);
  assert.deepEqual(
    samples.map((s) => s.id),
    [
      'js-vulnerable-express-api',
      'js-secure-express-api',
      'py-vulnerable-flask-api',
      'py-secure-flask-api',
    ],
  );

  for (const sample of samples) {
    assert.ok(sample.fileCount >= 5 && sample.fileCount <= 15, `${sample.id} fileCount=${sample.fileCount}`);
    assert.ok(sample.totalBytes > 500 && sample.totalBytes < 100_000, `${sample.id} totalBytes=${sample.totalBytes}`);
    const detail = getSampleProjectDetail(sample.id);
    assert.equal(detail.files.length, sample.fileCount);
    assert.ok(
      detail.files.some((f) => f.path.toLowerCase() === 'readme.md'),
      `${sample.id} must include README.md`,
    );
    // Ensure no embedded ground-truth metadata files inside source roots
    assert.equal(
      detail.files.some((f) => /ground[-_]?truth|expected[-_]?findings/i.test(f.path)),
      false,
      `${sample.id} must not embed ground-truth metadata`,
    );
  }
});

test('Phase 9.5: sample registry rejects unknown IDs, path traversal, and symlink escapes', () => {
  for (const badId of ['../etc/passwd', 'unknown-sample', 'JS_UPPER', 'js-vulnerable-express-api/..', '']) {
    assert.throws(
      () => getSampleProjectDetail(badId),
      (err: unknown) => err instanceof SampleProjectError && err.statusCode === 404,
      `Expected 404 SampleProjectError for badId=${badId}`,
    );
    assert.throws(
      () => loadSampleProjectForScan(badId),
      (err: unknown) => err instanceof SampleProjectError && err.statusCode === 404,
    );
  }

  for (const badRel of ['../package.json', '/etc/passwd', '..\\secret.txt', 'src/../../README.md', 'src/app.js\0.txt']) {
    assert.throws(
      () => resolveSafeSampleFilePath('js-vulnerable-express-api', badRel),
      (err: unknown) => err instanceof SampleProjectError && err.statusCode === 400,
      `Expected 400 SampleProjectError for traversal path=${badRel}`,
    );
  }

  // Symlink escape test inside an isolated temp copy of sample-projects
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-sample-symlink-'));
  try {
    const sampleSubdir = path.join(tmpRoot, 'javascript', 'vulnerable-express-api');
    fs.mkdirSync(sampleSubdir, { recursive: true });
    fs.writeFileSync(path.join(sampleSubdir, 'README.md'), '# Test\n');
    const outsideSecret = path.join(tmpRoot, 'outside-secret.txt');
    fs.writeFileSync(outsideSecret, 'TOP_SECRET_VALUE');
    let linkedRelativePath = 'leak.js';
    try {
      // POSIX symlinks and Windows developer/admin-enabled file symlinks.
      fs.symlinkSync(outsideSecret, path.join(sampleSubdir, 'leak.js'));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      // On unprivileged Windows hosts, file symlink creation may be denied. A directory
      // junction exercises the same lstat/realpath escape boundary without requiring elevation.
      if (process.platform !== 'win32' || !['EPERM', 'EACCES'].includes(code || '')) throw err;
      const outsideDir = path.join(tmpRoot, 'outside-dir');
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(outsideDir, 'outside-secret.js'), 'TOP_SECRET_VALUE');
      fs.symlinkSync(outsideDir, path.join(sampleSubdir, 'linked'), 'junction');
      linkedRelativePath = 'linked/outside-secret.js';
    }

    assert.throws(
      () => loadSampleProjectForScan('js-vulnerable-express-api', tmpRoot),
      (err: unknown) => err instanceof SampleProjectError && /symbolic link/i.test(err.message),
      'Symlink or junction inside sample directory must be rejected',
    );

    assert.throws(
      () => resolveSafeSampleFilePath('js-vulnerable-express-api', linkedRelativePath, tmpRoot),
      (err: unknown) => err instanceof SampleProjectError && /symbolic link/i.test(err.message),
      'Direct symlink/junction path resolution must be rejected',
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Phase 9.5: sample projects are read-only and unmodified after preview and real scans', async () => {
  const sampleRoot = resolveSampleProjectsRoot();
  const before = hashDirectoryTree(sampleRoot);

  for (const def of SAMPLE_PROJECT_DEFINITIONS) {
    getSampleProjectDetail(def.id);
    const ingestion = loadSampleProjectForScan(def.id);
    await runScanPipeline(ingestion, 'fullstack', {
      fastMode: true,
      osvOptions: { fetchImpl: offlineOsvFetch },
    });
  }

  const after = hashDirectoryTree(sampleRoot);
  assert.deepEqual(after, before, 'Sample project files on disk must remain byte-for-byte unchanged');
});

// ── 2. Real Production Scan Verification on All 4 Sample Projects ───────────

test('Phase 9.5: Vulnerable Express API triggers real SQLi, Command Injection (cross-file), and IDOR', async () => {
  const ingestion = loadSampleProjectForScan('js-vulnerable-express-api');
  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });

  const categories = result.findings.map((f) => `${f.vulnerabilityCategory} | ${f.title}`);
  const hasSqli = result.findings.some((f) => /sql injection/i.test(f.vulnerabilityCategory) || /sql/i.test(f.title));
  const hasCmdi = result.findings.some((f) => /command injection/i.test(f.vulnerabilityCategory) || /command/i.test(f.title));
  const hasIdor = result.findings.some((f) => /idor|bola|object level authorization/i.test(f.vulnerabilityCategory) || /idor|bola/i.test(f.title));

  assert.ok(hasSqli, `Expected SQL Injection finding in Vulnerable Express API; got: ${categories.join('; ')}`);
  assert.ok(hasCmdi, `Expected Command Injection finding in Vulnerable Express API; got: ${categories.join('; ')}`);
  assert.ok(hasIdor, `Expected IDOR/BOLA finding in Vulnerable Express API; got: ${categories.join('; ')}`);

  // Verify at least one genuine cross-file taint flow was traced
  assert.ok(
    (result.coverage.analysisCompleteness?.crossFileFlowsFollowed ?? 0) >= 1,
    'Expected at least one cross-file flow in Vulnerable Express API',
  );
  assert.deepEqual(result.languageSelection?.activeAdapters, ['js-ts-adapter']);
  assert.ok(result.languageSelection?.skippedAdapters.includes('python-adapter'));
});

test('Phase 9.5: Secure Express API acts as clean negative control for SQLi, Command Injection, and IDOR', async () => {
  const ingestion = loadSampleProjectForScan('js-secure-express-api');
  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });

  const targetClassFindings = result.findings.filter((f) =>
    /sql injection|command injection|idor|bola|object level authorization|nosql|ssrf|path traversal/i.test(
      `${f.vulnerabilityCategory} ${f.title}`,
    ),
  );
  assert.equal(
    targetClassFindings.length,
    0,
    `Secure Express API should have 0 target-class vulnerabilities, found: ${targetClassFindings
      .map((f) => `${f.vulnerabilityCategory}: ${f.title} (${f.primaryFile}:${f.primaryLine})`)
      .join('; ')}`,
  );
  assert.equal(
    result.findings.filter((f) => f.severity === 'Critical' || f.severity === 'High').length,
    0,
    `Secure Express API should have 0 Critical/High findings, found: ${result.findings
      .filter((f) => f.severity === 'Critical' || f.severity === 'High')
      .map((f) => `${f.severity} ${f.title}`)
      .join('; ')}`,
  );
});

test('Phase 9.5: Vulnerable Flask API triggers real cross-file SQLi, Command Injection, IDOR, and Debug mode', async () => {
  const ingestion = loadSampleProjectForScan('py-vulnerable-flask-api');
  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });

  const categories = result.findings.map((f) => `${f.vulnerabilityCategory} | ${f.title}`);
  const hasSqli = result.findings.some((f) => /sql injection/i.test(f.vulnerabilityCategory) || /sql/i.test(f.title));
  const hasCmdi = result.findings.some((f) => /command injection/i.test(f.vulnerabilityCategory) || /command/i.test(f.title));
  const hasIdor = result.findings.some((f) => /idor|bola|object level authorization/i.test(f.vulnerabilityCategory) || /idor|bola/i.test(f.title));
  const hasDebug = result.findings.some((f) => /debug/i.test(`${f.vulnerabilityCategory} ${f.title}`));

  assert.ok(hasSqli, `Expected SQL Injection finding in Vulnerable Flask API; got: ${categories.join('; ')}`);
  assert.ok(hasCmdi, `Expected Command Injection finding in Vulnerable Flask API; got: ${categories.join('; ')}`);
  assert.ok(hasIdor, `Expected IDOR/BOLA finding in Vulnerable Flask API; got: ${categories.join('; ')}`);
  assert.ok(hasDebug, `Expected Flask debug finding in Vulnerable Flask API; got: ${categories.join('; ')}`);
  assert.ok(
    (result.coverage.analysisCompleteness?.crossFileFlowsFollowed ?? 0) >= 1,
    'Expected at least one cross-file Python flow in Vulnerable Flask API',
  );
  assert.deepEqual(result.languageSelection?.activeAdapters, ['python-adapter']);
  assert.ok(result.languageSelection?.skippedAdapters.includes('js-ts-adapter'));
});

test('Phase 9.5: Secure Flask API acts as clean negative control for SQLi, Command Injection, Path Traversal, IDOR, and Debug', async () => {
  const ingestion = loadSampleProjectForScan('py-secure-flask-api');
  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });

  assert.equal(
    result.findings.length,
    0,
    `Secure Flask API should have 0 findings, got: ${result.findings
      .map((f) => `${f.severity} ${f.vulnerabilityCategory}: ${f.title} (${f.primaryFile}:${f.primaryLine})`)
      .join('; ')}`,
  );
});

// ── 3. Smart Language Detection & Explicit Language Selection ───────────────

test('Phase 9.5: pure languageDetector handles JS/TS, Python, mixed, explicit exclusions, and unsupported languages', () => {
  const jsOnly = [
    { path: 'package.json', content: '{"name":"a"}', size: 12 },
    { path: 'src/index.ts', content: 'export const x = 1;', size: 19 },
  ];
  const pyOnly = [
    { path: 'pyproject.toml', content: '[project]\nname="b"', size: 19 },
    { path: 'app.py', content: 'x = 1', size: 5 },
  ];
  const mixed = [...jsOnly, ...pyOnly, { path: 'legacy/admin.php', content: '<?php echo 1;', size: 14 }];

  const planJsAuto = detectProjectLanguagesAndPlan(jsOnly, 'auto');
  assert.equal(planJsAuto.activateJsTs, true);
  assert.equal(planJsAuto.activatePython, false);
  assert.equal(planJsAuto.isMixedProject, false);
  assert.equal(planJsAuto.confidence, 'high');

  const planPyAuto = detectProjectLanguagesAndPlan(pyOnly, 'auto');
  assert.equal(planPyAuto.activateJsTs, false);
  assert.equal(planPyAuto.activatePython, true);
  assert.equal(planPyAuto.isMixedProject, false);
  assert.equal(planPyAuto.confidence, 'high');

  const planMixedAuto = detectProjectLanguagesAndPlan(mixed, 'auto');
  assert.equal(planMixedAuto.activateJsTs, true);
  assert.equal(planMixedAuto.activatePython, true);
  assert.equal(planMixedAuto.isMixedProject, true);
  assert.equal(planMixedAuto.excludedByLanguageSelection.count, 0);
  assert.equal(planMixedAuto.unsupportedFiles.count, 1);
  assert.equal(planMixedAuto.unsupportedFiles.languages[0].name, 'PHP');

  const planMixedExplicitJs = detectProjectLanguagesAndPlan(mixed, 'javascript_typescript');
  assert.equal(planMixedExplicitJs.activateJsTs, true);
  assert.equal(planMixedExplicitJs.activatePython, false);
  assert.equal(planMixedExplicitJs.excludedByLanguageSelection.count, 1);
  assert.match(planMixedExplicitJs.excludedByLanguageSelection.note, /must not be assumed clean or secure/i);

  const planMixedExplicitPy = detectProjectLanguagesAndPlan(mixed, 'python');
  assert.equal(planMixedExplicitPy.activateJsTs, false);
  assert.equal(planMixedExplicitPy.activatePython, true);
  assert.equal(planMixedExplicitPy.excludedByLanguageSelection.count, 1);
  assert.match(planMixedExplicitPy.excludedByLanguageSelection.note, /must not be assumed clean or secure/i);
});

test('Phase 9.5: mixed JS/TS + Python project activates both in Auto-detect and skips & discloses excluded files in explicit modes', async () => {
  const jsSample = loadSampleProjectForScan('js-vulnerable-express-api');
  const pySample = loadSampleProjectForScan('py-vulnerable-flask-api');
  const mixedFiles = [
    ...jsSample.files.map((f) => ({ path: `node-service/${f.path}`, content: f.content })),
    ...pySample.files.map((f) => ({ path: `python-service/${f.path}`, content: f.content })),
    { path: 'legacy/index.php', content: '<?php echo $_GET["q"]; ?>' },
  ];
  const ingestion = ingestFileBatch(mixedFiles, 'mixed-polyglot-app', 'folder');

  // Auto-detect activates BOTH adapters and finds both JS and Python vulnerabilities
  const autoRes = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });
  assert.equal(autoRes.languageMode, 'auto');
  assert.equal(autoRes.languageSelection?.isMixedProject, true);
  assert.deepEqual(autoRes.languageSelection?.activeAdapters.sort(), ['js-ts-adapter', 'python-adapter']);
  assert.equal(autoRes.languageSelection?.excludedByLanguageSelection.count, 0);
  assert.equal(autoRes.languageSelection?.unsupportedFiles.count, 1);
  assert.ok(autoRes.findings.some((f) => f.primaryFile.startsWith('node-service/')));
  assert.ok(autoRes.findings.some((f) => f.primaryFile.startsWith('python-service/')));
  assert.equal(autoRes.coverage.analysisCompleteness?.languageReports?.length, 2);

  // Explicit JS/TS skips Python adapter, produces 0 Python findings, marks scan partial, and discloses excluded .py files
  const jsOnlyRes = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'javascript_typescript',
  });
  assert.equal(jsOnlyRes.status, 'partial');
  assert.equal(jsOnlyRes.languageMode, 'javascript_typescript');
  assert.deepEqual(jsOnlyRes.languageSelection?.activeAdapters, ['js-ts-adapter']);
  assert.deepEqual(jsOnlyRes.languageSelection?.skippedAdapters, ['python-adapter']);
  assert.equal(jsOnlyRes.languageSelection?.timingsMs.pythonParsingMs, 0);
  assert.ok((jsOnlyRes.languageSelection?.excludedByLanguageSelection.count ?? 0) >= 5);
  assert.ok(jsOnlyRes.findings.some((f) => f.primaryFile.startsWith('node-service/')));
  assert.equal(
    jsOnlyRes.findings.some((f) => f.primaryFile.startsWith('python-service/') && f.primaryFile.endsWith('.py')),
    false,
  );
  assert.ok(
    jsOnlyRes.limitations.some((l) => /excluded/i.test(l) && /Python/i.test(l)),
    'Must disclose excluded Python files in scan limitations',
  );

  // Explicit Python skips JS/TS adapter, produces 0 JS findings, marks scan partial, and discloses excluded .js files
  const pyOnlyRes = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'python',
  });
  assert.equal(pyOnlyRes.status, 'partial');
  assert.equal(pyOnlyRes.languageMode, 'python');
  assert.deepEqual(pyOnlyRes.languageSelection?.activeAdapters, ['python-adapter']);
  assert.deepEqual(pyOnlyRes.languageSelection?.skippedAdapters, ['js-ts-adapter']);
  assert.equal(pyOnlyRes.languageSelection?.timingsMs.jsTsParsingMs, 0);
  assert.ok((pyOnlyRes.languageSelection?.excludedByLanguageSelection.count ?? 0) >= 5);
  assert.ok(pyOnlyRes.findings.some((f) => f.primaryFile.startsWith('python-service/')));
  assert.equal(
    pyOnlyRes.findings.some((f) => f.primaryFile.startsWith('node-service/') && f.primaryFile.endsWith('.js')),
    false,
  );
  assert.ok(
    pyOnlyRes.limitations.some((l) => /excluded/i.test(l) && /JavaScript \/ TypeScript/i.test(l)),
    'Must disclose excluded JS/TS files in scan limitations',
  );
});

test('Phase 9.5: missing Python runtime is reported honestly as unavailable without crashing', async () => {
  const originalPath = process.env.PATH;
  try {
    process.env.PATH = '';
    const runtime = await detectPythonRuntime(true);
    assert.equal(runtime.available, false);

    const ingestion = loadSampleProjectForScan('py-vulnerable-flask-api');
    const result = await runScanPipeline(ingestion, 'fullstack', {
      fastMode: true,
      osvOptions: { fetchImpl: offlineOsvFetch },
      languageMode: 'python',
    });

    assert.equal(result.status, 'partial');
    const pyEngine = result.engines.find((e) => e.id.includes('python'));
    assert.ok(pyEngine, 'Expected Python engine record');
    assert.equal(pyEngine.status, 'unavailable');
    assert.ok(
      result.limitations.some((l) => /python/i.test(l) && /unavailable|not found|interpreter/i.test(l)),
      'Limitations must honestly report unavailable Python runtime',
    );
  } finally {
    process.env.PATH = originalPath;
    await detectPythonRuntime(true);
  }
});

// ── 4. HTTP API, Persistence & Workspace Isolation for Sample Scans ─────────

test('Phase 9.5: sample API routes enforce allowlist, CSRF, SQLite persistence, and workspace isolation', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-phase95-api-'));
  const dbPath = path.join(tmpDir, 'sentinel.db');

  const app = await createApp({
    disableFrontendStatic: true,
    dbPath,
    scanManagerOptions: { fastMode: true, osvOptions: { fetchImpl: offlineOsvFetch } },
  });
  const srv = await startTestServer(app);

  try {
    // 1. GET /api/samples returns all 4 allowlisted samples
    const listResp = await fetch(`${srv.baseUrl}/api/samples`);
    assert.equal(listResp.status, 200);
    const listBody = (await listResp.json()) as { samples: { id: string }[] };
    assert.equal(listBody.samples.length, 4);

    // 2. GET /api/samples/:id returns code preview & rejects unknown/traversal IDs
    const detailResp = await fetch(`${srv.baseUrl}/api/samples/py-vulnerable-flask-api`);
    assert.equal(detailResp.status, 200);
    const detailBody = (await detailResp.json()) as {
      sample: { id: string };
      files: { path: string; content: string }[];
    };
    assert.equal(detailBody.sample.id, 'py-vulnerable-flask-api');
    assert.ok(detailBody.files.some((f) => f.path === 'app.py'));

    const badDetailResp = await fetch(`${srv.baseUrl}/api/samples/not-a-real-sample`);
    assert.equal(badDetailResp.status, 404);

    // 3. Establish Workspace A session + CSRF token
    const sessionAResp = await fetch(`${srv.baseUrl}/api/session`);
    assert.equal(sessionAResp.status, 200);
    const cookieA = extractCookieHeader(sessionAResp);
    const sessionABody = (await sessionAResp.json()) as { csrfToken: string };
    assert.ok(cookieA.length > 0 && sessionABody.csrfToken.length > 0);

    // CSRF rejection check when header omitted
    const noCsrfResp = await fetch(`${srv.baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({ sampleId: 'js-vulnerable-express-api', mode: 'fullstack' }),
    });
    assert.equal(noCsrfResp.status, 403);

    // Invalid sampleId rejection with valid CSRF
    const invalidSampleResp = await fetch(`${srv.baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'X-Sentinel-CSRF': sessionABody.csrfToken,
      },
      body: JSON.stringify({ sampleId: '../etc/passwd', mode: 'fullstack' }),
    });
    assert.equal(invalidSampleResp.status, 404);

    // 4. Launch real sample scan with explicit languageMode='javascript_typescript'
    const startResp = await fetch(`${srv.baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieA,
        'X-Sentinel-CSRF': sessionABody.csrfToken,
      },
      body: JSON.stringify({
        sampleId: 'js-vulnerable-express-api',
        mode: 'fullstack',
        languageMode: 'javascript_typescript',
      }),
    });
    assert.equal(startResp.status, 202);
    const startBody = (await startResp.json()) as {
      scanId: string;
      languageMode: string;
    };
    assert.equal(startBody.languageMode, 'javascript_typescript');

    // Wait for completion and verify SQLite-hydrated languageSelection & findings
    const scanRecord = await waitForScanResult(srv.baseUrl, startBody.scanId, cookieA);
    assert.equal(scanRecord.sourceType, 'sample');
    assert.ok(scanRecord.result);
    assert.equal(scanRecord.result.languageMode, 'javascript_typescript');
    assert.deepEqual(scanRecord.result.languageSelection?.activeAdapters, ['js-ts-adapter']);
    assert.ok(scanRecord.result.findings.length >= 3);

    // 5. Workspace B cannot read Workspace A's sample scan (isolation preserved)
    const sessionBResp = await fetch(`${srv.baseUrl}/api/session`);
    const cookieB = extractCookieHeader(sessionBResp);
    const crossRead = await fetch(`${srv.baseUrl}/api/scan/${startBody.scanId}`, {
      headers: { Cookie: cookieB },
    });
    assert.equal(crossRead.status, 403);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Phase 9.5: Cookie-blocked iframe fallback scans all 4 samples with full CSRF & workspace isolation', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p95-iframe-'));
  const dbPath = path.join(tmpDir, 'iframe.db');
  const app = await createApp({
    disableFrontendStatic: true,
    dbPath,
    scanManagerOptions: { fastMode: true, osvOptions: { fetchImpl: offlineOsvFetch } },
  });
  const srv = await startTestServer(app);
  try {
    // 1. Bootstrap session via GET /api/session and deliberately discard Set-Cookie (simulating 3P cookie block)
    const sessionAResp = await fetch(`${srv.baseUrl}/api/session`, {
      headers: { Origin: srv.baseUrl },
    });
    assert.equal(sessionAResp.status, 200);
    const sessionABody = (await sessionAResp.json()) as {
      csrfToken: string;
      workspaceToken: string;
    };
    assert.ok(sessionABody.csrfToken.length >= 32, 'csrfToken must be returned');
    assert.ok(sessionABody.workspaceToken.length >= 32, 'workspaceToken must be returned');

    // 2. Security check: X-Sentinel-Workspace WITHOUT X-Sentinel-CSRF in browser context -> 403
    const missingCsrf = await fetch(`${srv.baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: srv.baseUrl,
        'X-Sentinel-Workspace': sessionABody.workspaceToken,
      },
      body: JSON.stringify({ sampleId: 'js-vulnerable-express-api', mode: 'fullstack' }),
    });
    assert.equal(missingCsrf.status, 403);

    // 3. Security check: X-Sentinel-Workspace WITH forged X-Sentinel-CSRF -> 403
    const forgedCsrf = await fetch(`${srv.baseUrl}/api/scan/sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: srv.baseUrl,
        'X-Sentinel-Workspace': sessionABody.workspaceToken,
        'X-Sentinel-CSRF': 'forged-csrf-token-value',
      },
      body: JSON.stringify({ sampleId: 'js-vulnerable-express-api', mode: 'fullstack' }),
    });
    assert.equal(forgedCsrf.status, 403);

    // 4. All 4 sample projects scan cleanly without any Cookie header
    const sampleIds = [
      'js-vulnerable-express-api',
      'js-secure-express-api',
      'py-vulnerable-flask-api',
      'py-secure-flask-api',
    ];
    let firstScanId = '';

    for (const sampleId of sampleIds) {
      const startResp = await fetch(`${srv.baseUrl}/api/scan/sample`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: srv.baseUrl,
          'Sec-Fetch-Site': 'same-origin',
          'X-Sentinel-Workspace': sessionABody.workspaceToken,
          'X-Sentinel-CSRF': sessionABody.csrfToken,
        },
        body: JSON.stringify({ sampleId, mode: 'fullstack', languageMode: 'auto' }),
      });
      assert.equal(startResp.status, 202, `Expected 202 for ${sampleId}`);
      const { scanId } = (await startResp.json()) as { scanId: string };
      if (!firstScanId) firstScanId = scanId;

      // Poll completion using ONLY X-Sentinel-Workspace header (no Cookie)
      let terminal: { status: string; result?: { findings: unknown[] } } | null = null;
      for (let i = 0; i < 80; i++) {
        const pollResp = await fetch(`${srv.baseUrl}/api/scan/${scanId}`, {
          headers: { 'X-Sentinel-Workspace': sessionABody.workspaceToken },
        });
        assert.equal(pollResp.status, 200, `Expected 200 polling ${sampleId}`);
        const payload = (await pollResp.json()) as {
          status: string;
          result?: { findings: unknown[] };
        };
        if (payload.status !== 'running') {
          terminal = payload;
          break;
        }
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.ok(terminal && terminal.result, `${sampleId} must reach terminal scan result`);
      if (sampleId.includes('vulnerable')) {
        assert.ok(
          terminal.result.findings.length >= 2,
          `${sampleId} should detect deliberate vulnerabilities`,
        );
      } else {
        assert.equal(
          terminal.result.findings.length,
          0,
          `${sampleId} negative control should report 0 findings`,
        );
      }
    }

    // 5. Workspace B header token cannot read Workspace A's scan -> 403
    const sessionBResp = await fetch(`${srv.baseUrl}/api/session`);
    const sessionBBody = (await sessionBResp.json()) as { workspaceToken: string };
    const crossHeaderRead = await fetch(`${srv.baseUrl}/api/scan/${firstScanId}`, {
      headers: { 'X-Sentinel-Workspace': sessionBBody.workspaceToken },
    });
    assert.equal(crossHeaderRead.status, 403);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

