import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import http from 'http';
import type { AddressInfo } from 'net';
import os from 'os';
import path from 'path';
import JSZip from 'jszip';
import { createApp, type CreateAppOptions } from '../../server';
import {
  buildHtmlReport,
  buildJsonReportObject,
  escapeHtml,
  maskReportSecrets,
} from '../../shared/reportBuilder';
import {
  buildClassificationUrl,
  buildFindingUrl,
  buildHomeUrl,
  buildOverviewUrl,
  buildScanProgressUrl,
  parseRoute,
} from '../../src/utils/router';
import { parseGitHubRepoUrl } from '../ingestion/safeIngest';
import { createScanSessionManager, runScanPipeline } from './scanOrchestrator';
import { enrichFindingWithGemini } from './geminiExplainer';
import { SqliteScanRepository } from '../storage/scanRepository';
import {
  getVulnerableFixtureFiles,
  VULNERABLE_FIXTURE_PROJECT_NAME,
} from '../fixtures/vulnerableAppFixture';
import { ingestFileBatch } from '../ingestion/safeIngest';
import type { Finding, ScanResult } from '../../shared/types';

function makeTempDbPath(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sentinel-p4-${prefix}-`));
  return path.join(dir, 'test.sqlite');
}

function cleanupTempDb(dbPath: string): void {
  try {
    fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors on tmp
  }
}

function extractSessionCookie(resp: Response): string {
  const raw = resp.headers.get('set-cookie') || '';
  const match = raw.match(/sentinel_ws=[^;]+/);
  return match ? match[0] : '';
}

function extractCsrfToken(resp: Response): string {
  return resp.headers.get('x-sentinel-csrf-token') || '';
}

async function startTestServer(options?: CreateAppOptions) {
  const app = await createApp({
    disableFrontendStatic: true,
    dbPath: options?.dbPath ?? ':memory:',
    scanManagerOptions: {
      fastMode: true,
      osvOptions: {
        // Deterministic offline-safe OSV stub so API tests never depend on internet latency
        fetchImpl: async () =>
          new Response(JSON.stringify({ results: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      },
      ...(options?.scanManagerOptions || {}),
    },
    ...options,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    const shutdown = app.locals.shutdown as (() => Promise<void>) | undefined;
    await shutdown?.();
  };
  return { app, server, baseUrl, close };
}

async function waitForScanCompletion(
  baseUrl: string,
  scanId: string,
  cookie: string,
): Promise<{ status: string; result?: ScanResult; error?: string }> {
  for (let i = 0; i < 80; i++) {
    const resp = await fetch(`${baseUrl}/api/scan/${scanId}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(resp.status, 200);
    const data = (await resp.json()) as { status: string; result?: ScanResult; error?: string };
    if (data.status !== 'running') {
      return data;
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`Timed out waiting for scan ${scanId} to finish`);
}

// ============================================================================
// 1. TASK A — URL ROUTING & PARAMETER VALIDATION TESTS
// ============================================================================

test('Task A: URL router parses valid routes, preserves query context, and rejects invalid params', () => {
  const uuid = '11111111-2222-4333-8444-555555555555';

  assert.deepEqual(parseRoute('/'), { kind: 'home' });
  assert.deepEqual(parseRoute(buildHomeUrl()), { kind: 'home' });
  assert.deepEqual(parseRoute(buildScanProgressUrl(uuid)), { kind: 'scanning', scanId: uuid });
  assert.deepEqual(parseRoute(buildOverviewUrl(uuid)), { kind: 'overview', scanId: uuid });
  assert.deepEqual(parseRoute(buildClassificationUrl(uuid, 'hacker')), {
    kind: 'classification',
    scanId: uuid,
    perspectiveId: 'hacker',
  });
  assert.deepEqual(parseRoute(`/scan/${uuid}/finding/SNT-0001`, '?from=business'), {
    kind: 'finding',
    scanId: uuid,
    findingId: 'SNT-0001',
    fromPerspective: 'business',
  });
  assert.equal(
    buildFindingUrl(uuid, 'SNT-0007', 'supply_chain'),
    `/scan/${uuid}/finding/SNT-0007?from=supply_chain`,
  );

  // Invalid UUID -> not_found
  assert.equal(parseRoute('/scan/not-a-uuid/overview').kind, 'not_found');
  // Unknown perspective -> not_found
  assert.equal(parseRoute(`/scan/${uuid}/perspective/unknown_cat`).kind, 'not_found');
  // Malformed finding ID -> not_found
  assert.equal(parseRoute(`/scan/${uuid}/finding/DROP-TABLE`).kind, 'not_found');
  // Unknown path -> not_found
  assert.equal(parseRoute('/admin/settings').kind, 'not_found');
});

// ============================================================================
// 2. TASK B & J — SQLITE WAL PERSISTENCE, RESTART RECOVERY & RETENTION TESTS
// ============================================================================

test('Task B & J: SQLite WAL persistence survives restart, marks in-flight scans interrupted, prevents duplicate findings, and respects retention', async () => {
  const dbPath = makeTempDbPath('persistence');
  try {
    const repo1 = new SqliteScanRepository(dbPath);
    assert.equal((await repo1.isReady()).ok, true);
    assert.equal((await repo1.isReady()).engine, 'sqlite-wal');

    const ownerWs = await repo1.getOrCreateWorkspaceByTokenHash('hash-workspace-alpha');
    const fixtureIngestion = ingestFileBatch(
      getVulnerableFixtureFiles().map((f) => ({ path: f.path, content: f.content })),
      VULNERABLE_FIXTURE_PROJECT_NAME,
      'fixture',
    );
    const scanResult = await runScanPipeline(fixtureIngestion, 'fullstack', {
      fastMode: true,
      osvOptions: {
        fetchImpl: async () =>
          new Response(JSON.stringify({ results: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      },
    });

    // Save completed/partial scan
    await repo1.createScan({
      scanId: scanResult.scanId,
      ownerWorkspaceId: ownerWs,
      projectName: scanResult.project.projectName,
      sourceType: 'fixture',
      mode: 'fullstack',
      stages: scanResult.stages,
    });
    await repo1.saveScanResult(scanResult.scanId, scanResult);
    // Repeated save must NOT duplicate findings
    await repo1.saveScanResult(scanResult.scanId, scanResult);

    // Save AI enrichment on first finding
    const firstFinding = scanResult.findings[0];
    assert.ok(firstFinding, 'Fixture must produce at least one finding');
    const aiSaved = await repo1.updateFindingAiEnrichment(scanResult.scanId, firstFinding.id, {
      generatedAt: new Date().toISOString(),
      model: 'gemini-4-hydrogen',
      plainEnglish: 'Persisted plain-English guidance.',
      technicalDeepDive: 'Persisted technical analysis.',
      impactSummary: 'Persisted impact summary.',
      remediationSteps: ['Step 1', 'Step 2'],
    });
    assert.equal(aiSaved, true);

    // Create a second scan left in 'running' state to simulate mid-scan crash/restart
    const crashedScanId = '22222222-3333-4444-8555-666666666666';
    await repo1.createScan({
      scanId: crashedScanId,
      ownerWorkspaceId: ownerWs,
      projectName: 'in-flight-app',
      sourceType: 'zip',
      mode: 'backend',
      stages: [
        {
          id: 'backend_analysis',
          label: 'Backend analysis',
          status: 'running',
          detail: 'Running AST rules',
        },
      ],
    });

    // Close DB #1 (simulate process termination)
    await repo1.close();

    // Reopen DB #2 via ScanSessionManager (simulate server restart)
    const repo2 = new SqliteScanRepository(dbPath);
    const manager2 = await createScanSessionManager(repo2, { retentionMs: 60 * 60 * 1000 });

    // 1. Completed/partial scan survived restart intact with zero duplicate findings
    const restored = await repo2.getScan(scanResult.scanId);
    assert.ok(restored?.result);
    assert.equal(restored.status, scanResult.status);
    assert.equal(restored.result.findings.length, scanResult.findings.length);
    const uniqueIds = new Set(restored.result.findings.map((f) => f.id));
    assert.equal(uniqueIds.size, restored.result.findings.length);

    // 2. AI enrichment survived restart on the exact finding
    const restoredFinding = await repo2.getFinding(scanResult.scanId, firstFinding.id);
    assert.equal(restoredFinding?.aiEnriched?.plainEnglish, 'Persisted plain-English guidance.');

    // 3. Perspective counts can overlap without inflating global unique total
    const perspectiveSum = Object.values(restored.result.perspectives).reduce(
      (sum, p) => sum + p.uniqueFindingCount,
      0,
    );
    assert.ok(perspectiveSum >= restored.result.findings.length);
    const severitySum = Object.values(restored.result.severityTotals).reduce((a, b) => a + b, 0);
    assert.equal(severitySum, restored.result.findings.length);

    // 4. Crashed in-flight scan was automatically marked 'interrupted', NEVER 'completed'
    const interrupted = await repo2.getScan(crashedScanId);
    assert.equal(interrupted?.status, 'interrupted');
    assert.ok(interrupted?.error && /restart/i.test(interrupted.error));

    // 5. Retention cleanup deletes expired completed scans while NEVER deleting active 'running' scans
    const activeId = '33333333-4444-4555-8666-777777777777';
    await repo2.createScan({
      scanId: activeId,
      ownerWorkspaceId: ownerWs,
      projectName: 'currently-running',
      sourceType: 'folder',
      mode: 'frontend',
      stages: [],
    });
    const removed = await repo2.deleteExpiredScans(1, 0); // 1ms retention (after short wait)
    await new Promise((r) => setTimeout(r, 10));
    const removedAfterWait = await repo2.deleteExpiredScans(1, 100);
    assert.ok(removed + removedAfterWait >= 2, 'Expired non-running scans must be cleaned up');
    assert.ok(await repo2.getScan(activeId), 'Actively running scan must NEVER be deleted by retention');

    await manager2.shutdown();
  } finally {
    cleanupTempDb(dbPath);
  }
});

// ============================================================================
// 3. TASK C & D — OWNERSHIP ISOLATION, CORS, HEALTH, READINESS & FULL HTTP API
// ============================================================================

test('Task C & D: Ownership isolation, health/readiness, SSE, findings filtering, exports, and deletion', async () => {
  const { baseUrl, close } = await startTestServer();
  try {
    // Health & Readiness endpoints
    const healthResp = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthResp.status, 200);
    const health = (await healthResp.json()) as { status: string; storageReady: boolean };
    assert.equal(health.status, 'ok');
    assert.equal(health.storageReady, true);

    const readyResp = await fetch(`${baseUrl}/api/ready`);
    assert.equal(readyResp.status, 200);
    const ready = (await readyResp.json()) as {
      status: string;
      storage: { ok: boolean; engine: string };
      engines: Record<string, { status: string }>;
    };
    assert.equal(ready.status, 'ready');
    assert.equal(ready.storage.ok, true);
    assert.equal(ready.engines['layer2-ts-ast'].status, 'available');

    // Cross-origin request rejected (never wildcard CORS)
    const badOriginResp = await fetch(`${baseUrl}/api/session`, {
      headers: { Origin: 'https://malicious.example.com' },
    });
    assert.equal(badOriginResp.status, 403);
    assert.notEqual(badOriginResp.headers.get('access-control-allow-origin'), '*');

    // Workspace A creates a fixture scan
    const createResp = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'fullstack' }),
    });
    assert.equal(createResp.status, 202);
    const cookieA = extractSessionCookie(createResp);
    const csrfA = extractCsrfToken(createResp);
    assert.ok(cookieA.startsWith('sentinel_ws='), 'Must issue HttpOnly workspace cookie');
    assert.ok(csrfA.length >= 32, 'Must issue session-bound CSRF token header');
    assert.ok((createResp.headers.get('set-cookie') || '').includes('HttpOnly'));

    const created = (await createResp.json()) as { scanId: string };
    assert.ok(created.scanId);

    // Workspace A consumes SSE stream to completion
    const sseResp = await fetch(`${baseUrl}/api/scan/${created.scanId}/events`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(sseResp.status, 200);
    assert.ok((sseResp.headers.get('content-type') || '').includes('text/event-stream'));
    const sseBody = await sseResp.text();
    assert.ok(sseBody.includes('"type":"complete"'), 'SSE stream must emit complete event');

    const completed = await waitForScanCompletion(baseUrl, created.scanId, cookieA);
    assert.ok(completed.result);
    assert.ok(completed.result.findings.length > 0);
    const firstFindingId = completed.result.findings[0].id;

    // Workspace B initializes a DIFFERENT session
    const sessionBResp = await fetch(`${baseUrl}/api/session`);
    assert.equal(sessionBResp.status, 200);
    const cookieB = extractSessionCookie(sessionBResp);
    assert.ok(cookieB && cookieB !== cookieA);

    // Workspace B MUST be denied (403) on every protected scan/finding/report/delete endpoint
    for (const [method, endpoint] of [
      ['GET', `/api/scan/${created.scanId}`],
      ['GET', `/api/scan/${created.scanId}/events`],
      ['GET', `/api/scan/${created.scanId}/findings`],
      ['GET', `/api/scan/${created.scanId}/findings/${firstFindingId}`],
      ['GET', `/api/scan/${created.scanId}/coverage`],
      ['GET', `/api/scan/${created.scanId}/report.json`],
      ['GET', `/api/scan/${created.scanId}/report.html`],
      ['POST', `/api/scan/${created.scanId}/findings/${firstFindingId}/explain`],
      ['DELETE', `/api/scan/${created.scanId}`],
    ] as const) {
      const deniedB = await fetch(`${baseUrl}${endpoint}`, {
        method,
        headers: { Cookie: cookieB },
      });
      assert.equal(deniedB.status, 403, `Workspace B must get 403 on ${method} ${endpoint}`);
      const bodyText = await deniedB.text();
      assert.ok(!bodyText.includes(VULNERABLE_FIXTURE_PROJECT_NAME), '403 must not leak project name');

      const deniedAnon = await fetch(`${baseUrl}${endpoint}`, { method });
      assert.equal(deniedAnon.status, 403, `Anonymous caller must get 403 on ${method} ${endpoint}`);
    }

    // Workspace A can query findings by perspective, severity, verificationStatus
    const allFindingsResp = await fetch(`${baseUrl}/api/scan/${created.scanId}/findings`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(allFindingsResp.status, 200);
    const allFindings = (await allFindingsResp.json()) as { total: number; findings: Finding[] };
    assert.equal(allFindings.total, completed.result.findings.length);

    const critHackerResp = await fetch(
      `${baseUrl}/api/scan/${created.scanId}/findings?perspective=hacker&severity=Critical`,
      { headers: { Cookie: cookieA } },
    );
    assert.equal(critHackerResp.status, 200);
    const critHacker = (await critHackerResp.json()) as { findings: Finding[] };
    assert.ok(critHacker.findings.every((f) => f.severity === 'Critical'));
    assert.ok(critHacker.findings.every((f) => f.perspectives.some((p) => p.perspective === 'hacker')));

    const confirmedResp = await fetch(
      `${baseUrl}/api/scan/${created.scanId}/findings?verificationStatus=Confirmed`,
      { headers: { Cookie: cookieA } },
    );
    assert.equal(confirmedResp.status, 200);
    const confirmed = (await confirmedResp.json()) as { findings: Finding[] };
    assert.ok(confirmed.findings.every((f) => f.verificationStatus === 'Confirmed'));

    // Invalid filters and invalid IDs -> 400 / 404
    const badFilter = await fetch(`${baseUrl}/api/scan/${created.scanId}/findings?severity=Ultra`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(badFilter.status, 400);

    const badFindingId = await fetch(`${baseUrl}/api/scan/${created.scanId}/findings/INVALID`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(badFindingId.status, 400);

    const missingFinding = await fetch(`${baseUrl}/api/scan/${created.scanId}/findings/SNT-9999`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(missingFinding.status, 404);

    // Single finding & coverage retrieval
    const singleResp = await fetch(
      `${baseUrl}/api/scan/${created.scanId}/findings/${firstFindingId}`,
      { headers: { Cookie: cookieA } },
    );
    assert.equal(singleResp.status, 200);
    const covResp = await fetch(`${baseUrl}/api/scan/${created.scanId}/coverage`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(covResp.status, 200);

    // Server-side JSON & HTML report exports
    const jsonReportResp = await fetch(`${baseUrl}/api/scan/${created.scanId}/report.json`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(jsonReportResp.status, 200);
    const jsonReport = (await jsonReportResp.json()) as {
      schemaVersion: string;
      summary: { uniqueTotalFindings: number };
      findings: Finding[];
    };
    assert.equal(jsonReport.schemaVersion, 'sentinel-report-v1');
    assert.equal(jsonReport.summary.uniqueTotalFindings, completed.result.findings.length);
    assert.equal(jsonReport.findings.length, completed.result.findings.length);

    const htmlReportResp = await fetch(`${baseUrl}/api/scan/${created.scanId}/report.html`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(htmlReportResp.status, 200);
    assert.ok((htmlReportResp.headers.get('content-security-policy') || '').includes("default-src 'none'"));
    const htmlReport = await htmlReportResp.text();
    assert.ok(htmlReport.includes('Sentinel Security Analysis Report'));
    assert.ok(htmlReport.includes(firstFindingId));

    // Delete scan by Workspace A -> succeeds, then subsequent GET returns 404
    const delResp = await fetch(`${baseUrl}/api/scan/${created.scanId}`, {
      method: 'DELETE',
      headers: { Cookie: cookieA, 'X-Sentinel-CSRF': csrfA },
    });
    assert.equal(delResp.status, 200);
    const afterDel = await fetch(`${baseUrl}/api/scan/${created.scanId}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(afterDel.status, 404);
  } finally {
    await close();
  }
});

// ============================================================================
// 4. TASK D — GITHUB INGESTION (SLASH BRANCHES, ERRORS, NO TOKEN LEAKAGE)
// ============================================================================

test('Task D & E: GitHub ingestion supports slash branches, rejects invalid URLs, and handles errors without leaking tokens', async () => {
  // Unit checks for parseGitHubRepoUrl
  assert.deepEqual(
    parseGitHubRepoUrl('https://github.com/acme-org/web-app/tree/feature/auth/v2'),
    { owner: 'acme-org', repo: 'web-app', branch: 'feature/auth/v2' },
  );
  assert.throws(() => parseGitHubRepoUrl('http://github.com/acme/repo'), /https:\/\/github\.com/i);
  assert.throws(() => parseGitHubRepoUrl('https://127.0.0.1/acme/repo'), /https:\/\/github\.com/i);
  assert.throws(() => parseGitHubRepoUrl('https://user:pass@github.com/acme/repo'), /credentials/i);
  assert.throws(
    () => parseGitHubRepoUrl('https://github.com/acme/repo/tree/feature/../../etc'),
    /unsafe/i,
  );

  // Build valid minimal repo ZIP buffer for mocked codeload download
  const zip = new JSZip();
  zip.file('web-app-feature-auth-v2/src/app.ts', 'export const x = eval(userInput);\n');
  const repoZipBuf = await zip.generateAsync({ type: 'nodebuffer' });

  let requestedDownloadUrl = '';
  const mockFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.includes('/repos/acme/private-repo')) {
      return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
    }
    if (url.includes('/repos/acme/rate-limited')) {
      return new Response(JSON.stringify({ message: 'API rate limit exceeded' }), { status: 403 });
    }
    if (url.includes('codeload.github.com/acme/broken-dl')) {
      return new Response('Upstream failure', { status: 502 });
    }
    if (url.includes('codeload.github.com/acme/web-app/zip/refs/heads/feature/auth/v2')) {
      requestedDownloadUrl = url;
      return new Response(new Uint8Array(repoZipBuf), {
        status: 200,
        headers: { 'Content-Type': 'application/zip' },
      });
    }
    return new Response('Not found', { status: 404 });
  };

  const { baseUrl, close } = await startTestServer({
    githubIngestionOptions: {
      fetchFn: mockFetch,
      githubToken: 'ghp_SUPERSECRETTOKENVALUE1234567890',
    },
  });

  try {
    // Valid branch with slashes
    const okResp = await fetch(`${baseUrl}/api/scan/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        repoUrl: 'https://github.com/acme/web-app/tree/feature/auth/v2',
        mode: 'fullstack',
      }),
    });
    assert.equal(okResp.status, 202);
    assert.ok(requestedDownloadUrl.endsWith('/zip/refs/heads/feature/auth/v2'));
    const cookie = extractSessionCookie(okResp);
    const { scanId } = (await okResp.json()) as { scanId: string };
    const completed = await waitForScanCompletion(baseUrl, scanId, cookie);
    assert.ok(completed.result && completed.result.findings.length >= 1);

    // Private / 404 repo
    const privResp = await fetch(`${baseUrl}/api/scan/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoUrl: 'https://github.com/acme/private-repo' }),
    });
    assert.equal(privResp.status, 400);
    const privText = await privResp.text();
    assert.ok(/not found or is private/i.test(privText));
    assert.ok(!privText.includes('ghp_SUPERSECRETTOKENVALUE1234567890'));

    // Download failure (502)
    const dlFail = await fetch(`${baseUrl}/api/scan/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoUrl: 'https://github.com/acme/broken-dl/tree/main' }),
    });
    assert.equal(dlFail.status, 400);
    assert.ok(/Could not download archive/i.test(await dlFail.text()));
  } finally {
    await close();
  }
});

// ============================================================================
// 5. TASK D — GEMINI EXPLANATION API (VALID, TIMEOUT, MALFORMED, SECRET MASKING)
// ============================================================================

test('Task D: Gemini explanation handles valid, cached, timeout, malformed JSON, and secret redaction', async () => {
  let capturedPrompt = '';

  const sampleFinding: Finding = {
    id: 'SNT-0001',
    fingerprint: 'fp-secret',
    title: 'Hardcoded AWS key',
    description: 'Detected hardcoded AWS key AKIAIOSFODNN7EXAMPLE in config.',
    vulnerabilityCategory: 'Secret Exposure',
    cweId: 'CWE-798',
    perspectives: [{ perspective: 'hacker', categoryCode: 'HT-11', categoryName: 'Secrets' }],
    severity: 'Critical',
    confidence: 'High',
    verificationStatus: 'Confirmed',
    verificationRationale: 'Deterministic match',
    detectionMethods: ['layer1'],
    primaryFile: 'src/config.ts',
    primaryLine: 4,
    evidence: [
      {
        file: 'src/config.ts',
        line: 4,
        snippet: 'const awsKey = "AKIAIOSFODNN7EXAMPLE"; const apiKey = "sk_live_abcdefghijklmnopqrstuv";',
        engine: 'layer1-secrets-config',
      },
    ],
    userFriendlyExplanation: 'Hardcoded credentials exposed.',
    technicalExplanation: 'Static credential literal.',
    attackScenario: 'Credential theft.',
    potentialImpact: 'Account takeover.',
    recommendedRemediation: 'Move to environment variables.',
    verificationMethod: 'Static check',
    references: [],
    affectedComponents: ['src/config.ts'],
    relatedFindingIds: [],
  };

  // 1. Secret redaction before sending to model
  const enriched = await enrichFindingWithGemini(sampleFinding, {
    generateTextFn: async (payload) => {
      capturedPrompt = JSON.stringify(payload);
      return JSON.stringify({
        plainEnglish: 'Rotate your exposed key immediately.',
        technicalDeepDive: 'Hardcoded secret found in src/config.ts.',
        impactSummary: 'Unauthorized cloud access.',
        remediationSteps: ['Revoke key', 'Use process.env'],
      });
    },
  });
  assert.ok(!capturedPrompt.includes('AKIAIOSFODNN7EXAMPLE'), 'AWS key must be redacted before model call');
  assert.ok(!capturedPrompt.includes('sk_live_abcdefghijklmnopqrstuv'), 'Stripe key must be redacted before model call');
  assert.equal(enriched.plainEnglish, 'Rotate your exposed key immediately.');

  // 2. Malformed JSON response rejected cleanly
  await assert.rejects(
    () =>
      enrichFindingWithGemini(sampleFinding, {
        generateTextFn: async () => 'not valid json {{{',
      }),
    /malformed/i,
  );

  // 3. Timeout rejected cleanly
  await assert.rejects(
    () =>
      enrichFindingWithGemini(sampleFinding, {
        timeoutMs: 30,
        generateTextFn: () => new Promise(() => {}),
      }),
    /timed out/i,
  );

  // 4. HTTP endpoint test: valid -> persisted & cached, plus timeout -> 504
  let callMode: 'ok' | 'timeout' = 'ok';
  let callCount = 0;
  const { baseUrl, close } = await startTestServer({
    geminiExplainFn: async (finding) => {
      callCount += 1;
      if (callMode === 'timeout') {
        throw new Error('Gemini explanation request timed out.');
      }
      return {
        generatedAt: new Date().toISOString(),
        model: 'gemini-4-hydrogen',
        plainEnglish: `Explained ${finding.id}`,
        technicalDeepDive: 'Root cause detail.',
        impactSummary: 'Impact summary.',
        remediationSteps: ['Fix it'],
      };
    },
  });

  try {
    const createResp = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'fullstack' }),
    });
    const cookie = extractSessionCookie(createResp);
    const csrfToken = extractCsrfToken(createResp);
    const { scanId } = (await createResp.json()) as { scanId: string };
    const completed = await waitForScanCompletion(baseUrl, scanId, cookie);
    const f1 = completed.result!.findings[0].id;
    const f2 = completed.result!.findings[1].id;

    // First call invokes explainer and persists
    const exp1 = await fetch(`${baseUrl}/api/scan/${scanId}/findings/${f1}/explain`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
    });
    assert.equal(exp1.status, 200);
    const exp1Body = (await exp1.json()) as { aiEnriched: { plainEnglish: string } };
    assert.equal(exp1Body.aiEnriched.plainEnglish, `Explained ${f1}`);
    assert.equal(callCount, 1);

    // Repeat call serves persisted enrichment without calling Gemini again
    const exp1Cached = await fetch(`${baseUrl}/api/scan/${scanId}/findings/${f1}/explain`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
    });
    assert.equal(exp1Cached.status, 200);
    assert.equal(callCount, 1);

    // Timeout returns 504 gracefully
    callMode = 'timeout';
    const expTimeout = await fetch(`${baseUrl}/api/scan/${scanId}/findings/${f2}/explain`, {
      method: 'POST',
      headers: { Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
    });
    assert.equal(expTimeout.status, 504);
  } finally {
    await close();
  }
});

// ============================================================================
// 6. TASK F — REPORT EXPORT HARDENING (XSS ESCAPING, SECRET MASKING, EMPTY/PARTIAL)
// ============================================================================

test('Task F: Report exports escape XSS payloads, redact raw secrets, deduplicate findings, and disclose partial scans', async () => {
  assert.equal(escapeHtml('<script>alert("xss")</script>'), '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
  assert.ok(!maskReportSecrets('token = "sk_live_1234567890abcdef1234"').includes('sk_live_1234567890abcdef1234'));

  // Run pipeline on a clean empty-findings project containing an XSS-like project name
  const cleanIngestion = ingestFileBatch(
    [{ path: 'src/math.ts', content: 'export const add = (a: number, b: number) => a + b;\n' }],
    'clean-<script>alert(1)</script>-app',
    'folder',
  );
  const cleanScan = await runScanPipeline(cleanIngestion, 'frontend', {
    fastMode: true,
    osvOptions: {
      fetchImpl: async () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
    },
  });

  // Inject synthetic XSS + raw secret into a cloned scan to prove defense-in-depth escaping
  const xssScan: ScanResult = {
    ...cleanScan,
    project: {
      ...cleanScan.project,
      projectName: 'evil"><script>alert(1)</script>',
      sourceLabel: 'https://github.com/org/repo"><img src=x onerror=alert(1)>',
    },
    findings: [
      {
        id: 'SNT-0001',
        fingerprint: 'xss-fp',
        title: '<svg onload=alert(1)>Reflected XSS',
        description: 'Leaked password="SuperSecretPassword123!" in source.',
        vulnerabilityCategory: 'XSS',
        cweId: 'CWE-79',
        perspectives: [{ perspective: 'hacker', categoryCode: 'HT-05', categoryName: 'Browser' }],
        severity: 'High',
        confidence: 'High',
        verificationStatus: 'Confirmed',
        verificationRationale: 'AST match',
        detectionMethods: ['layer2'],
        primaryFile: 'src/<script>.tsx',
        primaryLine: 12,
        evidence: [
          {
            file: 'src/<script>.tsx',
            line: 12,
            snippet: '<img src=x onerror=alert(1)> const k = "AKIAIOSFODNN7EXAMPLE";',
            engine: 'layer2-ts-ast',
          },
        ],
        userFriendlyExplanation: '<b>Unsafe</b> HTML injection.',
        technicalExplanation: 'Untrusted HTML sink.',
        attackScenario: 'Script execution.',
        potentialImpact: 'Session hijack.',
        recommendedRemediation: 'Use safe JSX text bindings.',
        verificationMethod: 'AST check',
        references: [],
        affectedComponents: ['src/<script>.tsx'],
        relatedFindingIds: [],
      },
      // Duplicate ID to verify deduplication in report output
      {
        id: 'SNT-0001',
        fingerprint: 'xss-fp',
        title: 'Duplicate entry',
        description: 'Duplicate',
        vulnerabilityCategory: 'XSS',
        perspectives: [{ perspective: 'hacker', categoryCode: 'HT-05', categoryName: 'Browser' }],
        severity: 'High',
        confidence: 'High',
        verificationStatus: 'Confirmed',
        verificationRationale: 'AST match',
        detectionMethods: ['layer2'],
        primaryFile: 'src/dup.tsx',
        primaryLine: 1,
        evidence: [],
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
  };

  const html = buildHtmlReport(xssScan);
  assert.ok(!html.includes('<script>alert(1)</script>'), 'Raw <script> must NEVER appear in HTML report');
  assert.ok(!html.includes('<svg onload=alert(1)>'), 'Raw <svg onload> must NEVER appear in HTML report');
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'), 'Raw <img onerror> must NEVER appear in HTML report');
  assert.ok(!html.includes('AKIAIOSFODNN7EXAMPLE'), 'Raw AWS key must be masked in HTML report');
  assert.ok(!html.includes('SuperSecretPassword123!'), 'Raw password must be masked in HTML report');
  assert.ok(html.includes('Content-Security-Policy'), 'HTML report must carry self-contained CSP meta');
  assert.ok(html.includes('Partial Scan Disclosure'), 'Partial scan must disclose partial status');

  const jsonObj = buildJsonReportObject(xssScan);
  assert.equal(jsonObj.findings.length, 1, 'Duplicate finding IDs must be deduplicated in JSON report');
  assert.ok(!JSON.stringify(jsonObj).includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!JSON.stringify(jsonObj).includes('SuperSecretPassword123!'));

  // Empty scan HTML report stays honest
  const emptyHtml = buildHtmlReport(cleanScan);
  assert.ok(emptyHtml.includes('No vulnerabilities detected within the tested static scope'));
});

// ============================================================================
// 7. TASK G — RATE LIMITING & ERROR BOUNDARY HARDENING
// ============================================================================

test('Task G: Rate limiter throttles excessive scan creation with 429 and malformed JSON returns clean 400', async () => {
  const { baseUrl, close } = await startTestServer({
    rateLimitMax: 2,
    rateLimitWindowMs: 60_000,
  });
  try {
    const r1 = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(r1.status, 202);
    const cookie = extractSessionCookie(r1);
    const csrfToken = extractCsrfToken(r1);

    const r2 = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(r2.status, 202);

    const r3 = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(r3.status, 429);
    assert.ok(r3.headers.get('retry-after'));

    // Malformed JSON payload -> clean 400 JSON without stack trace
    const malformed = await fetch(`${baseUrl}/api/scan/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"repoUrl": invalid-json',
    });
    assert.equal(malformed.status, 400);
    const bodyText = await malformed.text();
    assert.ok(!bodyText.includes('SyntaxError:'));
    assert.ok(!bodyText.includes('node_modules'));
  } finally {
    await close();
  }
});
