import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import JSZip from 'jszip';
import { createApp } from '../../server';
import {
  INGESTION_LIMITS,
  ingestUploadedFolderFiles,
  ingestZipBuffer,
} from '../ingestion/safeIngest';
import { processFolderCandidates } from '../../src/utils/folderIngestion';
import {
  parsePackageLockJson,
  parsePnpmLockYaml,
  parseYarnLock,
  runLayer4Dependencies,
} from './layer4Dependencies';
import { correlateFindings } from './layer5Correlator';
import { runScanPipeline } from './scanOrchestrator';
import { getVulnerableFixtureFiles, VULNERABLE_FIXTURE_PROJECT_NAME } from '../fixtures/vulnerableAppFixture';
import { ingestFileBatch } from '../ingestion/safeIngest';
import type { IngestedFile } from '../../shared/types';

function makeFile(path: string, content: string): IngestedFile {
  return { path, content, size: Buffer.byteLength(content, 'utf8') };
}

function makeMockJsonResponse(status: number, body: unknown, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...(headers || {}) },
  });
}

// ============================================================================
// TASK 1: ZIP & LOCAL FOLDER INGESTION TESTS (Pure + Real HTTP Multipart)
// ============================================================================

test('Task 1: Pre-read filtering excludes >600 irrelevant files and node_modules without consuming source budget', async () => {
  const candidates: { path: string; file: File }[] = [];

  // 450 node_modules files + 300 binary image/font files = 750 irrelevant files (> 600)
  for (let i = 0; i < 450; i++) {
    candidates.push({
      path: `my-app/node_modules/pkg-${i}/index.js`,
      file: new File(['module.exports = 1;'], 'index.js'),
    });
  }
  for (let i = 0; i < 300; i++) {
    candidates.push({
      path: `my-app/public/img-${i}.png`,
      file: new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01])], `img-${i}.png`),
    });
  }
  // 5 genuine nested source & config files
  candidates.push(
    { path: 'my-app/src/index.ts', file: new File(['export const a = 1;'], 'index.ts') },
    { path: 'my-app/src/nested/deep/auth.ts', file: new File(['export const b = 2;'], 'auth.ts') },
    { path: 'my-app/package.json', file: new File(['{"name":"my-app"}'], 'package.json') },
    { path: 'my-app/package-lock.json', file: new File(['{"lockfileVersion":3,"packages":{}}'], 'package-lock.json') },
    { path: 'my-app/Dockerfile', file: new File(['FROM node:20\nUSER node\n'], 'Dockerfile') },
  );
  // Disguised binary file with .ts extension containing NUL bytes
  candidates.push({
    path: 'my-app/src/disguised.ts',
    file: new File([new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x00])], 'disguised.ts'),
  });
  // Oversized single file (>1.5 MB)
  const bigBuf = new Uint8Array(INGESTION_LIMITS.maxFileBytes + 1024);
  bigBuf.fill(0x61); // 'a'
  candidates.push({
    path: 'my-app/src/huge-bundle.js',
    file: new File([bigBuf], 'huge-bundle.js'),
  });

  const prepared = await processFolderCandidates(candidates, 'my-app');
  assert.equal(prepared.files.length, 5, 'All 5 genuine source/config files must be preserved');
  assert.equal(prepared.skippedCount, 752, '750 irrelevant + 1 disguised binary + 1 oversized file skipped');
  assert.ok(prepared.files.some((f) => f.path === 'my-app/src/nested/deep/auth.ts'));
  assert.ok(prepared.files.some((f) => f.path === 'my-app/Dockerfile'));
  assert.ok(prepared.files.some((f) => f.path === 'my-app/package-lock.json'));
});

test('Task 1: Folder exceeding 60 MB total limit is rejected cleanly', async () => {
  // 45 files * 1.4 MB = 63 MB > 60 MB ceiling
  const chunkSize = Math.floor(1.4 * 1024 * 1024);
  const bigText = Buffer.alloc(chunkSize, 'a');
  const uploaded = Array.from({ length: 45 }, (_, i) => ({
    originalname: `f${i}.ts`,
    buffer: bigText,
    size: chunkSize,
  }));
  const paths = uploaded.map((_, i) => `big-project/src/f${i}.ts`);

  assert.throws(
    () => ingestUploadedFolderFiles(uploaded, paths, 'big-project'),
    /exceeds the 60 MB safe analysis limit/i,
  );
});

test('Task 1 & 2: Live Express HTTP multipart /api/scan/files, /api/scan/zip, and JSON 404 guard', async () => {
  const app = await createApp({ disableFrontendStatic: true });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. /api/health
    const healthResp = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthResp.status, 200);
    const health = (await healthResp.json()) as { status: string };
    assert.equal(health.status, 'ok');

    // 2. Unknown /api/* route returns JSON 404
    const notFoundResp = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(notFoundResp.status, 404);
    assert.ok((notFoundResp.headers.get('content-type') || '').includes('application/json'));

    // 3. Valid small ZIP upload
    const smallZip = new JSZip();
    smallZip.file('demo/src/app.tsx', 'export function App() { return <div dangerouslySetInnerHTML={{ __html: location.hash }} />; }');
    smallZip.file('demo/node_modules/x/index.js', 'module.exports = 1;');
    const smallZipBuf = await smallZip.generateAsync({ type: 'nodebuffer' });

    const zipForm = new FormData();
    zipForm.append('archive', new Blob([new Uint8Array(smallZipBuf)], { type: 'application/zip' }), 'demo.zip');
    zipForm.append('mode', 'frontend');
    const zipResp = await fetch(`${baseUrl}/api/scan/zip`, { method: 'POST', body: zipForm });
    assert.equal(zipResp.status, 202);
    const zipData = (await zipResp.json()) as { scanId: string; projectName: string };
    assert.equal(zipData.projectName, 'demo');

    // 4. Larger multi-file ZIP (40 source files + 20 png images + nested dirs)
    const largeZip = new JSZip();
    for (let i = 0; i < 40; i++) {
      largeZip.file(`large-proj/src/mod${i}/file.ts`, `export const v${i} = ${i};\n`);
    }
    for (let i = 0; i < 20; i++) {
      largeZip.file(`large-proj/assets/img${i}.png`, Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]));
    }
    const largeZipBuf = await largeZip.generateAsync({ type: 'nodebuffer' });
    const largeZipIngest = await ingestZipBuffer(largeZipBuf, 'large-proj.zip');
    assert.equal(largeZipIngest.files.length, 40);
    assert.equal(largeZipIngest.skippedFiles, 20);

    // 5. Corrupted ZIP upload -> 400
    const corruptForm = new FormData();
    corruptForm.append('archive', new Blob([new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0xff, 0xfe])], { type: 'application/zip' }), 'corrupt.zip');
    const corruptResp = await fetch(`${baseUrl}/api/scan/zip`, { method: 'POST', body: corruptForm });
    assert.equal(corruptResp.status, 400);

    // 6. Invalid file type (plain text uploaded as zip) -> 400
    const badTypeForm = new FormData();
    badTypeForm.append('archive', new Blob(['hello world'], { type: 'text/plain' }), 'notes.txt');
    const badTypeResp = await fetch(`${baseUrl}/api/scan/zip`, { method: 'POST', body: badTypeForm });
    assert.equal(badTypeResp.status, 400);

    // 7. Multipart FormData local folder upload with nested dirs + skipped client stats + binary safeguard
    const folderForm = new FormData();
    folderForm.append('projectName', 'local-nested-app');
    folderForm.append('mode', 'fullstack');
    const paths = [
      'local-nested-app/src/server/db.ts',
      'local-nested-app/src/client/View.tsx',
      'local-nested-app/assets/logo.png',
      'local-nested-app/node_modules/ignored/index.js',
    ];
    folderForm.append('paths', JSON.stringify(paths));
    folderForm.append(
      'clientMeta',
      JSON.stringify({ totalFilesSeen: 10, skippedCount: 6, skippedReasons: ['Ignored build/dependency directory (node_modules) (6)'] }),
    );
    folderForm.append('files', new Blob(['export const q = (id: string) => db.query(`SELECT * FROM users WHERE id = ${id}`);']), 'db.ts');
    folderForm.append('files', new Blob(['export const View = ({ h }: { h: string }) => <div dangerouslySetInnerHTML={{ __html: h }} />;']), 'View.tsx');
    folderForm.append('files', new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00])]), 'logo.png');
    folderForm.append('files', new Blob(['module.exports = 1;']), 'index.js');

    const folderResp = await fetch(`${baseUrl}/api/scan/files`, { method: 'POST', body: folderForm });
    assert.equal(folderResp.status, 202);
    const folderData = (await folderResp.json()) as {
      scanId: string;
      acceptedFiles: number;
      skippedFiles: number;
    };
    assert.equal(folderData.acceptedFiles, 2, 'Only the 2 nested source files should be accepted');
    assert.equal(folderData.skippedFiles, 8, '6 client-skipped + 2 server-skipped (png + node_modules)');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

// ============================================================================
// TASK 4: OSV DEPENDENCY VULNERABILITY DETECTION TESTS (Mocked Deterministic)
// ============================================================================

test('Task 4: Lockfile parsers extract direct & transitive resolved versions for npm, pnpm, and yarn', () => {
  const direct = new Set(['express', 'lodash']);

  // package-lock.json v3
  const npmLock = makeFile(
    'package-lock.json',
    JSON.stringify(
      {
        name: 'demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.15' },
          'node_modules/express': { version: '4.17.1' },
          'node_modules/express/node_modules/qs': { version: '6.7.0' },
          'node_modules/@scope/transitive-pkg': { version: '1.2.3' },
        },
      },
      null,
      2,
    ),
  );
  const npmParsed = parsePackageLockJson(npmLock, direct);
  assert.equal(npmParsed.status, 'parsed');
  assert.equal(npmParsed.dependencies.length, 4);
  assert.equal(npmParsed.dependencies.find((d) => d.name === 'lodash')?.dependencyType, 'direct');
  assert.equal(npmParsed.dependencies.find((d) => d.name === 'qs')?.dependencyType, 'transitive');
  assert.equal(npmParsed.dependencies.find((d) => d.name === '@scope/transitive-pkg')?.resolvedVersion, '1.2.3');

  // pnpm-lock.yaml v9
  const pnpmLock = makeFile(
    'pnpm-lock.yaml',
    [
      "lockfileVersion: '9.0'",
      'packages:',
      '  lodash@4.17.15:',
      '    resolution: {integrity: sha512-abc}',
      "  '@scope/sub@2.0.1(react@18.2.0)':",
      '    resolution: {integrity: sha512-def}',
      '  qs@6.7.0:',
      '    resolution: {integrity: sha512-ghi}',
    ].join('\n'),
  );
  const pnpmParsed = parsePnpmLockYaml(pnpmLock, direct);
  assert.equal(pnpmParsed.status, 'parsed');
  assert.equal(pnpmParsed.dependencies.length, 3);
  assert.equal(pnpmParsed.dependencies.find((d) => d.name === 'lodash')?.dependencyType, 'direct');
  assert.equal(pnpmParsed.dependencies.find((d) => d.name === 'qs')?.dependencyType, 'transitive');
  assert.equal(pnpmParsed.dependencies.find((d) => d.name === '@scope/sub')?.resolvedVersion, '2.0.1');

  // yarn.lock Classic v1
  const yarnV1 = makeFile(
    'yarn.lock',
    [
      '# yarn lockfile v1',
      '',
      'lodash@^4.17.0, lodash@^4.17.15:',
      '  version "4.17.15"',
      '',
      '"@scope/sub@^2.0.0":',
      '  version "2.0.1"',
    ].join('\n'),
  );
  const yarnV1Parsed = parseYarnLock(yarnV1, direct);
  assert.equal(yarnV1Parsed.status, 'parsed');
  assert.equal(yarnV1Parsed.dependencies.length, 2);
  assert.equal(yarnV1Parsed.dependencies.find((d) => d.name === 'lodash')?.resolvedVersion, '4.17.15');
  assert.equal(yarnV1Parsed.dependencies.find((d) => d.name === '@scope/sub')?.dependencyType, 'transitive');

  // yarn.lock Berry v2+
  const yarnBerry = makeFile(
    'yarn.lock',
    [
      '__metadata:',
      '  version: 8',
      '  cacheKey: 10',
      '',
      '"lodash@npm:^4.17.15":',
      '  version: 4.17.15',
      '',
      '"qs@npm:^6.7.0":',
      '  version: 6.7.0',
    ].join('\n'),
  );
  const yarnBerryParsed = parseYarnLock(yarnBerry, direct);
  assert.equal(yarnBerryParsed.status, 'parsed');
  assert.equal(yarnBerryParsed.dependencies.length, 2);
  assert.equal(yarnBerryParsed.dependencies.find((d) => d.name === 'qs')?.dependencyType, 'transitive');
});

test('Task 4: Captures ALL advisories per package, distinguishes patched vs vulnerable, and preserves transitive findings through correlator', async () => {
  const pkgJson = makeFile(
    'package.json',
    JSON.stringify({ dependencies: { lodash: '^4.17.0', safePkg: '^2.0.0' } }, null, 2),
  );
  const pkgLock = makeFile(
    'package-lock.json',
    JSON.stringify(
      {
        lockfileVersion: 3,
        packages: {
          '': { name: 'app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.15' },
          'node_modules/safePkg': { version: '2.5.0' },
          'node_modules/transitive-vuln': { version: '0.9.1' },
        },
      },
      null,
      2,
    ),
  );

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith('/v1/querybatch')) {
      const body = JSON.parse(String(init?.body)) as {
        queries: { package: { name: string }; version: string }[];
      };
      const results = body.queries.map((q) => {
        if (q.package.name === 'lodash' && q.version === '4.17.15') {
          // Single package with THREE separate CVEs!
          return {
            vulns: [
              { id: 'GHSA-1111-aaaa-bbbb' },
              { id: 'GHSA-2222-cccc-dddd' },
              { id: 'GHSA-3333-eeee-ffff' },
            ],
          };
        }
        if (q.package.name === 'transitive-vuln' && q.version === '0.9.1') {
          return { vulns: [{ id: 'GHSA-9999-tran-siti' }] };
        }
        // safePkg@2.5.0 is patched -> no vulns
        return {};
      });
      return makeMockJsonResponse(200, { results });
    }

    if (url.includes('/v1/vulns/')) {
      const id = decodeURIComponent(url.split('/v1/vulns/')[1]);
      return makeMockJsonResponse(200, {
        id,
        summary: `Advisory summary for ${id}`,
        database_specific: { severity: id.includes('1111') ? 'CRITICAL' : 'HIGH' },
        affected: [
          {
            package: { name: id.includes('9999') ? 'transitive-vuln' : 'lodash', ecosystem: 'npm' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: id.includes('9999') ? '1.0.0' : '4.17.21' }] }],
          },
        ],
        references: [{ type: 'ADVISORY', url: `https://github.com/advisories/${id}` }],
      });
    }

    throw new Error(`Unexpected URL: ${url}`);
  };

  const res = await runLayer4Dependencies([pkgJson, pkgLock], 'fullstack', {
    fetchImpl: mockFetch,
    bypassCache: true,
    retryDelayMs: 0,
  });

  assert.equal(res.osvStatus, 'executed');
  const osvDetections = res.detections.filter((d) => d.ruleId.startsWith('OSV-'));
  assert.equal(osvDetections.length, 4, 'Must capture all 3 lodash advisories + 1 transitive advisory');

  // Verify correlator does NOT collapse the 3 lodash advisories at the same line
  const correlated = correlateFindings(res.detections);
  const lodashFindings = correlated.filter((f) => f.advisory?.packageName === 'lodash');
  assert.equal(lodashFindings.length, 3, 'Correlator must preserve all 3 distinct CVEs for lodash');
  assert.ok(lodashFindings.every((f) => f.advisory?.fixedVersions.includes('4.17.21')));

  const transitiveFinding = correlated.find((f) => f.advisory?.packageName === 'transitive-vuln');
  assert.ok(transitiveFinding, 'Transitive dependency vulnerability must be reported');
  assert.equal(transitiveFinding.advisory?.dependencyType, 'transitive');
  assert.equal(transitiveFinding.advisory?.resolvedVersion, '0.9.1');
  assert.deepEqual(transitiveFinding.advisory?.fixedVersions, ['1.0.0']);

  // Patched package must produce zero findings
  assert.equal(
    correlated.some((f) => f.advisory?.packageName === 'safePkg'),
    false,
    'Patched version safePkg@2.5.0 must produce no vulnerability findings',
  );
});

test('Task 4: Missing lockfile queries exact pins only, never guesses semver ranges, and marks partial coverage', async () => {
  const pkgJson = makeFile(
    'package.json',
    JSON.stringify(
      {
        dependencies: {
          lodash: '4.17.15', // exact pin -> MUST be queried
          express: '^4.17.1', // semver range -> MUST NOT be guessed/queried without lockfile
          axios: '~1.4.0', // semver range -> MUST NOT be guessed/queried without lockfile
        },
      },
      null,
      2,
    ),
  );

  const queriedPackages: { name: string; version: string }[] = [];
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith('/v1/querybatch')) {
      const body = JSON.parse(String(init?.body)) as {
        queries: { package: { name: string }; version: string }[];
      };
      for (const q of body.queries) {
        queriedPackages.push({ name: q.package.name, version: q.version });
      }
      return makeMockJsonResponse(200, {
        results: body.queries.map(() => ({ vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] })),
      });
    }
    return makeMockJsonResponse(200, {
      id: 'GHSA-35jh-r3h4-6jhm',
      summary: 'Command Injection in lodash',
      database_specific: { severity: 'HIGH' },
    });
  };

  const res = await runLayer4Dependencies([pkgJson], 'fullstack', {
    fetchImpl: mockFetch,
    bypassCache: true,
    retryDelayMs: 0,
  });

  assert.deepEqual(queriedPackages, [{ name: 'lodash', version: '4.17.15' }]);
  assert.equal(res.unresolvedRangeCount, 2, 'Two caret/tilde range deps must be disclosed as unresolved');
  assert.equal(res.osvStatus, 'partial', 'Missing lockfile + unresolved ranges must mark OSV status partial');
  assert.ok(res.detections.some((d) => d.ruleId === 'SC-MISSING-LOCKFILE'));
});

test('Task 4: Malformed and unsupported lockfiles report reduced coverage explicitly', async () => {
  const pkgJson = makeFile('package.json', JSON.stringify({ dependencies: { express: '^4.18.0' } }));
  const malformedLock = makeFile('package-lock.json', '{ invalid json');
  const malRes = await runLayer4Dependencies([pkgJson, malformedLock], 'backend', {
    fetchImpl: async () => makeMockJsonResponse(200, { results: [] }),
    bypassCache: true,
    retryDelayMs: 0,
  });
  assert.equal(malRes.osvStatus, 'partial');
  assert.ok(malRes.detections.some((d) => d.ruleId === 'SC-MALFORMED-LOCKFILE'));

  const unsupportedLock = makeFile(
    'package-lock.json',
    JSON.stringify({ lockfileVersion: 99, packages: {} }),
  );
  const unsupRes = await runLayer4Dependencies([pkgJson, unsupportedLock], 'backend', {
    fetchImpl: async () => makeMockJsonResponse(200, { results: [] }),
    bypassCache: true,
    retryDelayMs: 0,
  });
  assert.equal(unsupRes.osvStatus, 'partial');
  assert.ok(unsupRes.detections.some((d) => d.ruleId === 'SC-UNSUPPORTED-LOCKFILE'));

  const unsupPnpm = makeFile('pnpm-lock.yaml', "lockfileVersion: '99.0'\npackages:\n  a@1.0.0:\n");
  const unsupPnpmParsed = parsePnpmLockYaml(unsupPnpm, new Set());
  assert.equal(unsupPnpmParsed.status, 'unsupported');
});

test('Task 4: OSV HTTP 500 failure and HTTP 429 rate-limit retry handling work reliably', async () => {
  const pkgJson = makeFile('package.json', JSON.stringify({ dependencies: { lodash: '4.17.15' } }));

  // 1. HTTP 500 -> explicit failed status (no silent fake success)
  const fail500 = await runLayer4Dependencies([pkgJson], 'fullstack', {
    fetchImpl: async () => makeMockJsonResponse(500, { error: 'internal error' }),
    bypassCache: true,
    allowOfflineFallback: false,
    retryDelayMs: 0,
  });
  assert.equal(fail500.osvStatus, 'failed');
  assert.match(fail500.osvNote, /HTTP 500/);

  // 2. HTTP 429 on first attempt, 200 on retry -> recovers cleanly!
  let attempts = 0;
  const retryFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/v1/querybatch')) {
      attempts++;
      if (attempts === 1) {
        return makeMockJsonResponse(429, { error: 'rate limited' }, { 'Retry-After': '0' });
      }
      return makeMockJsonResponse(200, { results: [{ vulns: [{ id: 'GHSA-retry-ok' }] }] });
    }
    return makeMockJsonResponse(200, {
      id: 'GHSA-retry-ok',
      summary: 'Recovered after 429 retry',
      database_specific: { severity: 'HIGH' },
    });
  };
  const recovered = await runLayer4Dependencies([pkgJson], 'fullstack', {
    fetchImpl: retryFetch,
    bypassCache: true,
    retryDelayMs: 0,
  });
  assert.equal(attempts, 2, 'Should retry after HTTP 429');
  assert.ok(recovered.detections.some((d) => d.ruleId === 'OSV-GHSA-retry-ok'));

  // 3. Persistent HTTP 429 -> explicit rate limit disclosure
  const rateLimited = await runLayer4Dependencies([pkgJson], 'fullstack', {
    fetchImpl: async () => makeMockJsonResponse(429, { error: 'rate limited' }, { 'Retry-After': '0' }),
    bypassCache: true,
    allowOfflineFallback: false,
    retryDelayMs: 0,
  });
  assert.equal(rateLimited.osvStatus, 'failed');
  assert.match(rateLimited.osvNote, /HTTP 429/);
});

// ============================================================================
// TASK 3: HONEST SECURITY COVERAGE METRICS TESTS
// ============================================================================

test('Task 3: Coverage separates file processing, engine execution, security checks, and threat classifications honestly', async () => {
  const fixtureFiles = getVulnerableFixtureFiles();
  const ingestion = ingestFileBatch(
    fixtureFiles.map((f) => ({ path: f.path, content: f.content })),
    VULNERABLE_FIXTURE_PROJECT_NAME,
    'fixture',
  );

  const scan = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: {
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/v1/querybatch')) {
          return makeMockJsonResponse(200, { results: [{}, {}, {}] });
        }
        return makeMockJsonResponse(200, {});
      },
      bypassCache: true,
      retryDelayMs: 0,
    },
  });

  // External Semgrep/Gitleaks CLI is unavailable -> scan status MUST be 'partial' and unavailableEngines >= 1
  assert.equal(scan.status, 'partial');
  assert.ok(scan.coverage.engineExecution.unavailableEngines >= 1);
  assert.ok(scan.coverage.engineExecution.executedEngines < scan.coverage.engineExecution.totalEngines);

  // All 4 coverage dimensions populated accurately
  assert.equal(scan.coverage.fileProcessing.supportedFilesAnalyzed, ingestion.files.length);
  assert.equal(scan.coverage.fileProcessing.totalFilesSeen, ingestion.totalFilesSeen);
  assert.ok(scan.coverage.securityChecks.applicableChecks > scan.coverage.securityChecks.executedChecks);
  assert.ok(scan.coverage.securityChecks.notTestedChecks > 0, 'Untested V1 categories must be explicitly counted');
  assert.equal(scan.coverage.classificationCoverage.length, 6);

  // Secondary perspectives must be marked Partial (V1 Scope), never falsely 'Evaluated'
  const infra = scan.coverage.classificationCoverage.find((c) => c.perspectiveId === 'infrastructure');
  assert.equal(infra?.status, 'Partial (V1 Scope)');
});
