import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SENTINEL_COLORS } from '../../src/design/tokens';
import { SEVERITY_META } from '../../shared/taxonomy';
import { PHASE3_COLORS, shouldSuspendWebGL } from '../../src/three/sceneLifecycle';
import {
  buildFindingsUrl,
  buildFindingUrl,
  parseRoute,
} from '../../src/utils/router';
import {
  ScanCancelledError,
  runScanPipeline,
} from '../../server/engine/scanOrchestrator';
import { loadSampleProjectForScan } from '../../server/samples/sampleRegistry';
import type { IngestionResult, ScanLiveTelemetry } from '../../shared/types';

const TEST_SCAN_UUID = '11111111-2222-3333-4444-555555555555';

describe('Phase 12 — Design Token System & Consistency', () => {
  it('aligns central design tokens with taxonomy severity colors and 3D scene palette', () => {
    assert.equal(SENTINEL_COLORS.surface.bg, '#0B1117');
    assert.equal(SENTINEL_COLORS.surface.base, '#111B23');
    assert.equal(SENTINEL_COLORS.surface.elevated, '#192630');
    assert.equal(SENTINEL_COLORS.surface.raised, '#22323D');
    assert.equal(SENTINEL_COLORS.surface.border, '#30404B');

    assert.equal(SENTINEL_COLORS.accent.mint, '#75DDB1');
    assert.equal(SENTINEL_COLORS.accent.mintHover, '#97EAC6');
    assert.equal(SENTINEL_COLORS.accent.mintSoft, '#18382E');
    assert.equal(SENTINEL_COLORS.accent.violet, '#A99CEB');

    assert.equal(SEVERITY_META.Critical.color, SENTINEL_COLORS.severity.Critical);
    assert.equal(SEVERITY_META.High.color, SENTINEL_COLORS.severity.High);
    assert.equal(SEVERITY_META.Medium.color, SENTINEL_COLORS.severity.Medium);
    assert.equal(SEVERITY_META.Low.color, SENTINEL_COLORS.severity.Low);
    assert.equal(SEVERITY_META.Informational.color, SENTINEL_COLORS.severity.Informational);

    assert.equal(PHASE3_COLORS.bg, Number.parseInt(SENTINEL_COLORS.surface.bg.slice(1), 16));
    assert.equal(PHASE3_COLORS.mint, Number.parseInt(SENTINEL_COLORS.accent.mint.slice(1), 16));
    assert.equal(PHASE3_COLORS.red, Number.parseInt(SENTINEL_COLORS.severity.Critical.slice(1), 16));
    assert.equal(PHASE3_COLORS.amber, Number.parseInt(SENTINEL_COLORS.severity.High.slice(1), 16));
    assert.equal(PHASE3_COLORS.blue, Number.parseInt(SENTINEL_COLORS.severity.Low.slice(1), 16));
    assert.equal(PHASE3_COLORS.muted, Number.parseInt(SENTINEL_COLORS.text.muted.slice(1), 16));
  });

  it('suspends WebGL rendering on both Finding Registry and Finding Detail screens for performance', () => {
    assert.equal(shouldSuspendWebGL('findings', false), true);
    assert.equal(shouldSuspendWebGL('finding', false), true);
    assert.equal(shouldSuspendWebGL('overview', false), false);
    assert.equal(shouldSuspendWebGL('classification', false), false);
    assert.equal(shouldSuspendWebGL('overview', true), true);
  });
});

describe('Phase 12 — Finding Registry Routing & Context Preservation', () => {
  it('parses and constructs /scan/:scanId/findings route', () => {
    const url = buildFindingsUrl(TEST_SCAN_UUID);
    assert.equal(url, `/scan/${TEST_SCAN_UUID}/findings`);
    const parsed = parseRoute(url);
    assert.deepEqual(parsed, { kind: 'findings', scanId: TEST_SCAN_UUID });
  });

  it('preserves from=findings query context when navigating to Finding Detail', () => {
    const url = buildFindingUrl(TEST_SCAN_UUID, 'SNT-0001', 'findings');
    assert.equal(url, `/scan/${TEST_SCAN_UUID}/finding/SNT-0001?from=findings`);
    const u = new URL(url, 'http://localhost:3000');
    const parsed = parseRoute(u.pathname, u.search);
    assert.deepEqual(parsed, {
      kind: 'finding',
      scanId: TEST_SCAN_UUID,
      findingId: 'SNT-0001',
      fromPerspective: undefined,
      fromView: 'findings',
    });
  });

  it('preserves from=:perspectiveId query context when navigating from Threat Perspective', () => {
    const url = buildFindingUrl(TEST_SCAN_UUID, 'SNT-0002', 'hacker');
    const u = new URL(url, 'http://localhost:3000');
    const parsed = parseRoute(u.pathname, u.search);
    assert.deepEqual(parsed, {
      kind: 'finding',
      scanId: TEST_SCAN_UUID,
      findingId: 'SNT-0002',
      fromPerspective: 'hacker',
    });
  });
});

describe('Phase 12 — Live Scan Telemetry & Real Cancellation', () => {
  it('emits truthful live telemetry counts without fabricated percentages during sample scans', async () => {
    const ingestion = loadSampleProjectForScan('js-vulnerable-express-api');
    const telemetrySnapshots: ScanLiveTelemetry[] = [];

    const result = await runScanPipeline(ingestion, 'fullstack', {
      languageMode: 'auto',
      osvOptions: { allowOfflineFallback: true },
      onStageUpdate: (_stages, telemetry) => {
        if (telemetry) telemetrySnapshots.push({ ...telemetry });
      },
    });

    assert.ok(result.findings.length > 0, 'Vulnerable Express sample should yield findings');
    assert.ok(telemetrySnapshots.length >= 4, 'Should emit multiple live telemetry updates');
    const last = telemetrySnapshots[telemetrySnapshots.length - 1];
    assert.equal(last.filesDiscovered, ingestion.files.length);
    assert.ok(last.filesAnalyzed > 0, 'filesAnalyzed should reflect real processed files');
    assert.ok(last.detectedLanguages.length > 0, 'detectedLanguages should be populated');
    assert.ok(last.activeEngines.length > 0, 'activeEngines should list executed engines');
  });

  it('aborts an active scan cleanly when AbortSignal fires and throws ScanCancelledError', async () => {
    const ingestion = loadSampleProjectForScan('py-vulnerable-flask-api');
    const controller = new AbortController();
    let stageEvents = 0;

    await assert.rejects(
      async () => {
        await runScanPipeline(ingestion, 'fullstack', {
          languageMode: 'python',
          osvOptions: { allowOfflineFallback: true },
          signal: controller.signal,
          onStageUpdate: () => {
            stageEvents += 1;
            if (stageEvents === 2) {
              controller.abort('User requested cancellation');
            }
          },
        });
      },
      (err: unknown) => {
        assert.ok(err instanceof ScanCancelledError, `Expected ScanCancelledError, got ${String(err)}`);
        return true;
      },
    );
  });
});

describe('Phase 12 — Built-in Samples & Language Selection Integrity', () => {
  it('analyzes all 4 built-in samples accurately (vulnerable > 0, secure controls = 0)', async () => {
    const vulnJs = await runScanPipeline(
      loadSampleProjectForScan('js-vulnerable-express-api'),
      'fullstack',
      { languageMode: 'auto', osvOptions: { allowOfflineFallback: true } },
    );
    const secureJs = await runScanPipeline(
      loadSampleProjectForScan('js-secure-express-api'),
      'fullstack',
      { languageMode: 'auto', osvOptions: { allowOfflineFallback: true } },
    );
    const vulnPy = await runScanPipeline(
      loadSampleProjectForScan('py-vulnerable-flask-api'),
      'fullstack',
      { languageMode: 'auto', osvOptions: { allowOfflineFallback: true } },
    );
    const securePy = await runScanPipeline(
      loadSampleProjectForScan('py-secure-flask-api'),
      'fullstack',
      { languageMode: 'auto', osvOptions: { allowOfflineFallback: true } },
    );

    assert.ok(vulnJs.findings.length >= 4, `Expected >=4 findings in vulnerable Express, got ${vulnJs.findings.length}`);
    assert.equal(secureJs.findings.length, 0, `Expected 0 findings in secure Express, got ${secureJs.findings.length}`);
    assert.ok(vulnPy.findings.length >= 4, `Expected >=4 findings in vulnerable Flask, got ${vulnPy.findings.length}`);
    assert.equal(securePy.findings.length, 0, `Expected 0 findings in secure Flask, got ${securePy.findings.length}`);
  });

  it('honors explicit language scoping on a mixed JS/TS + Python project', async () => {
    const mixed: IngestionResult = {
      projectName: 'Mixed Polyglot Test App',
      sourceType: 'zip',
      sourceLabel: 'mixed-app.zip',
      files: [
        {
          path: 'api/server.js',
          size: 260,
          content: `
const express = require('express');
const db = require('./db');
const app = express();
app.get('/orders', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM orders WHERE id = " + id);
  res.send('ok');
});
`,
        },
        {
          path: 'worker/app.py',
          size: 260,
          content: `
from flask import Flask, request
import subprocess
app = Flask(__name__)

@app.route('/ping')
def ping():
    host = request.args.get('host', '')
    subprocess.run('ping -c 1 ' + host, shell=True)
    return 'ok'
`,
        },
      ],
      totalFilesSeen: 2,
      skippedFiles: 0,
      skippedReasons: [],
      totalBytes: 520,
      discoveryDurationMs: 2,
    };

    const autoRes = await runScanPipeline(mixed, 'fullstack', {
      languageMode: 'auto',
      osvOptions: { allowOfflineFallback: true },
    });
    const jsOnlyRes = await runScanPipeline(mixed, 'fullstack', {
      languageMode: 'javascript_typescript',
      osvOptions: { allowOfflineFallback: true },
    });
    const pyOnlyRes = await runScanPipeline(mixed, 'fullstack', {
      languageMode: 'python',
      osvOptions: { allowOfflineFallback: true },
    });

    assert.ok(autoRes.findings.some((f) => f.primaryFile.endsWith('.js')));
    assert.ok(autoRes.findings.some((f) => f.primaryFile.endsWith('.py')));

    assert.ok(jsOnlyRes.findings.some((f) => f.primaryFile.endsWith('.js')));
    assert.ok(
      !jsOnlyRes.findings.some((f) => f.primaryFile.endsWith('.py')),
      'JS/TS-only mode must exclude Python findings',
    );
    assert.ok(
      (jsOnlyRes.languageSelection?.excludedByLanguageSelection.count ?? 0) > 0,
      'JS/TS-only mode must explicitly disclose excluded Python files',
    );

    assert.ok(pyOnlyRes.findings.some((f) => f.primaryFile.endsWith('.py')));
    assert.ok(
      !pyOnlyRes.findings.some((f) => f.primaryFile.endsWith('.js')),
      'Python-only mode must exclude JS/TS findings',
    );
    assert.ok(
      (pyOnlyRes.languageSelection?.excludedByLanguageSelection.count ?? 0) > 0,
      'Python-only mode must explicitly disclose excluded JS/TS files',
    );
  });
});
