/**
 * Phase 13 Verification & Benchmarking Runner
 *
 * Executes real local production startup drills, SQLite backup/restore drills,
 * scan crash/cancellation recovery drills, and 6-category resource benchmarks.
 * Writes authoritative JSON artifacts to evaluation/results/phase-13/.
 */

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';

const execFileAsync = promisify(execFile);
import { cleanupOrphanedSentinelTempDirs } from '../../server/engine/nativeScanners';
import { getActivePythonWorkerCount } from '../../server/engine/python/pythonAstParser';
import { createScanSessionManager, runScanPipeline } from '../../server/engine/scanOrchestrator';
import { ingestFileBatch } from '../../server/ingestion/safeIngest';
import { listSampleProjects, loadSampleProjectForScan } from '../../server/samples/sampleRegistry';
import { SqliteScanRepository } from '../../server/storage/scanRepository';
import {
  checkDatabaseIntegrity,
  createValidatedBackup,
  listBackups,
  pruneOldBackups,
  resolveSafeBackupPath,
  restoreValidatedBackup,
  verifyBackup,
} from '../../server/storage/sqliteBackupManager';

const REPO_ROOT = path.resolve(process.cwd());
const RESULTS_DIR = path.join(REPO_ROOT, 'evaluation', 'results', 'phase-13');
fs.mkdirSync(RESULTS_DIR, { recursive: true });

function countOpenFds(): number | null {
  try {
    return fs.readdirSync('/proc/self/fd').length;
  } catch {
    return null;
  }
}

function readLocalCodebaseFiles(subdirs: string[]): { path: string; content: string }[] {
  const out: { path: string; content: string }[] = [];
  const skipDirs = new Set(['node_modules', 'dist', '.git', 'data', 'evaluation']);
  const walk = (absDir: string, relBase: string) => {
    if (!fs.existsSync(absDir)) return;
    for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const absPath = path.join(absDir, entry.name);
      const relPath = relBase ? `${relBase}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        walk(absPath, relPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (['.ts', '.tsx', '.js', '.jsx', '.py', '.json', '.html', '.css', '.yml', '.yaml'].includes(ext)) {
          if (entry.name.endsWith('.test.ts')) continue;
          const stat = fs.statSync(absPath);
          if (stat.size <= 512 * 1024) {
            out.push({ path: relPath, content: fs.readFileSync(absPath, 'utf8') });
          }
        }
      }
    }
  };
  for (const sub of subdirs) {
    walk(path.join(REPO_ROOT, sub), sub);
  }
  return out;
}

async function runCtl(args: string[], allowNonZero = false): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'sentinel-ctl.mjs'), ...args],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 35_000,
      },
    );
    return { exitCode: 0, stdout: String(stdout ?? ''), stderr: String(stderr ?? '') };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    if (!allowNonZero) throw err;
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: String(e.stdout ?? ''),
      stderr: String(e.stderr ?? ''),
    };
  }
}

async function runStartupVerification() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p13-startup-'));
  const dbPath = path.join(tmp, 'prod.sqlite');
  const testPort = 3191;
  const conflictPort = 3192;
  const checks: Record<string, unknown> = {};
  let dummyServer: net.Server | null = null;

  try {
    // 1. Cold start of compiled production bundle
    const tCold0 = performance.now();
    const startRes = await runCtl(['prod', '--port', String(testPort), '--db', dbPath, '--json']);
    const coldStartMs = Math.round(performance.now() - tCold0);
    const startJson = JSON.parse(startRes.stdout);

    // Verify frontend HTML & API routes respond on 127.0.0.1
    const htmlResp = await fetch(`http://127.0.0.1:${testPort}/`);
    const htmlText = await htmlResp.text();
    const readyResp = await fetch(`http://127.0.0.1:${testPort}/api/ready`);
    const readyJson = await readyResp.json();

    checks.coldProductionStart = {
      passed: startRes.exitCode === 0 && startJson.action === 'started' && htmlResp.status === 200 && readyResp.status === 200,
      durationMs: coldStartMs,
      url: startJson.url,
      pid: startJson.pid,
      htmlServed: htmlResp.status === 200 && htmlText.includes('<div id="root"'),
      readyStatus: readyJson.status,
      storageEngine: startJson.diagnostics?.storage?.engine,
      walMode: startJson.diagnostics?.storage?.walMode,
      integrityOk: startJson.diagnostics?.storage?.integrityOk,
      pythonAvailable: startJson.diagnostics?.python?.available,
      pythonVersion: startJson.diagnostics?.python?.version,
    };

    // 2. Duplicate startup attempt prevented cleanly
    const dupRes = await runCtl(['prod', '--port', String(testPort), '--db', dbPath, '--json']);
    const dupJson = JSON.parse(dupRes.stdout);
    checks.duplicateInstancePrevention = {
      passed: dupRes.exitCode === 0 && dupJson.action === 'already_running',
      action: dupJson.action,
    };

    // 3. Port conflict with unrelated process detected safely (never kills unrelated process)
    dummyServer = net.createServer((socket) => {
      socket.end('HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nother');
    });
    await new Promise<void>((resolve) => dummyServer!.listen(conflictPort, '127.0.0.1', resolve));
    const conflictRes = await runCtl(['prod', '--port', String(conflictPort), '--db', dbPath, '--json'], true);
    const conflictJson = JSON.parse(conflictRes.stdout);
    const dummyStillListening = dummyServer.listening;
    checks.portConflictHandling = {
      passed: conflictRes.exitCode === 2 && conflictJson.action === 'port_conflict' && dummyStillListening,
      exitCode: conflictRes.exitCode,
      action: conflictJson.action,
      holder: conflictJson.holder,
      unrelatedProcessUntouched: dummyStillListening,
    };

    // 4. Graceful restart (warm start)
    const tWarm0 = performance.now();
    const restartRes = await runCtl(['restart', '--port', String(testPort), '--db', dbPath, '--json']);
    const warmRestartMs = Math.round(performance.now() - tWarm0);
    // restart outputs stop JSON then start JSON; parse last JSON block
    const jsonBlocks = restartRes.stdout.trim().split(/\n(?=\{)/);
    const restartStartJson = JSON.parse(jsonBlocks[jsonBlocks.length - 1]);
    checks.gracefulRestart = {
      passed: restartRes.exitCode === 0 && restartStartJson.action === 'started',
      durationMs: warmRestartMs,
      newPid: restartStartJson.pid,
    };

    // 5. Graceful shutdown
    const stopRes = await runCtl(['stop', '--port', String(testPort), '--db', dbPath, '--json']);
    const stopJson = JSON.parse(stopRes.stdout);
    checks.gracefulShutdown = {
      passed: stopRes.exitCode === 0 && stopJson.action === 'stopped' && !stopJson.forced,
      forced: stopJson.forced,
    };

    // 6. Strict offline production startup
    const offlineStart = await runCtl(['prod', '--port', String(testPort), '--db', dbPath, '--offline', '--json']);
    const offlineJson = JSON.parse(offlineStart.stdout);
    const ghResp = await fetch(`http://127.0.0.1:${testPort}/api/scan/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoUrl: 'https://github.com/octocat/Hello-World' }),
    });
    await runCtl(['stop', '--port', String(testPort), '--db', dbPath, '--json']);
    checks.offlineModeStartup = {
      passed: offlineJson.diagnostics?.offlineMode === true && ghResp.status === 503,
      offlineModeReported: offlineJson.diagnostics?.offlineMode === true,
      githubBlockedStatus: ghResp.status,
    };

    const report = {
      generatedAt: new Date().toISOString(),
      hostEnvironment: {
        platform: process.platform,
        arch: process.arch,
        nodeVersion: process.version,
      },
      nativeWindowsPowerShellVerified: false,
      nativeWindowsNote:
        'start-sentinel.ps1 was authored and syntax-checked against Windows PowerShell conventions, but could not be executed natively because this verification environment runs Linux x64. All cross-platform launcher logic in scripts/sentinel-ctl.mjs was verified live against the compiled dist/server.mjs bundle.',
      allExecutedChecksPassed: Object.values(checks).every((c) => (c as { passed: boolean }).passed),
      checks,
    };

    fs.writeFileSync(path.join(RESULTS_DIR, 'startup-verification.json'), JSON.stringify(report, null, 2));
    return report;
  } finally {
    await runCtl(['stop', '--port', String(testPort), '--db', dbPath, '--json'], true);
    if (dummyServer) {
      dummyServer.close();
      dummyServer.unref();
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function runBackupRestoreDrills() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p13-bkdrill-'));
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  const backupDir = path.join(tmp, 'backups');
  const drills: { id: string; scenario: string; passed: boolean; details: Record<string, unknown> }[] = [];

  try {
    const repo = new SqliteScanRepository(dbPath);
    const wsId = await repo.getOrCreateWorkspaceByTokenHash('drill-ws-hash');
    await repo.createScan({
      scanId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
      ownerWorkspaceId: wsId,
      projectName: 'baseline-project',
      sourceType: 'sample',
      mode: 'fullstack',
      stages: [],
    });

    // Drill 1: Valid WAL backup
    const meta = createValidatedBackup(dbPath, { backupDir, retentionCount: 5 });
    const vValid = verifyBackup(meta.backupPath);
    drills.push({
      id: 'DRILL-01',
      scenario: 'Create and verify WAL-safe SQLite backup (VACUUM INTO + SHA-256 + integrity_check + foreign_key_check)',
      passed: vValid.valid && vValid.checksumMatched === true && vValid.integrityOk && vValid.foreignKeyIssues === 0,
      details: { filename: meta.filename, sizeBytes: meta.sizeBytes, scans: meta.counts.scans, sha256Prefix: meta.sha256.slice(0, 16) },
    });

    // Mutate DB after backup
    await repo.createScan({
      scanId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2',
      ownerWorkspaceId: wsId,
      projectName: 'post-backup-mutation',
      sourceType: 'sample',
      mode: 'fullstack',
      stages: [],
    });

    // Drill 2: Invalid non-SQLite file
    const nonSqlite = path.join(backupDir, 'invalid-text.sqlite');
    fs.writeFileSync(nonSqlite, 'NOT A SQLITE DATABASE');
    const vNonSqlite = verifyBackup(nonSqlite);
    drills.push({
      id: 'DRILL-02',
      scenario: 'Reject non-SQLite file during backup validation',
      passed: !vNonSqlite.valid && vNonSqlite.errors.length > 0,
      details: { errors: vNonSqlite.errors },
    });

    // Drill 3: Truncated backup
    const trunc = path.join(backupDir, 'truncated.sqlite');
    fs.writeFileSync(trunc, fs.readFileSync(meta.backupPath).subarray(0, 96));
    const vTrunc = verifyBackup(trunc);
    drills.push({
      id: 'DRILL-03',
      scenario: 'Reject truncated/corrupted SQLite backup',
      passed: !vTrunc.valid,
      details: { errors: vTrunc.errors },
    });

    // Drill 4: Missing backup
    const vMissing = verifyBackup(path.join(backupDir, 'missing.sqlite'));
    drills.push({
      id: 'DRILL-04',
      scenario: 'Reject missing backup path',
      passed: !vMissing.valid && !vMissing.exists,
      details: { errors: vMissing.errors },
    });

    // Drill 5: Tampered SHA-256 checksum
    const tampered = path.join(backupDir, 'tampered.sqlite');
    fs.copyFileSync(meta.backupPath, tampered);
    fs.writeFileSync(`${tampered}.meta.json`, JSON.stringify({ ...meta, filename: 'tampered.sqlite', sha256: 'f'.repeat(64) }));
    const vTampered = verifyBackup(tampered);
    drills.push({
      id: 'DRILL-05',
      scenario: 'Reject backup whose SHA-256 checksum mismatches sidecar metadata',
      passed: !vTampered.valid && vTampered.checksumMatched === false,
      details: { checksumMatched: vTampered.checksumMatched, errors: vTampered.errors },
    });

    // Drill 6: Path traversal filename rejection
    let traversalBlocked = false;
    try {
      resolveSafeBackupPath(backupDir, '../sentinel.sqlite');
    } catch {
      traversalBlocked = true;
    }
    drills.push({
      id: 'DRILL-06',
      scenario: 'Block directory traversal backup filenames',
      passed: traversalBlocked,
      details: { attempted: '../sentinel.sqlite' },
    });

    // Drill 7: Valid restore + automatic pre-restore recovery backup + post-restore verification
    const restoreRes = await restoreValidatedBackup(meta.backupPath, dbPath, {
      backupDir,
      beforeReplace: () => repo.close(),
      afterReplace: () => repo.reopen(),
    });
    const scansRestored = await repo.listScansByOwner(wsId);
    drills.push({
      id: 'DRILL-07',
      scenario: 'Restore valid backup with pre-restore recovery snapshot and exact row rollback',
      passed:
        restoreRes.restored &&
        !restoreRes.rolledBack &&
        Boolean(restoreRes.recoveryBackup) &&
        scansRestored.length === 1 &&
        scansRestored[0].scanId === 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
      details: {
        recoveryBackup: restoreRes.recoveryBackup?.filename,
        restoredScanCount: scansRestored.length,
        integrityOk: restoreRes.postRestoreVerification.integrityOk,
      },
    });

    // Drill 8: Retention pruning preserves recovery backups
    for (let i = 0; i < 4; i++) {
      createValidatedBackup(dbPath, { backupDir, retentionCount: 10, prefix: `sentinel-backup-prune-${i}` });
    }
    const prunedCount = pruneOldBackups(backupDir, 2);
    const remaining = listBackups(backupDir);
    drills.push({
      id: 'DRILL-08',
      scenario: 'Retention pruning trims old standard backups while preserving recovery backups',
      passed: prunedCount >= 2 && remaining.some((b) => b.isRecoveryBackup),
      details: { prunedCount, remainingCount: remaining.length, recoveryPreserved: remaining.some((b) => b.isRecoveryBackup) },
    });

    await repo.close();

    // Drill 9: Legacy schema v001 -> v002 automatic migration after restore
    const v1Path = path.join(tmp, 'legacy-v001.sqlite');
    const raw = new DatabaseSync(v1Path);
    raw.exec(`
      CREATE TABLE workspace_sessions (workspace_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL);
      CREATE TABLE scans (scan_id TEXT PRIMARY KEY, owner_workspace_id TEXT NOT NULL, project_name TEXT NOT NULL, source_type TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, error_message TEXT, stages_json TEXT NOT NULL, project_json TEXT, coverage_json TEXT, engines_json TEXT, perspectives_json TEXT, severity_totals_json TEXT, verification_totals_json TEXT, code_quality_json TEXT, limitations_json TEXT, ai_available INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE scan_findings (scan_id TEXT NOT NULL, finding_id TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, verification_status TEXT NOT NULL, rule_id TEXT NOT NULL, file_path TEXT NOT NULL, line_number INTEGER NOT NULL, finding_json TEXT NOT NULL, PRIMARY KEY (scan_id, finding_id));
      CREATE TABLE scan_finding_perspectives (scan_id TEXT NOT NULL, finding_id TEXT NOT NULL, perspective_id TEXT NOT NULL, category_code TEXT NOT NULL, category_name TEXT NOT NULL, PRIMARY KEY (scan_id, finding_id, perspective_id, category_code));
    `);
    raw.close();
    const migratedRepo = new SqliteScanRepository(v1Path);
    const migStatus = await migratedRepo.isReady();
    const migIntegrity = checkDatabaseIntegrity(v1Path);
    await migratedRepo.close();
    drills.push({
      id: 'DRILL-09',
      scenario: 'Restored schema v001 database migrates cleanly to schema v002 with integrity intact',
      passed: migStatus.ok && migStatus.migrationVersion === '002' && migIntegrity.integrityOk,
      details: { migrationVersion: migStatus.migrationVersion, integrityOk: migIntegrity.integrityOk },
    });

    const report = {
      generatedAt: new Date().toISOString(),
      totalDrills: drills.length,
      passedDrills: drills.filter((d) => d.passed).length,
      allPassed: drills.every((d) => d.passed),
      drills,
    };
    fs.writeFileSync(path.join(RESULTS_DIR, 'backup-restore-test-results.json'), JSON.stringify(report, null, 2));
    return report;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function runScanRecoveryDrills() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p13-rec-'));
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  const scenarios: { id: string; scenario: string; passed: boolean; metrics: Record<string, unknown> }[] = [];

  try {
    // Scenario 1: Crash while scans are in queued, initializing, and running states while another scan is completed
    const repo1 = new SqliteScanRepository(dbPath);
    const wsId = await repo1.getOrCreateWorkspaceByTokenHash('rec-ws');
    const ids = {
      queued: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1',
      initializing: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2',
      running: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3',
      completed: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4',
    };
    for (const [label, id] of Object.entries(ids)) {
      await repo1.createScan({
        scanId: id,
        ownerWorkspaceId: wsId,
        projectName: `scan-${label}`,
        sourceType: 'sample',
        mode: 'fullstack',
        stages: [{ id: 'backend_analysis', label: 'Backend', status: 'running', detail: 'In progress' }],
        initialStatus: label === 'queued' ? 'queued' : 'running',
      });
    }
    await repo1.updateScanProgress(ids.initializing, [], 'initializing');
    await repo1.updateScanProgress(ids.running, [], 'running');

    const sampleIng = loadSampleProjectForScan(listSampleProjects()[0].id);
    const doneRes = await runScanPipeline(sampleIng, 'fullstack', {
      scanId: ids.completed,
      fastMode: true,
      osvOptions: { offlineMode: true },
    });
    await repo1.saveScanResult(ids.completed, doneRes);
    await repo1.close();

    // Reopen and measure restart recovery time
    const tRec0 = performance.now();
    const repo2 = new SqliteScanRepository(dbPath);
    const mgr2 = await createScanSessionManager(repo2, {
      fastMode: true,
      osvOptions: { offlineMode: true },
    });
    const recoveryMs = Math.round((performance.now() - tRec0) * 100) / 100;

    const stQueued = (await repo2.getScan(ids.queued))?.status;
    const stInit = (await repo2.getScan(ids.initializing))?.status;
    const stRun = (await repo2.getScan(ids.running))?.status;
    const stDone = (await repo2.getScan(ids.completed))?.status;
    const activeAfterRecovery = await repo2.countActiveScans();

    scenarios.push({
      id: 'REC-01',
      scenario: 'Simulated crash recovery across queued/initializing/running scans while preserving completed scan',
      passed:
        stQueued === 'interrupted' &&
        stInit === 'interrupted' &&
        stRun === 'interrupted' &&
        (stDone === 'completed' || stDone === 'partial') &&
        activeAfterRecovery === 0,
      metrics: { recoveryMs, stQueued, stInit, stRun, stDone, activeAfterRecovery },
    });

    // Scenario 2: Cancellation propagation & latency + zero lingering Python workers
    const pySample = listSampleProjects().find((s) => s.languageId === 'python') || listSampleProjects()[0];
    const pyIngest = loadSampleProjectForScan(pySample.id);
    const cancelScanId = await mgr2.startAsyncScanSession(pyIngest, 'fullstack', wsId, {
      fastMode: false,
      osvOptions: { offlineMode: true },
    });
    const tCancel0 = performance.now();
    const cancelRes = await mgr2.cancelScanSession(cancelScanId, 'User requested cancellation during drill.');
    const cancelLatencyMs = Math.round((performance.now() - tCancel0) * 100) / 100;
    const persistedCancel = await repo2.getScan(cancelScanId);
    const lingeringWorkers = getActivePythonWorkerCount();

    scenarios.push({
      id: 'REC-02',
      scenario: 'Active scan cancellation aborts pipeline, persists cancelled status, and leaves 0 lingering Python workers',
      passed: cancelRes.cancelled && persistedCancel?.status === 'cancelled' && lingeringWorkers === 0,
      metrics: { cancelLatencyMs, persistedStatus: persistedCancel?.status, lingeringWorkers },
    });

    // Scenario 3: Orphaned temp directory cleanup
    const orphan1 = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-native-drill-'));
    fs.writeFileSync(path.join(orphan1, 'temp.js'), 'console.log(1);');
    const cleaned = cleanupOrphanedSentinelTempDirs(0);
    scenarios.push({
      id: 'REC-03',
      scenario: 'Orphaned sentinel-native-* temporary directories are safely cleaned up',
      passed: cleaned.removed >= 1 && !fs.existsSync(orphan1),
      metrics: { removedCount: cleaned.removed, remainingExisted: fs.existsSync(orphan1) },
    });

    await mgr2.shutdown();

    const report = {
      generatedAt: new Date().toISOString(),
      totalScenarios: scenarios.length,
      passedScenarios: scenarios.filter((s) => s.passed).length,
      allPassed: scenarios.every((s) => s.passed),
      scenarios,
    };
    fs.writeFileSync(path.join(RESULTS_DIR, 'scan-recovery-report.json'), JSON.stringify(report, null, 2));
    return report;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function runPerformanceBenchmarks() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p13-bench-'));
  const dbPath = path.join(tmp, 'bench.sqlite');
  const repo = new SqliteScanRepository(dbPath);
  const wsId = await repo.getOrCreateWorkspaceByTokenHash('bench-ws');

  try {
    const samples = listSampleProjects();
    const jsSample =
      samples.find((s) => s.languageId === 'javascript_typescript' && s.projectType === 'vulnerable') ||
      samples.find((s) => s.languageId === 'javascript_typescript') ||
      samples[0];
    const pySample =
      samples.find((s) => s.languageId === 'python' && s.projectType === 'vulnerable') ||
      samples.find((s) => s.languageId === 'python') ||
      samples[samples.length - 1];

    const jsSampleIngestion = loadSampleProjectForScan(jsSample.id);
    const pySampleIngestion = loadSampleProjectForScan(pySample.id);
    const mixedIngestion = ingestFileBatch(
      [
        ...jsSampleIngestion.files.map((f) => ({ path: `node-service/${f.path}`, content: f.content })),
        ...pySampleIngestion.files.map((f) => ({ path: `python-service/${f.path}`, content: f.content })),
      ],
      'mixed-js-ts-python-benchmark',
      'folder',
    );

    // Construct real benchmark workloads
    const sentinelCodeFiles = readLocalCodebaseFiles(['src', 'server', 'shared']);
    const manyDepLockPackages: Record<string, { version: string; dev?: boolean }> = {};
    const directDeps: Record<string, string> = {};
    for (let i = 0; i < 250; i++) {
      const name = i === 0 ? 'lodash' : `bench-pkg-${i}`;
      const ver = i === 0 ? '4.17.15' : `1.${i % 20}.${i % 10}`;
      manyDepLockPackages[`node_modules/${name}`] = { version: ver };
      if (i < 40) directDeps[name] = ver;
    }
    const manyDepsIngestion = ingestFileBatch(
      [
        { path: 'package.json', content: JSON.stringify({ name: 'many-deps-bench', dependencies: directDeps }, null, 2) },
        { path: 'package-lock.json', content: JSON.stringify({ name: 'many-deps-bench', lockfileVersion: 3, packages: manyDepLockPackages }) },
        { path: 'src/index.ts', content: `import express from 'express';\nexport const app = express();\napp.get('/ok', (_req, res) => res.json({ ok: true }));\n` },
      ],
      'benchmark-many-dependencies',
      'folder',
    );

    const complexCrossFileIngestion = ingestFileBatch(
      [
        { path: 'src/routes/order.ts', content: `import express from 'express';\nimport { fetchOrder } from '../services/orderService';\nconst r = express.Router();\nr.get('/orders/:id', (req, res) => res.json(fetchOrder(req.params.id, req.query.sort as string)));\nexport default r;\n` },
        { path: 'src/services/orderService.ts', content: `import { runOrderQuery } from '../repos/orderRepo';\nexport function fetchOrder(id: string, sort: string) { return runOrderQuery(id, sort); }\n` },
        { path: 'src/repos/orderRepo.ts', content: `export function runOrderQuery(id: string, sort: string) { return db.query('SELECT * FROM orders WHERE id=' + id + ' ORDER BY ' + sort); }\n` },
        { path: 'py_service/routes.py', content: `from flask import Flask, request\nfrom .service import lookup_invoice\napp = Flask(__name__)\n@app.route('/invoice')\ndef get_inv():\n    return lookup_invoice(request.args.get('inv'))\n` },
        { path: 'py_service/service.py', content: `from .repo import query_invoice\ndef lookup_invoice(inv_id):\n    return query_invoice(inv_id)\n` },
        { path: 'py_service/repo.py', content: `import sqlite3\ndef query_invoice(inv_id):\n    conn = sqlite3.connect(':memory:')\n    return conn.cursor().execute(f"SELECT * FROM invoices WHERE id = {inv_id}").fetchall()\n` },
      ],
      'benchmark-complex-cross-file',
      'folder',
    );

    const workloads = [
      { category: 'small_single_language_js_ts', label: `Small JS/TS (${jsSample.name})`, ingestion: jsSampleIngestion },
      { category: 'medium_python', label: `Medium Python (${pySample.name})`, ingestion: pySampleIngestion },
      { category: 'mixed_js_ts_python', label: `Mixed JS/TS + Python (${jsSample.name} + ${pySample.name})`, ingestion: mixedIngestion },
      {
        category: 'large_real_codebase',
        label: `Large Real Codebase (Sentinel src+server+shared)`,
        ingestion: ingestFileBatch(sentinelCodeFiles, 'sentinel-self-codebase', 'folder'),
      },
      { category: 'many_dependencies_250_lockfile', label: 'Many Dependencies (250 resolved packages, offline)', ingestion: manyDepsIngestion },
      { category: 'complex_cross_file_polyglot', label: 'Complex Cross-File Taint Flows (TS + Python)', ingestion: complexCrossFileIngestion },
    ];

    const benchmarks: Record<string, unknown>[] = [];
    for (const w of workloads) {
      const fdBefore = countOpenFds();
      const cpuBefore = process.cpuUsage();
      const memBefore = process.memoryUsage();
      const t0 = performance.now();

      const scanId = crypto.randomUUID();
      await repo.createScan({
        scanId,
        ownerWorkspaceId: wsId,
        projectName: w.ingestion.projectName,
        sourceType: w.ingestion.sourceType,
        mode: 'fullstack',
        stages: [],
      });
      const result = await runScanPipeline(w.ingestion, 'fullstack', {
        scanId,
        fastMode: true,
        osvOptions: { offlineMode: true },
      });
      await repo.saveScanResult(scanId, result);

      const durationMs = Math.round((performance.now() - t0) * 100) / 100;
      const cpuDelta = process.cpuUsage(cpuBefore);
      const memAfter = process.memoryUsage();
      const fdAfter = countOpenFds();
      const dbSizeBytes = fs.existsSync(dbPath) ? fs.statSync(dbPath).size : 0;

      benchmarks.push({
        category: w.category,
        label: w.label,
        filesIngested: w.ingestion.files.length,
        uniqueFindings: result.findings.length,
        status: result.status,
        durationMs,
        cpuUserMs: Math.round((cpuDelta.user / 1000) * 100) / 100,
        cpuSystemMs: Math.round((cpuDelta.system / 1000) * 100) / 100,
        rssMbBefore: Math.round((memBefore.rss / (1024 * 1024)) * 10) / 10,
        rssMbAfter: Math.round((memAfter.rss / (1024 * 1024)) * 10) / 10,
        heapUsedMbAfter: Math.round((memAfter.heapUsed / (1024 * 1024)) * 10) / 10,
        openFdsBefore: fdBefore,
        openFdsAfter: fdAfter,
        activePythonWorkersAfter: getActivePythonWorkerCount(),
        sqliteDbSizeKb: Math.round((dbSizeBytes / 1024) * 10) / 10,
        stageTimingsMs: result.languageSelection?.timingsMs ?? null,
      });
    }

    const integrity = checkDatabaseIntegrity(dbPath);
    await repo.close();

    const report = {
      generatedAt: new Date().toISOString(),
      environment: {
        platform: process.platform,
        arch: process.arch,
        nodeVersion: process.version,
        cpuCount: os.cpus().length,
        totalMemoryGb: Math.round((os.totalmem() / (1024 ** 3)) * 10) / 10,
      },
      databaseAfterAllBenchmarks: {
        sizeKb: Math.round((integrity.sizeBytes / 1024) * 10) / 10,
        walSizeKb: Math.round((integrity.walSizeBytes / 1024) * 10) / 10,
        integrityOk: integrity.integrityOk,
        foreignKeyIssues: integrity.foreignKeyIssues,
        counts: integrity.counts,
      },
      benchmarks,
    };

    fs.writeFileSync(path.join(RESULTS_DIR, 'performance-benchmarks.json'), JSON.stringify(report, null, 2));
    return report;
  } finally {
    await repo.close().catch(() => {});
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

async function main() {
  console.log('[phase13] 1/4 Running live compiled production startup verification...');
  const startup = await runStartupVerification();
  console.log(`[phase13] Startup verification: allExecutedChecksPassed=${startup.allExecutedChecksPassed}`);

  console.log('[phase13] 2/4 Running SQLite backup & restore drills...');
  const backup = await runBackupRestoreDrills();
  console.log(`[phase13] Backup/restore drills: ${backup.passedDrills}/${backup.totalDrills} passed`);

  console.log('[phase13] 3/4 Running crash & cancellation recovery drills...');
  const recovery = await runScanRecoveryDrills();
  console.log(`[phase13] Recovery drills: ${recovery.passedScenarios}/${recovery.totalScenarios} passed`);

  console.log('[phase13] 4/4 Running 6-category local performance & resource benchmarks...');
  const bench = await runPerformanceBenchmarks();
  console.log(`[phase13] Completed ${bench.benchmarks.length} benchmark workloads.`);
}

main().catch((err) => {
  console.error('[phase13] Verification runner failed:', err);
  process.exit(1);
});
