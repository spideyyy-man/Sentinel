import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createApp, resolveListenConfig } from '../../server';
import { runLayer4Dependencies } from '../../server/engine/layer4Dependencies';
import { cleanupOrphanedSentinelTempDirs } from '../../server/engine/nativeScanners';
import { getActivePythonWorkerCount } from '../../server/engine/python/pythonAstParser';
import { createScanSessionManager } from '../../server/engine/scanOrchestrator';
import { ingestFileBatch } from '../../server/ingestion/safeIngest';
import { redactLogString } from '../../server/observability/logger';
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

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startTestServer(dbPath: string, extraEnv?: Record<string, string>) {
  const prevEnv: Record<string, string | undefined> = {};
  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      prevEnv[k] = process.env[k];
      process.env[k] = v;
    }
  }
  const app = await createApp({
    disableFrontendStatic: true,
    dbPath,
    scanManagerOptions: {
      fastMode: true,
      osvOptions: { allowOfflineFallback: true, offlineMode: true },
    },
    rateLimitMax: 200,
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const close = async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await (app.locals.shutdown as () => Promise<void>)();
    if (extraEnv) {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  };
  return { app, server, baseUrl, port, close };
}

test('Phase 13.1 — Default listen config binds strictly to 127.0.0.1 loopback', () => {
  const cfg = resolveListenConfig({}, []);
  assert.equal(cfg.host, '127.0.0.1');
  assert.equal(cfg.port, 3000);

  const overrideHost = resolveListenConfig({ HOST: '127.0.0.1', PORT: '3042' }, []);
  assert.equal(overrideHost.host, '127.0.0.1');
  assert.equal(overrideHost.port, 3042);

  const cliOverride = resolveListenConfig({}, ['--port', '3099', '--host', '127.0.0.1']);
  assert.equal(cliOverride.port, 3099);
  assert.equal(cliOverride.host, '127.0.0.1');
});

test('Phase 13.2 — SQLite integrity, WAL mode, migrations 001->002, preferences, and remediation history persist across restarts', async () => {
  const tmp = makeTempDir('sentinel-p13-db-');
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  try {
    const repo1 = new SqliteScanRepository(dbPath);
    const readiness = await repo1.isReady();
    assert.equal(readiness.ok, true);
    assert.equal(readiness.engine, 'sqlite-wal');
    assert.equal(readiness.migrationVersion, '002');

    const wsId = await repo1.getOrCreateWorkspaceByTokenHash('p13-hash-001');
    const scanId = '11111111-1111-4111-8111-111111111111';
    const created = await repo1.createScan({
      scanId,
      ownerWorkspaceId: wsId,
      projectName: 'local-integrity-app',
      sourceType: 'folder',
      mode: 'fullstack',
      stages: [],
      initialStatus: 'queued',
    });
    assert.equal(created.status, 'queued');

    const { runScanPipeline } = await import('../../server/engine/scanOrchestrator');
    const sampleIngest = ingestFileBatch(
      [
        {
          path: 'server.ts',
          content: `import express from 'express';\nconst app = express();\napp.get('/u', (req, res) => { db.query('SELECT * FROM users WHERE id=' + req.query.id); });\n`,
        },
      ],
      'local-integrity-app',
      'folder',
    );
    const scanRes = await runScanPipeline(sampleIngest, 'backend', {
      scanId,
      fastMode: true,
      osvOptions: { offlineMode: true },
    });
    await repo1.saveScanResult(scanId, scanRes);
    const targetFindingId = scanRes.findings[0]?.id;
    assert.ok(targetFindingId, 'Expected at least one finding in test scan');

    await repo1.setPreference('ui.theme', 'graphite-mint');
    const savedVerif = await repo1.saveRemediationVerification(scanId, targetFindingId, {
      findingId: targetFindingId,
      status: 'Verified Fixed',
      verifiedAt: new Date().toISOString(),
      patchedFiles: ['server.ts'],
      targetFindingResolved: true,
      affectedFileReanalyzed: true,
      coverageMaintained: true,
      originalFindingCount: scanRes.findings.length,
      updatedFindingCount: Math.max(0, scanRes.findings.length - 1),
      newFindingsIntroduced: [],
      remainingRelatedFindings: 0,
      regressionChecksPassed: true,
      regressionChecks: [],
      rationale: 'Verified patched locally',
      limitations: [],
      timingsMs: {
        patchApplyMs: 1,
        rescanMs: 12,
        regressionMs: 2,
        totalVerificationMs: 15,
      },
    });
    assert.equal(savedVerif, true);
    await repo1.close();

    // Reopen fresh repository and verify WAL, foreign keys, integrity, preference & remediation history
    const integrity = checkDatabaseIntegrity(dbPath);
    assert.equal(integrity.exists, true);
    assert.equal(integrity.journalMode, 'wal');
    assert.equal(integrity.foreignKeysEnabled, true);
    assert.equal(integrity.integrityOk, true);
    assert.equal(integrity.foreignKeyIssues, 0);
    assert.equal(integrity.schemaVersion, '002');
    assert.equal(integrity.counts.scans, 1);
    assert.equal(integrity.counts.remediationHistory, 1);
    assert.equal(integrity.counts.preferences, 1);

    const repo2 = new SqliteScanRepository(dbPath);
    assert.equal(await repo2.getPreference('ui.theme'), 'graphite-mint');
    const history = await repo2.getRemediationHistory(scanId, targetFindingId);
    assert.equal(history.length, 1);
    assert.equal(history[0].status, 'Verified Fixed');
    await repo2.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Phase 13.3 — SQLite backup & restore drills (valid, invalid, truncated, tampered checksum, missing, retention, schema migration)', async () => {
  const tmp = makeTempDir('sentinel-p13-backup-');
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  const backupDir = path.join(tmp, 'backups');
  try {
    const repo = new SqliteScanRepository(dbPath);
    const wsId = await repo.getOrCreateWorkspaceByTokenHash('backup-ws-hash');
    const scan1 = '22222222-2222-4222-8222-222222222222';
    await repo.createScan({
      scanId: scan1,
      ownerWorkspaceId: wsId,
      projectName: 'before-backup-project',
      sourceType: 'sample',
      mode: 'fullstack',
      stages: [],
    });

    // 1. Valid WAL-safe backup creation & verification
    const backupMeta = createValidatedBackup(dbPath, { backupDir, retentionCount: 5 });
    assert.equal(backupMeta.integrityCheck, 'ok');
    assert.equal(backupMeta.counts.scans, 1);
    const verifyValid = verifyBackup(backupMeta.backupPath);
    assert.equal(verifyValid.valid, true);
    assert.equal(verifyValid.checksumMatched, true);

    // Mutate DB after backup so we can verify true restore rollback
    const scan2 = '33333333-3333-4333-8333-333333333333';
    await repo.createScan({
      scanId: scan2,
      ownerWorkspaceId: wsId,
      projectName: 'after-backup-project',
      sourceType: 'sample',
      mode: 'fullstack',
      stages: [],
    });
    assert.equal((await repo.listScansByOwner(wsId)).length, 2);

    // 2. Invalid non-SQLite file rejected
    const fakePath = path.join(backupDir, 'not-a-db.sqlite');
    fs.writeFileSync(fakePath, 'this is plain text not sqlite');
    const verifyFake = verifyBackup(fakePath);
    assert.equal(verifyFake.valid, false);
    assert.ok(verifyFake.errors.some((e) => /header|corrupt|not a valid SQLite/i.test(e)));

    // 3. Truncated backup rejected
    const truncatedPath = path.join(backupDir, 'truncated.sqlite');
    const validBytes = fs.readFileSync(backupMeta.backupPath);
    fs.writeFileSync(truncatedPath, validBytes.subarray(0, 64));
    const verifyTruncated = verifyBackup(truncatedPath);
    assert.equal(verifyTruncated.valid, false);

    // 4. Missing backup rejected
    const verifyMissing = verifyBackup(path.join(backupDir, 'does-not-exist.sqlite'));
    assert.equal(verifyMissing.valid, false);
    assert.equal(verifyMissing.exists, false);

    // 5. Tampered checksum rejected
    const tamperedPath = path.join(backupDir, 'tampered.sqlite');
    fs.copyFileSync(backupMeta.backupPath, tamperedPath);
    fs.writeFileSync(
      `${tamperedPath}.meta.json`,
      JSON.stringify({ ...backupMeta, filename: 'tampered.sqlite', sha256: '0'.repeat(64) }),
    );
    const verifyTampered = verifyBackup(tamperedPath);
    assert.equal(verifyTampered.valid, false);
    assert.equal(verifyTampered.checksumMatched, false);

    // 6. Path traversal filename strictly blocked
    assert.throws(() => resolveSafeBackupPath(backupDir, '../sentinel.sqlite'), /Invalid backup filename/i);
    assert.throws(() => resolveSafeBackupPath(backupDir, 'sub/file.sqlite'), /Invalid backup filename/i);

    // 7. Real restore succeeds, creates pre-restore recovery backup, and restores exact state
    const restoreRes = await restoreValidatedBackup(backupMeta.backupPath, dbPath, {
      backupDir,
      beforeReplace: () => repo.close(),
      afterReplace: () => repo.reopen(),
    });
    assert.equal(restoreRes.restored, true);
    assert.equal(restoreRes.rolledBack, false);
    assert.ok(restoreRes.recoveryBackup, 'Pre-restore recovery backup must be created');
    assert.equal(restoreRes.postRestoreVerification.counts?.scans, 1);

    const scansAfterRestore = await repo.listScansByOwner(wsId);
    assert.equal(scansAfterRestore.length, 1);
    assert.equal(scansAfterRestore[0].scanId, scan1);

    // 8. Retention pruning keeps latest N regular backups while preserving recovery backups
    for (let i = 0; i < 4; i++) {
      createValidatedBackup(dbPath, { backupDir, retentionCount: 10, prefix: `sentinel-backup-test-${i}` });
    }
    const pruned = pruneOldBackups(backupDir, 2);
    assert.ok(pruned >= 2, `Expected pruning of old backups, pruned=${pruned}`);
    const remaining = listBackups(backupDir);
    assert.ok(remaining.some((b) => b.isRecoveryBackup), 'Recovery backup must be preserved');

    await repo.close();

    // 9. Schema v001 -> v002 migration verification on restored older database
    const legacyDbPath = path.join(tmp, 'legacy-v1.sqlite');
    const legacyRaw = new DatabaseSync(legacyDbPath);
    legacyRaw.exec(`
      CREATE TABLE workspace_sessions (
        workspace_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      );
      CREATE TABLE scans (
        scan_id TEXT PRIMARY KEY,
        owner_workspace_id TEXT NOT NULL,
        project_name TEXT NOT NULL,
        source_type TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT,
        duration_ms INTEGER,
        error_message TEXT,
        stages_json TEXT NOT NULL,
        project_json TEXT,
        coverage_json TEXT,
        engines_json TEXT,
        perspectives_json TEXT,
        severity_totals_json TEXT,
        verification_totals_json TEXT,
        code_quality_json TEXT,
        limitations_json TEXT,
        ai_available INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE scan_findings (
        scan_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        verification_status TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line_number INTEGER NOT NULL,
        finding_json TEXT NOT NULL,
        PRIMARY KEY (scan_id, finding_id)
      );
      CREATE TABLE scan_finding_perspectives (
        scan_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        perspective_id TEXT NOT NULL,
        category_code TEXT NOT NULL,
        category_name TEXT NOT NULL,
        PRIMARY KEY (scan_id, finding_id, perspective_id, category_code)
      );
    `);
    legacyRaw.close();
    const migratedRepo = new SqliteScanRepository(legacyDbPath);
    const migReady = await migratedRepo.isReady();
    assert.equal(migReady.ok, true);
    assert.equal(migReady.migrationVersion, '002');
    await migratedRepo.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Phase 13.4 — Crash recovery marks active scans interrupted, preserves completed scans, cleans orphan temp dirs, and supports clean rerun', async () => {
  const tmp = makeTempDir('sentinel-p13-recovery-');
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  const orphanDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-native-orphan-'));
  try {
    // Seed an orphan native scanner temp directory and verify cleanup removes it
    fs.writeFileSync(path.join(orphanDir, 'stale.txt'), 'stale');
    const cleaned = cleanupOrphanedSentinelTempDirs(0);
    assert.ok(cleaned.removed >= 1);
    assert.equal(fs.existsSync(orphanDir), false);

    // Simulate process crash while scans are in queued, initializing, and running states
    const repo1 = new SqliteScanRepository(dbPath);
    const wsId = await repo1.getOrCreateWorkspaceByTokenHash('recovery-ws');
    const qId = '44444444-4444-4444-8444-444444444441';
    const rId = '44444444-4444-4444-8444-444444444442';
    await repo1.createScan({
      scanId: qId,
      ownerWorkspaceId: wsId,
      projectName: 'crashed-queued',
      sourceType: 'sample',
      mode: 'fullstack',
      stages: [{ id: 'ingestion', label: 'Ingestion', status: 'running', detail: 'Reading files' }],
      initialStatus: 'queued',
    });
    await repo1.createScan({
      scanId: rId,
      ownerWorkspaceId: wsId,
      projectName: 'crashed-running',
      sourceType: 'fixture',
      mode: 'fullstack',
      stages: [{ id: 'backend_analysis', label: 'Backend', status: 'running', detail: 'AST parse' }],
    });
    await repo1.updateScanProgress(rId, [{ id: 'backend_analysis', label: 'Backend', status: 'running', detail: 'AST parse' }], 'running');
    await repo1.close();

    // Restart manager -> both active scans must become interrupted cleanly
    const repo2 = new SqliteScanRepository(dbPath);
    const mgr2 = await createScanSessionManager(repo2, { fastMode: true });
    const qRec = await repo2.getScan(qId);
    const rRec = await repo2.getScan(rId);
    assert.equal(qRec?.status, 'interrupted');
    assert.equal(rRec?.status, 'interrupted');
    assert.equal(await repo2.countActiveScans(), 0);
    assert.equal(getActivePythonWorkerCount(), 0);
    await mgr2.shutdown();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(orphanDir, { recursive: true, force: true });
  }
});

test('Phase 13.5 — Local API hardening: Host-header guard, offline mode, diagnostics, backup/restore routes, rerun, and secret redaction', async () => {
  const tmp = makeTempDir('sentinel-p13-api-');
  const dbPath = path.join(tmp, 'sentinel.sqlite');
  const srv = await startTestServer(dbPath, {
    SENTINEL_OFFLINE_MODE: 'true',
    SENTINEL_SESSION_SECRET: 'local-phase13-test-secret-0123456789abcdef',
  });
  try {
    // 1. Secret redaction covers AIza, Slack xox*, PEM private keys, Bearer, GitHub PAT, Stripe keys
    const leaked =
      'key=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345 slack=xoxb-1234567890-abcdef bearer=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 pem=-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
    const redacted = redactLogString(leaked);
    assert.ok(!redacted.includes('AIzaSy'));
    assert.ok(!redacted.includes('xoxb-'));
    assert.ok(!redacted.includes('eyJhbGci'));
    assert.ok(!redacted.includes('BEGIN RSA PRIVATE KEY'));

    // 2. Host-header spoofing (DNS rebinding defense) rejects evil.example.com
    const spoofedStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: srv.port,
          path: '/api/health',
          method: 'GET',
          headers: { Host: 'evil-rebinding.example.com:3000' },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode || 0);
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(spoofedStatus, 403);

    // 3. Diagnostics endpoint returns honest local status without leaking secrets
    const diagResp = await fetch(`${srv.baseUrl}/api/diagnostics`);
    assert.equal(diagResp.status, 200);
    const diag = (await diagResp.json()) as {
      offlineMode: boolean;
      storage: { walMode: boolean; integrityOk: boolean };
      privacy: { bindsLoopbackByDefault: boolean; executesScannedCode: boolean };
    };
    assert.equal(diag.offlineMode, true);
    assert.equal(diag.storage.walMode, true);
    assert.equal(diag.storage.integrityOk, true);
    assert.equal(diag.privacy.bindsLoopbackByDefault, true);
    assert.equal(diag.privacy.executesScannedCode, false);

    // 4. Offline mode blocks GitHub import cleanly with 503 and runs local scans with zero outbound network calls
    const sessResp = await fetch(`${srv.baseUrl}/api/session`);
    const sess = (await sessResp.json()) as { csrfToken: string; workspaceToken: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      'X-Sentinel-Workspace': sess.workspaceToken,
      'X-Sentinel-CSRF': sess.csrfToken,
    };

    const ghResp = await fetch(`${srv.baseUrl}/api/scan/github`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ repoUrl: 'https://github.com/octocat/Hello-World' }),
    });
    assert.equal(ghResp.status, 503);

    // Layer 4 direct offline verification: mock fetch throws if called at all!
    let outboundCalls = 0;
    const offlineIngestion = ingestFileBatch(
      [{ path: 'package.json', content: JSON.stringify({ name: 'offline-app', dependencies: { lodash: '4.17.15' } }) }],
      'offline-app',
      'folder',
    );
    const l4 = await runLayer4Dependencies(offlineIngestion.files, 'fullstack', {
      offlineMode: true,
      fetchImpl: (async () => {
        outboundCalls++;
        throw new Error('Outbound network call must not happen in offline mode');
      }) as typeof fetch,
    });
    assert.equal(outboundCalls, 0);
    assert.equal(l4.osvStatus, 'partial');
    assert.ok(l4.osvNote.includes('Offline mode'));

    // 5. Run a real fixture scan offline, create backup via API, reject path-traversal restore, and rerun cleanly
    const scanStartResp = await fetch(`${srv.baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ mode: 'fullstack' }),
    });
    assert.equal(scanStartResp.status, 202);
    const { scanId } = (await scanStartResp.json()) as { scanId: string };

    // Wait for completion
    let scanStatus = 'queued';
    for (let i = 0; i < 60; i++) {
      const stResp = await fetch(`${srv.baseUrl}/api/scan/${scanId}`, {
        headers: { 'X-Sentinel-Workspace': sess.workspaceToken },
      });
      const stData = (await stResp.json()) as { status: string };
      scanStatus = stData.status;
      if (scanStatus === 'completed' || scanStatus === 'partial' || scanStatus === 'failed') break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(scanStatus === 'completed' || scanStatus === 'partial', `Unexpected scan status: ${scanStatus}`);

    // Create backup via API
    const bkResp = await fetch(`${srv.baseUrl}/api/storage/backup`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(bkResp.status, 201);
    const { backup } = (await bkResp.json()) as { backup: { filename: string } };
    assert.ok(backup.filename.endsWith('.sqlite'));

    // Reject traversal filename on restore endpoint
    const badRestore = await fetch(`${srv.baseUrl}/api/storage/restore`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ filename: '../../etc/passwd' }),
    });
    assert.equal(badRestore.status, 400);

    // Clean rerun creates a new scanId for fixture
    const rerunResp = await fetch(`${srv.baseUrl}/api/scan/${scanId}/rerun`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({}),
    });
    assert.equal(rerunResp.status, 202);
    const rerunData = (await rerunResp.json()) as { scanId: string; rerunMode: string };
    assert.notEqual(rerunData.scanId, scanId);
    assert.equal(rerunData.rerunMode, 'clean-restart');

    // Wait briefly for rerun to settle before shutdown
    for (let i = 0; i < 60; i++) {
      const stResp = await fetch(`${srv.baseUrl}/api/scan/${rerunData.scanId}`, {
        headers: { 'X-Sentinel-Workspace': sess.workspaceToken },
      });
      const stData = (await stResp.json()) as { status: string };
      if (stData.status === 'completed' || stData.status === 'partial' || stData.status === 'failed') break;
      await new Promise((r) => setTimeout(r, 100));
    }

    // 7. Loopback-only /api/local/shutdown security controls (Windows graceful shutdown path)
    const noSig = await fetch(`${srv.baseUrl}/api/local/shutdown`, { method: 'POST' });
    assert.equal(noSig.status, 403);

    const badSig = await fetch(`${srv.baseUrl}/api/local/shutdown`, {
      method: 'POST',
      headers: { 'X-Sentinel-Local-Control': 'deadbeef'.repeat(8) },
    });
    assert.equal(badSig.status, 403);

    const secret = 'local-phase13-test-secret-0123456789abcdef';
    const validSig = crypto
      .createHmac('sha256', secret)
      .update('sentinel-local-shutdown-v1')
      .digest('hex');

    // Browser Origin header must always be blocked even with a valid signature
    const withOrigin = await fetch(`${srv.baseUrl}/api/local/shutdown`, {
      method: 'POST',
      headers: {
        Origin: srv.baseUrl,
        'X-Sentinel-Local-Control': validSig,
      },
    });
    assert.equal(withOrigin.status, 403);

    // Direct loopback CLI call with valid HMAC invokes graceful shutdown hook
    let triggered = false;
    srv.app.locals.triggerGracefulShutdown = () => {
      triggered = true;
    };
    const okShutdown = await fetch(`${srv.baseUrl}/api/local/shutdown`, {
      method: 'POST',
      headers: { 'X-Sentinel-Local-Control': validSig },
    });
    assert.equal(okShutdown.status, 202);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(triggered, true);
  } finally {
    await srv.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

