import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import http from 'http';
import type { AddressInfo } from 'net';
import os from 'os';
import path from 'path';
import { createApp, type CreateAppOptions } from '../../server';
import { validateRuntimeConfig } from '../config/runtimeConfig';
import {
  getVulnerableFixtureFiles,
  VULNERABLE_FIXTURE_PROJECT_NAME,
} from '../fixtures/vulnerableAppFixture';
import { ingestFileBatch } from '../ingestion/safeIngest';
import { redactLogString, sanitizeLogFields } from '../observability/logger';
import { migrateSqliteToPostgres } from '../storage/migrateSqliteToPostgres';
import {
  PostgresScanRepository,
  type PgPoolClientLike,
  type PgPoolLike,
} from '../storage/postgresScanRepository';
import {
  backupSqliteDatabase,
  SqliteScanRepository,
} from '../storage/scanRepository';
import { runOptionalNativeScanners } from './nativeScanners';
import { runScanPipeline } from './scanOrchestrator';
import type { ScanResult } from '../../shared/types';

process.env.SENTINEL_LOG_SILENT = '1';

function extractSessionCookie(resp: Response): string {
  const raw = resp.headers.get('set-cookie') || '';
  const match = raw.match(/sentinel_ws=[^;]+/);
  return match ? match[0] : '';
}

async function startTestServer(options?: CreateAppOptions) {
  const app = await createApp({
    disableFrontendStatic: true,
    dbPath: options?.env ? undefined : options?.dbPath ?? ':memory:',
    ...options,
    scanManagerOptions: {
      fastMode: true,
      osvOptions: {
        fetchImpl: async () =>
          new Response(JSON.stringify({ results: [] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      },
      ...(options?.scanManagerOptions || {}),
    },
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

/**
 * Lightweight in-memory SQL-contract fake of pg.Pool that exercises real SQL queries,
 * transactions, schema_migrations, idempotent upserts, interrupted-scan recovery,
 * and shared rate_limit_buckets without provisioning paid cloud databases.
 */
function createInMemoryFakePgPool(): PgPoolLike & {
  closed: boolean;
  appliedMigrations: Set<string>;
} {
  const migrations = new Map<string, { version: string; name: string; checksum: string }>();
  const workspaces = new Map<string, { token_hash: string; workspace_id: string; created_at: string; last_seen_at: string }>();
  const scans = new Map<string, Record<string, unknown>>();
  const findings = new Map<string, Record<string, unknown>>(); // key: `${scanId}::${findingId}`
  const perspectives = new Set<string>(); // `${scanId}::${findingId}::${persp}::${code}`
  const rateBuckets = new Map<string, { window_start_ms: number; request_count: number; updated_at: string }>();

  let closed = false;

  const query = async <T extends Record<string, unknown> = Record<string, unknown>>(
    rawSql: string,
    values: unknown[] = [],
  ): Promise<{ rows: T[]; rowCount: number | null }> => {
    if (closed) throw new Error('Pool is closed');
    const sql = rawSql.replace(/\s+/g, ' ').trim();

    if (/^(BEGIN|COMMIT|ROLLBACK)$/i.test(sql)) {
      return { rows: [], rowCount: 0 };
    }
    if (/^CREATE TABLE IF NOT EXISTS/i.test(sql)) {
      return { rows: [], rowCount: 0 };
    }
    if (/^SELECT 1 AS ok$/i.test(sql)) {
      return { rows: [{ ok: 1 } as unknown as T], rowCount: 1 };
    }
    if (/^SELECT version, checksum FROM schema_migrations/i.test(sql) || /^SELECT version FROM schema_migrations/i.test(sql)) {
      const rows = Array.from(migrations.values()).sort((a, b) => a.version.localeCompare(b.version));
      return { rows: rows as unknown as T[], rowCount: rows.length };
    }
    if (/^INSERT INTO schema_migrations/i.test(sql)) {
      const [version, name, checksum] = values as [string, string, string];
      if (!migrations.has(version)) {
        migrations.set(version, { version, name, checksum });
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
    if (/^SELECT workspace_id FROM workspace_sessions WHERE token_hash = \$1/i.test(sql)) {
      const ws = workspaces.get(String(values[0]));
      return { rows: ws ? ([{ workspace_id: ws.workspace_id }] as unknown as T[]) : [], rowCount: ws ? 1 : 0 };
    }
    if (/^UPDATE workspace_sessions SET last_seen_at = \$1 WHERE token_hash = \$2/i.test(sql)) {
      const ws = workspaces.get(String(values[1]));
      if (ws) ws.last_seen_at = String(values[0]);
      return { rows: [], rowCount: ws ? 1 : 0 };
    }
    if (/^INSERT INTO workspace_sessions/i.test(sql)) {
      const [token_hash, workspace_id, created_at, last_seen_at] = values as [string, string, string, string];
      const existing = workspaces.get(token_hash);
      if (existing) {
        existing.last_seen_at = last_seen_at;
        return { rows: [{ workspace_id: existing.workspace_id } as unknown as T], rowCount: 0 };
      }
      workspaces.set(token_hash, { token_hash, workspace_id, created_at, last_seen_at });
      return { rows: [{ workspace_id } as unknown as T], rowCount: 1 };
    }
    if (/^INSERT INTO scans \(/i.test(sql)) {
      const scanId = String(values[0]);
      if (scans.has(scanId)) {
        return { rows: [], rowCount: 0 };
      }
      if (values.length === 9) {
        scans.set(scanId, {
          scan_id: scanId,
          owner_workspace_id: values[1],
          project_name: values[2],
          source_type: values[3],
          mode: values[4],
          status: values[5],
          created_at: values[6],
          updated_at: values[7],
          completed_at: null,
          duration_ms: null,
          error_message: null,
          stages_json: values[8],
          project_json: null,
          coverage_json: null,
          engines_json: null,
          perspectives_json: null,
          severity_totals_json: null,
          verification_totals_json: null,
          code_quality_json: null,
          limitations_json: null,
          ai_available: false,
          report_meta_json: null,
        });
      } else {
        scans.set(scanId, {
          scan_id: values[0],
          owner_workspace_id: values[1],
          project_name: values[2],
          source_type: values[3],
          mode: values[4],
          status: values[5],
          created_at: values[6],
          updated_at: values[7],
          completed_at: values[8],
          duration_ms: values[9],
          error_message: values[10],
          stages_json: values[11],
          project_json: values[12],
          coverage_json: values[13],
          engines_json: values[14],
          perspectives_json: values[15],
          severity_totals_json: values[16],
          verification_totals_json: values[17],
          code_quality_json: values[18],
          limitations_json: values[19],
          ai_available: values[20],
          report_meta_json: values[21],
        });
      }
      return { rows: [], rowCount: 1 };
    }
    if (/^UPDATE scans SET project_name = \$1/i.test(sql)) {
      const scanId = String(values[18]);
      const row = scans.get(scanId);
      if (row) {
        row.project_name = values[0];
        row.mode = values[1];
        row.status = values[2];
        row.updated_at = values[3];
        row.completed_at = values[4];
        row.duration_ms = values[5];
        row.error_message = values[6];
        row.stages_json = values[7];
        row.project_json = values[8];
        row.coverage_json = values[9];
        row.engines_json = values[10];
        row.perspectives_json = values[11];
        row.severity_totals_json = values[12];
        row.verification_totals_json = values[13];
        row.code_quality_json = values[14];
        row.limitations_json = values[15];
        row.ai_available = values[16];
        row.report_meta_json = values[17];
      }
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (/^UPDATE scans SET status = 'interrupted'/i.test(sql)) {
      const row = scans.get(String(values[3]));
      if (row) {
        row.status = 'interrupted';
        row.error_message = values[0];
        row.stages_json = values[1];
        row.updated_at = values[2];
      }
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (/^UPDATE scans SET updated_at = \$1 WHERE scan_id = \$2/i.test(sql)) {
      const row = scans.get(String(values[1]));
      if (row) row.updated_at = values[0];
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (sql === "SELECT scan_id, stages_json FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling') ORDER BY scan_id FOR UPDATE") {
      const running = Array.from(scans.values())
        .filter((s) => ['queued', 'initializing', 'running', 'cancelling'].includes(String(s.status)))
        .map((s) => ({ scan_id: s.scan_id, stages_json: s.stages_json }));
      return { rows: running as unknown as T[], rowCount: running.length };
    }
    if (/^SELECT \* FROM scans WHERE scan_id = \$1/i.test(sql)) {
      const row = scans.get(String(values[0]));
      return { rows: row ? ([{ ...row }] as unknown as T[]) : [], rowCount: row ? 1 : 0 };
    }
    if (/^DELETE FROM scan_finding_perspectives WHERE scan_id = \$1/i.test(sql)) {
      const prefix = `${values[0]}::`;
      for (const k of Array.from(perspectives)) {
        if (k.startsWith(prefix)) perspectives.delete(k);
      }
      return { rows: [], rowCount: 0 };
    }
    if (/^DELETE FROM scan_findings WHERE scan_id = \$1/i.test(sql)) {
      const prefix = `${values[0]}::`;
      for (const k of Array.from(findings.keys())) {
        if (k.startsWith(prefix)) findings.delete(k);
      }
      return { rows: [], rowCount: 0 };
    }
    if (/^INSERT INTO scan_findings/i.test(sql)) {
      const key = `${values[0]}::${values[1]}`;
      const existed = findings.has(key);
      if (existed && /DO NOTHING/i.test(sql)) {
        return { rows: [], rowCount: 0 };
      }
      findings.set(key, {
        scan_id: values[0],
        finding_id: values[1],
        fingerprint: values[2],
        severity: values[3],
        confidence: values[4],
        verification_status: values[5],
        primary_file: values[6],
        primary_line: values[7],
        sort_order: values[8],
        finding_json: values[9],
      });
      return { rows: [], rowCount: 1 };
    }
    if (/^INSERT INTO scan_finding_perspectives/i.test(sql)) {
      const key = `${values[0]}::${values[1]}::${values[2]}::${values[3]}`;
      if (perspectives.has(key)) return { rows: [], rowCount: 0 };
      perspectives.add(key);
      return { rows: [], rowCount: 1 };
    }
    if (/^SELECT f\.finding_json FROM scan_findings f/i.test(sql)) {
      const scanId = String(values.find((v) => scans.has(String(v))) ?? values[0]);
      const matching = Array.from(findings.values())
        .filter((f) => f.scan_id === scanId)
        .sort((a, b) => Number(a.sort_order) - Number(b.sort_order))
        .map((f) => ({ finding_json: f.finding_json }));
      return { rows: matching as unknown as T[], rowCount: matching.length };
    }
    if (/^SELECT finding_json FROM scan_findings WHERE scan_id = \$1 AND finding_id = \$2/i.test(sql)) {
      const f = findings.get(`${values[0]}::${values[1]}`);
      return { rows: f ? ([{ finding_json: f.finding_json }] as unknown as T[]) : [], rowCount: f ? 1 : 0 };
    }
    if (/^UPDATE scan_findings SET finding_json = \$1 WHERE scan_id = \$2 AND finding_id = \$3/i.test(sql)) {
      const f = findings.get(`${values[1]}::${values[2]}`);
      if (f) f.finding_json = values[0];
      return { rows: [], rowCount: f ? 1 : 0 };
    }
    if (sql.startsWith("SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('queued', 'initializing', 'running', 'cancelling')")) {
      const owner = values[0] ? String(values[0]) : undefined;
      const cnt = Array.from(scans.values()).filter(
        (s) => ['queued', 'initializing', 'running', 'cancelling'].includes(String(s.status)) && (!owner || s.owner_workspace_id === owner),
      ).length;
      return { rows: [{ cnt } as unknown as T], rowCount: 1 };
    }
    if (/^DELETE FROM scans WHERE scan_id = \$1/i.test(sql)) {
      const existed = scans.delete(String(values[0]));
      return { rows: [], rowCount: existed ? 1 : 0 };
    }
    if (/^INSERT INTO rate_limit_buckets/i.test(sql)) {
      const [key, nowMs, windowMs] = values as [string, number, number];
      const existing = rateBuckets.get(key);
      if (!existing || nowMs - existing.window_start_ms >= windowMs) {
        rateBuckets.set(key, { window_start_ms: nowMs, request_count: 1, updated_at: new Date().toISOString() });
        return { rows: [{ window_start_ms: nowMs, request_count: 1 } as unknown as T], rowCount: 1 };
      }
      existing.request_count += 1;
      return {
        rows: [{ window_start_ms: existing.window_start_ms, request_count: existing.request_count } as unknown as T],
        rowCount: 1,
      };
    }

    return { rows: [], rowCount: 0 };
  };

  const pool: PgPoolLike & { closed: boolean; appliedMigrations: Set<string> } = {
    get closed() {
      return closed;
    },
    get appliedMigrations() {
      return new Set(migrations.keys());
    },
    query,
    connect: async (): Promise<PgPoolClientLike> => ({
      query,
      release: () => {},
    }),
    end: async () => {
      closed = true;
    },
  };
  return pool;
}

// ============================================================================
// 1. PART 2 & 3 — PRODUCTION CONFIG FAIL-CLOSED VALIDATION (NO SILENT FALLBACK)
// ============================================================================

test('Part 2 & 3: Production config fails closed without SENTINEL_SESSION_SECRET or PostgreSQL (never silently falls back to SQLite)', async () => {
  // Missing secret and missing Postgres in production
  const badProd = validateRuntimeConfig({ NODE_ENV: 'production' });
  assert.equal(badProd.ok, false);
  assert.equal(badProd.storageProvider, 'postgres');
  assert.ok(badProd.errors.some((e) => /SENTINEL_SESSION_SECRET/i.test(e)));
  assert.ok(badProd.errors.some((e) => /PostgreSQL|DATABASE_URL/i.test(e)));

  // Weak/placeholder secret rejected in production
  const weakSecret = validateRuntimeConfig({
    NODE_ENV: 'production',
    SENTINEL_SESSION_SECRET: 'change-me',
    DATABASE_URL: 'postgres://u:p@localhost:5432/sentinel',
  });
  assert.equal(weakSecret.ok, false);
  assert.equal(weakSecret.sessionSecretStrength, 'weak');

  // SQLite in production without explicit opt-in rejected
  const unoptedSqlite = validateRuntimeConfig({
    NODE_ENV: 'production',
    SENTINEL_STORAGE_PROVIDER: 'sqlite',
    SENTINEL_SESSION_SECRET: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8',
  });
  assert.equal(unoptedSqlite.ok, false);
  assert.ok(unoptedSqlite.errors.some((e) => /SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE/i.test(e)));

  // Live Express app in misconfigured production returns 503 on /api/ready and does NOT silently use SQLite
  const { baseUrl, close } = await startTestServer({
    env: { NODE_ENV: 'production' },
  });
  try {
    const readyResp = await fetch(`${baseUrl}/api/ready`);
    assert.equal(readyResp.status, 503);
    const body = (await readyResp.json()) as {
      status: string;
      storage: { ok: boolean; engine: string };
      config: { ok: boolean; errors: string[] };
    };
    assert.equal(body.status, 'degraded');
    assert.equal(body.storage.ok, false);
    assert.equal(body.storage.engine, 'unconfigured');
    assert.equal(body.config.ok, false);
    assert.ok(body.config.errors.length >= 2);
  } finally {
    await close();
  }
});

// ============================================================================
// 2. PART 2 — POSTGRESQL REPOSITORY CONTRACT, MIGRATIONS & SQLITE->PG MIGRATION
// ============================================================================

test('Part 2: PostgresScanRepository migrations, transactional idempotent saves, interrupted recovery, shared rate limits & SQLite migration', async () => {
  const pool = createInMemoryFakePgPool();
  const pgRepo = new PostgresScanRepository(pool, 'test-postgres-contract');
  await pgRepo.initialize();
  // Second initialize must be idempotent
  await pgRepo.initialize();
  assert.ok(pool.appliedMigrations.has('001'));

  const readiness = await pgRepo.isReady();
  assert.equal(readiness.ok, true);
  assert.equal(readiness.engine, 'postgresql');
  assert.equal(readiness.migrationVersion, '001');

  const wsId = await pgRepo.getOrCreateWorkspaceByTokenHash('pg-hash-1');
  assert.equal(await pgRepo.findWorkspaceByTokenHash('pg-hash-1'), wsId);

  const fixtureIngestion = ingestFileBatch(
    getVulnerableFixtureFiles().map((f) => ({ path: f.path, content: f.content })),
    VULNERABLE_FIXTURE_PROJECT_NAME,
    'fixture',
  );
  const scanResult = await runScanPipeline(fixtureIngestion, 'fullstack', {
    fastMode: true,
    osvOptions: {
      fetchImpl: async () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
    },
  });

  await pgRepo.createScan({
    scanId: scanResult.scanId,
    ownerWorkspaceId: wsId,
    projectName: scanResult.project.projectName,
    sourceType: 'fixture',
    mode: 'fullstack',
    stages: scanResult.stages,
  });
  await pgRepo.saveScanResult(scanResult.scanId, scanResult);
  // Idempotent repeat save produces zero duplicates
  await pgRepo.saveScanResult(scanResult.scanId, scanResult);

  const hydrated = await pgRepo.getScan(scanResult.scanId);
  assert.ok(hydrated?.result);
  assert.equal(hydrated.result.findings.length, scanResult.findings.length);

  // Interrupted scan recovery
  const runningId = '44444444-5555-4666-8777-888888888888';
  await pgRepo.createScan({
    scanId: runningId,
    ownerWorkspaceId: wsId,
    projectName: 'in-flight-pg',
    sourceType: 'zip',
    mode: 'backend',
    stages: [{ id: 'backend_analysis', label: 'Backend', status: 'running', detail: 'Analyzing' }],
  });
  assert.equal(await pgRepo.countActiveScans(wsId), 1);
  const marked = await pgRepo.markInFlightScansInterrupted();
  assert.equal(marked, 1);
  assert.equal((await pgRepo.getScan(runningId))?.status, 'interrupted');

  // Shared PostgreSQL rate limit bucket enforcement
  const b1 = await pgRepo.consumeRateLimitBucket('scan-create:ws1', 60_000, 2);
  const b2 = await pgRepo.consumeRateLimitBucket('scan-create:ws1', 60_000, 2);
  const b3 = await pgRepo.consumeRateLimitBucket('scan-create:ws1', 60_000, 2);
  assert.equal(b1.allowed, true);
  assert.equal(b2.allowed, true);
  assert.equal(b3.allowed, false);
  assert.ok(b3.retryAfterSec >= 1);

  await pgRepo.close();
  assert.equal(pool.closed, true);

  // Non-destructive SQLite -> PostgreSQL migration + WAL-safe backup
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-p5-mig-'));
  const sqliteFile = path.join(tmpDir, 'source.sqlite');
  const backupFile = path.join(tmpDir, 'backup.sqlite');
  try {
    const srcRepo = new SqliteScanRepository(sqliteFile);
    const srcWs = await srcRepo.getOrCreateWorkspaceByTokenHash('sqlite-ws-hash');
    await srcRepo.createScan({
      scanId: scanResult.scanId,
      ownerWorkspaceId: srcWs,
      projectName: scanResult.project.projectName,
      sourceType: 'fixture',
      mode: 'fullstack',
      stages: scanResult.stages,
    });
    await srcRepo.saveScanResult(scanResult.scanId, scanResult);

    // WAL-safe backup succeeds while DB is open
    backupSqliteDatabase(sqliteFile, backupFile);
    const backupRepo = new SqliteScanRepository(backupFile);
    const backupScan = await backupRepo.getScan(scanResult.scanId);
    assert.equal(backupScan?.result?.findings.length, scanResult.findings.length);
    await backupRepo.close();
    await srcRepo.close();

    // Migrate SQLite -> fresh Postgres pool
    const targetPool = createInMemoryFakePgPool();
    const report = await migrateSqliteToPostgres(sqliteFile, targetPool);
    assert.equal(report.workspacesCopied, 1);
    assert.equal(report.scansCopied, 1);
    assert.equal(report.findingsCopied, scanResult.findings.length);
    assert.ok(report.perspectivesCopied >= scanResult.findings.length);

    // Repeat migration is idempotent (0 duplicates copied)
    const repeatReport = await migrateSqliteToPostgres(sqliteFile, targetPool);
    assert.equal(repeatReport.scansCopied, 0);
    assert.equal(repeatReport.findingsCopied, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. PART 4 — LAYERED CSRF SECURITY MATRIX & GET NON-MUTATION
// ============================================================================

test('Part 4: Layered CSRF enforces Origin, Sec-Fetch-Site, and X-Sentinel-CSRF token on cookie-authenticated browser mutations', async () => {
  const { baseUrl, close } = await startTestServer();
  try {
    // GET /api/scans is strictly read-only and never sets a cookie
    const anonScans = await fetch(`${baseUrl}/api/scans`);
    assert.equal(anonScans.status, 200);
    assert.equal(anonScans.headers.get('set-cookie'), null);

    // Establish workspace session and retrieve session-bound CSRF token
    const sessionResp = await fetch(`${baseUrl}/api/session`, {
      headers: { Origin: baseUrl },
    });
    assert.equal(sessionResp.status, 200);
    const cookie = extractSessionCookie(sessionResp);
    assert.ok(cookie.startsWith('sentinel_ws='));
    const sessionBody = (await sessionResp.json()) as { csrfToken: string };
    assert.ok(sessionBody.csrfToken && sessionBody.csrfToken.length >= 32);

    // 1. Browser Origin + cookie WITHOUT X-Sentinel-CSRF -> 403
    const missingCsrf = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
      },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(missingCsrf.status, 403);

    // 2. Browser Origin + cookie WITH INVALID X-Sentinel-CSRF -> 403
    const wrongCsrf = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
        'X-Sentinel-CSRF': 'forged-invalid-csrf-token',
      },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(wrongCsrf.status, 403);

    // 3. Cross-site Fetch Metadata (Sec-Fetch-Site: cross-site) -> 403
    const crossSite = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Sec-Fetch-Site': 'cross-site',
        Cookie: cookie,
        'X-Sentinel-CSRF': sessionBody.csrfToken,
      },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(crossSite.status, 403);

    // 4. Cross-origin Origin header -> 403
    const crossOrigin = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://attacker.example',
        Cookie: cookie,
        'X-Sentinel-CSRF': sessionBody.csrfToken,
      },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(crossOrigin.status, 403);

    // 5. Valid same-origin + valid X-Sentinel-CSRF -> 202 Accepted
    const validCreate = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        'Sec-Fetch-Site': 'same-origin',
        Cookie: cookie,
        'X-Sentinel-CSRF': sessionBody.csrfToken,
      },
      body: JSON.stringify({ mode: 'frontend' }),
    });
    assert.equal(validCreate.status, 202);
    const { scanId } = (await validCreate.json()) as { scanId: string };

    // Wait for completion
    for (let i = 0; i < 60; i++) {
      const s = await fetch(`${baseUrl}/api/scan/${scanId}`, { headers: { Cookie: cookie } });
      const data = (await s.json()) as { status: string };
      if (data.status !== 'running') break;
      await new Promise((r) => setTimeout(r, 30));
    }

    // 6. DELETE with browser Origin + cookie missing CSRF -> 403
    const badDel = await fetch(`${baseUrl}/api/scan/${scanId}`, {
      method: 'DELETE',
      headers: { Origin: baseUrl, Cookie: cookie },
    });
    assert.equal(badDel.status, 403);

    // 7. DELETE with valid same-origin + valid X-Sentinel-CSRF -> 200
    const goodDel = await fetch(`${baseUrl}/api/scan/${scanId}`, {
      method: 'DELETE',
      headers: {
        Origin: baseUrl,
        'Sec-Fetch-Site': 'same-origin',
        Cookie: cookie,
        'X-Sentinel-CSRF': sessionBody.csrfToken,
      },
    });
    assert.equal(goodDel.status, 200);
  } finally {
    await close();
  }
});

// ============================================================================
// 4. PART 5, 6 & 8 — GOVERNANCE CAPS, GEMINI RATE LIMIT, METRICS, REDACTION & NATIVE SCANNERS
// ============================================================================

test('Part 5, 6 & 8: Concurrency limits, Gemini explain rate limit, /api/metrics, secret redaction, and honest native scanner unavailability', async () => {
  const { baseUrl, close } = await startTestServer({
    scanManagerOptions: {
      fastMode: false, // Keep first scan active briefly so concurrency cap triggers cleanly
      maxActiveScansPerWorkspace: 1,
    },
    geminiRateLimitMax: 1,
    geminiRateLimitWindowMs: 60_000,
    geminiExplainFn: async (finding) => ({
      generatedAt: new Date().toISOString(),
      model: 'gemini-test',
      plainEnglish: `Explained ${finding.id}`,
      technicalDeepDive: 'Details',
      impactSummary: 'Impact',
      remediationSteps: ['Fix'],
    }),
  });

  try {
    const sResp = await fetch(`${baseUrl}/api/session`);
    const cookie = extractSessionCookie(sResp);
    const { csrfToken } = (await sResp.json()) as { csrfToken: string };

    // Start first scan -> 202
    const first = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
        'X-Sentinel-CSRF': csrfToken,
      },
      body: JSON.stringify({ mode: 'fullstack' }),
    });
    assert.equal(first.status, 202);
    const { scanId } = (await first.json()) as { scanId: string };

    // Immediately start second concurrent scan in same workspace -> 429 concurrency limit
    const second = await fetch(`${baseUrl}/api/scan/fixture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: cookie,
        'X-Sentinel-CSRF': csrfToken,
      },
      body: JSON.stringify({ mode: 'fullstack' }),
    });
    assert.equal(second.status, 429);

    // Wait for first scan completion
    let completedResult: ScanResult | undefined;
    const completionDeadline = Date.now() + 30_000;
    while (Date.now() < completionDeadline) {
      const poll = await fetch(`${baseUrl}/api/scan/${scanId}`, { headers: { Cookie: cookie } });
      const data = (await poll.json()) as { status: string; result?: ScanResult };
      if (data.status !== 'running' && data.status !== 'queued') {
        completedResult = data.result;
        break;
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    assert.ok(completedResult && completedResult.findings.length >= 2);

    // Dedicated Gemini explanation rate limit (max 1)
    const exp1 = await fetch(
      `${baseUrl}/api/scan/${scanId}/findings/${completedResult.findings[0].id}/explain`,
      {
        method: 'POST',
        headers: { Origin: baseUrl, Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
      },
    );
    assert.equal(exp1.status, 200);

    const exp2 = await fetch(
      `${baseUrl}/api/scan/${scanId}/findings/${completedResult.findings[1].id}/explain`,
      {
        method: 'POST',
        headers: { Origin: baseUrl, Cookie: cookie, 'X-Sentinel-CSRF': csrfToken },
      },
    );
    assert.equal(exp2.status, 429);

    // Operational /api/metrics returns aggregate telemetry with zero secrets/paths
    const metricsResp = await fetch(`${baseUrl}/api/metrics`);
    assert.equal(metricsResp.status, 200);
    const metricsText = await metricsResp.text();
    const metricsJson = JSON.parse(metricsText) as {
      storage: { ready: boolean; engine: string };
      metrics: {
        scans: { started: number };
        governance: { concurrencyLimitHits: number; rateLimitHits: number };
      };
    };
    assert.equal(metricsJson.storage.ready, true);
    assert.ok(metricsJson.metrics.scans.started >= 1);
    assert.ok(metricsJson.metrics.governance.concurrencyLimitHits >= 1);
    assert.ok(metricsJson.metrics.governance.rateLimitHits >= 1);
    assert.ok(!metricsText.includes('sentinel_ws'));
    assert.ok(!metricsText.includes('/app/applet'));

    // Logger redaction verification
    const redactedText = redactLogString(
      'Failed connect postgres://admin:TopSecret123@db.local/app key=AKIAIOSFODNN7EXAMPLE token=ghp_1234567890abcdefghijklmno',
    );
    assert.ok(!redactedText.includes('TopSecret123'));
    assert.ok(!redactedText.includes('AKIAIOSFODNN7EXAMPLE'));
    assert.ok(!redactedText.includes('ghp_1234567890abcdefghijklmno'));

    const sanitizedObj = sanitizeLogFields({
      cookie: 'sentinel_ws=secretvalue',
      apiKey: 'sk_live_abcdefghijklmnopqrstuv',
      safeField: 'ok',
    }) as Record<string, unknown>;
    assert.equal(sanitizedObj.cookie, '[REDACTED]');
    assert.equal(sanitizedObj.apiKey, '[REDACTED]');
    assert.equal(sanitizedObj.safeField, 'ok');

    // Optional native scanners honestly report unavailable when PATH has neither binary
    const nativeRes = await runOptionalNativeScanners([], { env: { PATH: '/nonexistent-dir' } });
    assert.equal(nativeRes.engineRecord.status, 'unavailable');
    assert.equal(nativeRes.detections.length, 0);
  } finally {
    await close();
  }
});
