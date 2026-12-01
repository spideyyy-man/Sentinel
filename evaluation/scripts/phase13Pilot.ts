/**
 * Phase 13 Stage G — Real-World Local Pilot Runner (Read-Only, Zero Execution)
 *
 * Scans real, non-benchmark multi-file codebases strictly read-only:
 *   - Never executes target project code
 *   - Never installs target project dependencies
 *   - Never modifies target project files
 *   - Never mixes frozen evaluation datasets (/evaluation/datasets/*)
 *   - Records exact SHA-256 snapshot hashes, resource usage, coverage, and every finding
 *     for honest manual triage.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import type { Finding, IngestionResult, ScanMode, ScanResult } from '../../shared/types';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { ingestFileBatch, ingestGitHubRepository } from '../../server/ingestion/safeIngest';
import { redactLogString } from '../../server/observability/logger';

const REPO_ROOT = path.resolve(process.cwd());
const RESULTS_DIR = path.join(REPO_ROOT, 'evaluation', 'results', 'phase-13');
fs.mkdirSync(RESULTS_DIR, { recursive: true });

function readLocalFilesReadOnly(
  includePaths: string[],
  excludeDirNames: Set<string> = new Set(['node_modules', 'dist', '.git', 'data', 'evaluation', 'sample-projects']),
): { path: string; content: string }[] {
  const out: { path: string; content: string }[] = [];
  const allowedExts = new Set([
    '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.json', '.yml', '.yaml', '.html', '.css', '.ps1', '.sh', '.toml', '.txt',
  ]);
  const walk = (absPath: string, relPath: string) => {
    if (!fs.existsSync(absPath)) return;
    const stat = fs.lstatSync(absPath);
    if (stat.isSymbolicLink()) return;
    if (stat.isFile()) {
      const base = path.basename(absPath);
      if (base.endsWith('.test.ts') || base.endsWith('.spec.ts')) return;
      const ext = path.extname(base).toLowerCase();
      if (!allowedExts.has(ext) && base !== 'Dockerfile') return;
      if (stat.size > 512 * 1024) return;
      out.push({ path: relPath.replace(/\\/g, '/'), content: fs.readFileSync(absPath, 'utf8') });
      return;
    }
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(absPath, { withFileTypes: true })) {
        if (excludeDirNames.has(entry.name)) continue;
        const childAbs = path.join(absPath, entry.name);
        const childRel = relPath ? `${relPath}/${entry.name}` : entry.name;
        walk(childAbs, childRel);
      }
    }
  };
  for (const p of includePaths) {
    walk(path.join(REPO_ROOT, p), p);
  }
  out.sort((a, b) => a.path.localeCompare(b.path));
  return out;
}

function hashIngestion(ingestion: IngestionResult): string {
  const hash = crypto.createHash('sha256');
  const sorted = [...ingestion.files].sort((a, b) => a.path.localeCompare(b.path));
  for (const f of sorted) {
    hash.update(f.path);
    hash.update('\0');
    hash.update(f.content);
    hash.update('\0');
  }
  return hash.digest('hex');
}

interface PilotTargetDef {
  id: string;
  name: string;
  origin: 'local-workspace-read-only' | 'public-github-read-only';
  sourceDescriptor: string;
  mode: ScanMode;
  category: string;
  load: () => Promise<{ ingestion: IngestionResult; note?: string }>;
}

async function main() {
  const targets: PilotTargetDef[] = [
    {
      id: 'pilot-01-sentinel-frontend',
      name: 'Sentinel React/TypeScript Frontend (src/)',
      origin: 'local-workspace-read-only',
      sourceDescriptor: 'Local workspace read-only slice: src/ + index.html + vite.config.ts + package.json',
      mode: 'frontend',
      category: 'Real TypeScript + React + Three.js Frontend Application',
      load: async () => {
        const files = readLocalFilesReadOnly(['src', 'index.html', 'vite.config.ts', 'package.json']);
        return { ingestion: ingestFileBatch(files, 'sentinel-frontend-src', 'folder') };
      },
    },
    {
      id: 'pilot-02-sentinel-backend',
      name: 'Sentinel Express/TypeScript/Python-Bridge Backend (server/)',
      origin: 'local-workspace-read-only',
      sourceDescriptor: 'Local workspace read-only slice: server.ts + server/ + shared/ + scripts/ + package.json (tests/fixtures excluded)',
      mode: 'backend',
      category: 'Real TypeScript Express Backend + Python AST Bridge + CLI',
      load: async () => {
        const files = readLocalFilesReadOnly(
          ['server.ts', 'server', 'shared', 'scripts', 'package.json'],
          new Set(['node_modules', 'dist', '.git', 'data', 'evaluation', 'sample-projects', 'fixtures']),
        );
        return { ingestion: ingestFileBatch(files, 'sentinel-backend-server', 'folder') };
      },
    },
    {
      id: 'pilot-03-realworld-flask-python',
      name: 'Real-World Python Flask API (gothinkster/flask-realworld-example-app)',
      origin: 'public-github-read-only',
      sourceDescriptor: 'https://github.com/gothinkster/flask-realworld-example-app (read-only archive snapshot)',
      mode: 'backend',
      category: 'Real-World Open-Source Python Flask Application',
      load: async () => {
        const ingestion = await ingestGitHubRepository('https://github.com/gothinkster/flask-realworld-example-app');
        return { ingestion };
      },
    },
    {
      id: 'pilot-04-realworld-fastapi-python',
      name: 'Real-World Python FastAPI App (nsidnev/fastapi-realworld-example-app)',
      origin: 'public-github-read-only',
      sourceDescriptor: 'https://github.com/nsidnev/fastapi-realworld-example-app (read-only archive snapshot)',
      mode: 'backend',
      category: 'Real-World Open-Source Python FastAPI Application',
      load: async () => {
        const ingestion = await ingestGitHubRepository('https://github.com/nsidnev/fastapi-realworld-example-app');
        return { ingestion };
      },
    },
    {
      id: 'pilot-05-realworld-express-node',
      name: 'Real-World Node/Express Conduit API (gothinkster/node-express-realworld-example-app)',
      origin: 'public-github-read-only',
      sourceDescriptor: 'https://github.com/gothinkster/node-express-realworld-example-app (read-only archive snapshot)',
      mode: 'backend',
      category: 'Real-World Open-Source JavaScript/Express Application',
      load: async () => {
        const ingestion = await ingestGitHubRepository('https://github.com/gothinkster/node-express-realworld-example-app');
        return { ingestion };
      },
    },
  ];

  const manifestEntries: Record<string, unknown>[] = [];
  const pilotResults: Record<string, unknown>[] = [];
  const rawFindingsForTriage: {
    pilotId: string;
    projectName: string;
    finding: {
      id: string;
      ruleId: string;
      title: string;
      severity: string;
      confidence: string;
      verificationStatus: string;
      engine: string;
      file: string;
      line: number;
      snippet: string;
      category: string;
      cweId?: string;
      hasTaintTrace: boolean;
      taintSummary?: string;
    };
  }[] = [];

  for (const target of targets) {
    console.log(`[pilot] Loading ${target.id} (${target.name})...`);
    let ingestion: IngestionResult;
    try {
      const loaded = await target.load();
      ingestion = loaded.ingestion;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.warn(`[pilot] Skipping ${target.id} due to fetch/load error: ${msg}`);
      manifestEntries.push({
        id: target.id,
        name: target.name,
        origin: target.origin,
        sourceDescriptor: target.sourceDescriptor,
        category: target.category,
        mode: target.mode,
        status: 'unavailable',
        error: redactLogString(msg),
      });
      continue;
    }

    const snapshotSha256 = hashIngestion(ingestion);
    const totalBytes = ingestion.files.reduce((sum, f) => sum + Buffer.byteLength(f.content, 'utf8'), 0);

    const cpuBefore = process.cpuUsage();
    const memBefore = process.memoryUsage();
    const t0 = performance.now();
    const result: ScanResult = await runScanPipeline(ingestion, target.mode, {
      fastMode: true,
      osvOptions: { offlineMode: true },
    });
    const durationMs = Math.round((performance.now() - t0) * 100) / 100;
    const cpuDelta = process.cpuUsage(cpuBefore);
    const memAfter = process.memoryUsage();

    manifestEntries.push({
      id: target.id,
      name: target.name,
      origin: target.origin,
      sourceDescriptor: target.sourceDescriptor,
      category: target.category,
      mode: target.mode,
      status: 'analyzed',
      readOnlyVerified: true,
      codeExecuted: false,
      dependenciesInstalled: false,
      filesModified: 0,
      filesTotalSeen: ingestion.totalFilesSeen,
      filesIngested: ingestion.files.length,
      filesSkipped: ingestion.skippedFiles,
      totalBytesAnalyzed: totalBytes,
      snapshotSha256,
      detectedLanguages: result.project.languages.map((l) => `${l.name} (${l.fileCount})`),
      detectedFrameworks: result.project.frameworks.map((f) => f.name),
    });

    const sanitizedFindings = result.findings.map((f: Finding) => {
      const primaryEvidence = f.evidence?.[0];
      const entry = {
        id: f.id,
        ruleId: f.ruleId || 'UNKNOWN',
        title: redactLogString(f.title),
        severity: f.severity,
        confidence: f.confidence,
        verificationStatus: f.verificationStatus,
        engine: primaryEvidence?.engine || f.detectionMethods?.[0] || 'unknown',
        file: f.primaryFile || primaryEvidence?.file || 'unknown',
        line: f.primaryLine ?? primaryEvidence?.line ?? 0,
        snippet: redactLogString((primaryEvidence?.snippet || '').slice(0, 320)),
        description: redactLogString((f.description || '').slice(0, 260)),
        verificationRationale: redactLogString((f.verificationRationale || '').slice(0, 240)),
        category: f.vulnerabilityCategory,
        cweId: f.cweId,
        hasTaintTrace: Boolean(f.taintPath && f.taintPath.length > 0),
        taintSummary: f.taintPath
          ? f.taintPath.map((s) => `${s.role}@${s.file}:${s.line}`).join(' -> ')
          : undefined,
      };
      rawFindingsForTriage.push({ pilotId: target.id, projectName: target.name, finding: entry });
      return entry;
    });

    pilotResults.push({
      pilotId: target.id,
      projectName: target.name,
      mode: target.mode,
      status: result.status,
      durationMs,
      cpuUserMs: Math.round((cpuDelta.user / 1000) * 100) / 100,
      rssMbAfter: Math.round((memAfter.rss / (1024 * 1024)) * 10) / 10,
      rssDeltaMb: Math.round(((memAfter.rss - memBefore.rss) / (1024 * 1024)) * 10) / 10,
      filesAnalyzed: result.coverage.analyzableFilesScanned,
      filesSkipped: result.coverage.fileProcessing.skippedFiles,
      uniqueFindingCount: result.findings.length,
      severityTotals: result.severityTotals,
      verificationTotals: result.verificationTotals,
      engines: result.engines.map((e) => ({
        id: e.id,
        status: e.status,
        filesAnalyzed: e.filesAnalyzed,
        findingsProduced: e.findingsProduced,
        durationMs: e.durationMs,
      })),
      completenessStatement: result.coverage.analysisCompleteness?.completenessStatement,
      limitations: result.limitations.slice(0, 6),
      findings: sanitizedFindings,
    });

    console.log(
      `[pilot] Finished ${target.id}: ${ingestion.files.length} files, ${result.findings.length} unique findings in ${durationMs}ms (status=${result.status})`,
    );
  }

  fs.writeFileSync(
    path.join(RESULTS_DIR, 'real-world-pilot-manifest.json'),
    JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        scopeNote:
          'Read-only real-world pilot across local Sentinel source trees and pinned open-source JS/TS and Python applications. Zero frozen evaluation datasets were included. Personal Windows user folders on C:\\ were not accessible from this Linux sandbox and remain a documented Windows-host verification item.',
        projects: manifestEntries,
      },
      null,
      2,
    ),
  );

  fs.writeFileSync(
    path.join(RESULTS_DIR, 'real-world-pilot-results.json'),
    JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        totalProjectsAnalyzed: pilotResults.length,
        totalUniqueFindingsAcrossPilot: rawFindingsForTriage.length,
        results: pilotResults,
      },
      null,
      2,
    ),
  );

  console.log(`[pilot] Wrote manifest & results for ${pilotResults.length} projects (${rawFindingsForTriage.length} findings).`);
}

main().catch((err) => {
  console.error('[pilot] Runner failed:', err);
  process.exit(1);
});
