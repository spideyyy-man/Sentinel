import fs from 'fs';
import path from 'path';
import { DEFAULT_EVAL_CONFIG } from '../config/evalConfig';
import {
  acquireRepositoryAtCommit,
  loadManifest,
  safelyExtractZipToDirectory,
  saveManifest,
  upsertManifestRecord,
} from '../repositories/acquisitionEngine';
import type { AcquiredRepositoryRecord } from '../types';

export interface Phase9PythonRepoSpec {
  owner: string;
  repo: string;
  dataset: 'benchmark' | 'targeted';
  ecosystem: 'Flask' | 'Django' | 'FastAPI' | 'General Python';
  queryTag: string;
  pinnedCommitSha?: string;
}

export const PHASE9_PYTHON_BENCHMARKS: Phase9PythonRepoSpec[] = [
  {
    owner: 'adeyosemanputra',
    repo: 'pygoat',
    dataset: 'benchmark',
    ecosystem: 'Django',
    queryTag: 'python-benchmark-django-owasp-pygoat',
  },
  {
    owner: 'we45',
    repo: 'Vulnerable-Flask-App',
    dataset: 'benchmark',
    ecosystem: 'Flask',
    queryTag: 'python-benchmark-flask-we45',
  },
];

export const PHASE9_REAL_WORLD_PYTHON_REPOS: Phase9PythonRepoSpec[] = [
  // Flask (3)
  {
    owner: 'gothinkster',
    repo: 'flask-realworld-example-app',
    dataset: 'targeted',
    ecosystem: 'Flask',
    queryTag: 'python-realworld-flask',
  },
  {
    owner: 'miguelgrinberg',
    repo: 'microblog',
    dataset: 'targeted',
    ecosystem: 'Flask',
    queryTag: 'python-realworld-flask',
  },
  {
    owner: 'pallets',
    repo: 'flask',
    dataset: 'targeted',
    ecosystem: 'Flask',
    queryTag: 'python-realworld-flask',
  },
  // Django (3)
  {
    owner: 'gothinkster',
    repo: 'django-realworld-example-app',
    dataset: 'targeted',
    ecosystem: 'Django',
    queryTag: 'python-realworld-django',
  },
  {
    owner: 'healthchecks',
    repo: 'healthchecks',
    dataset: 'targeted',
    ecosystem: 'Django',
    queryTag: 'python-realworld-django',
  },
  {
    owner: 'django-oauth',
    repo: 'django-oauth-toolkit',
    dataset: 'targeted',
    ecosystem: 'Django',
    queryTag: 'python-realworld-django',
  },
  // FastAPI / ASGI (3)
  {
    owner: 'fastapi',
    repo: 'full-stack-fastapi-template',
    dataset: 'targeted',
    ecosystem: 'FastAPI',
    queryTag: 'python-realworld-fastapi',
  },
  {
    owner: 'nsidnev',
    repo: 'fastapi-realworld-example-app',
    dataset: 'targeted',
    ecosystem: 'FastAPI',
    queryTag: 'python-realworld-fastapi',
  },
  {
    owner: 'Kludex',
    repo: 'starlette',
    dataset: 'targeted',
    ecosystem: 'FastAPI',
    queryTag: 'python-realworld-fastapi-asgi',
  },
  // General Python Backend / Libraries (3)
  {
    owner: 'psf',
    repo: 'requests',
    dataset: 'targeted',
    ecosystem: 'General Python',
    queryTag: 'python-realworld-general',
  },
  {
    owner: 'encode',
    repo: 'httpx',
    dataset: 'targeted',
    ecosystem: 'General Python',
    queryTag: 'python-realworld-general',
  },
  {
    owner: 'openviess',
    repo: 'PyViCare',
    dataset: 'targeted',
    ecosystem: 'General Python',
    queryTag: 'python-realworld-general-historical',
    pinnedCommitSha: '5e48411f736c87a0d4b00e8dfb7b915170b75841',
  },
];

/**
 * Re-hydrate an already-manifested pinned commit directly from codeload.github.com
 * without spending GitHub REST API rate-limit quota.
 */
async function rehydratePinnedFromManifest(fullName: string): Promise<AcquiredRepositoryRecord | null> {
  const manifest = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
  const existing = manifest.repositories.find(
    (r) => r.fullName.toLowerCase() === fullName.toLowerCase() && r.commitSha,
  );
  if (!existing) return null;

  const markerPath = path.join(existing.snapshotDir, '.snapshot-complete.json');
  if (fs.existsSync(markerPath)) {
    console.log(`[rehydrate] Already on disk: ${existing.fullName}@${existing.commitSha.slice(0, 10)}`);
    return existing;
  }

  const zipUrl = `https://codeload.github.com/${encodeURIComponent(existing.owner)}/${encodeURIComponent(existing.repo)}/zip/${encodeURIComponent(existing.commitSha)}`;
  console.log(`[rehydrate] Downloading pinned archive ${existing.fullName}@${existing.commitSha.slice(0, 10)}...`);
  const resp = await fetch(zipUrl, {
    headers: { 'User-Agent': 'Sentinel-Security-EvalLab/1.0' },
    signal: AbortSignal.timeout(DEFAULT_EVAL_CONFIG.downloadTimeoutMs),
  });
  if (!resp.ok) {
    console.error(`[rehydrate] Failed HTTP ${resp.status} for ${existing.fullName}`);
    return null;
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  const extraction = await safelyExtractZipToDirectory(buf, existing.snapshotDir, {
    maxEntries: DEFAULT_EVAL_CONFIG.maxEntriesPerArchive,
    maxFileBytes: DEFAULT_EVAL_CONFIG.maxFileBytes,
    maxUncompressedBytes: DEFAULT_EVAL_CONFIG.maxUncompressedBytes,
  });
  fs.writeFileSync(
    markerPath,
    JSON.stringify({ fullName: existing.fullName, commitSha: existing.commitSha, acquiredAt: new Date().toISOString() }, null, 2),
    'utf8',
  );
  const updated: AcquiredRepositoryRecord = {
    ...existing,
    archiveBytes: buf.byteLength,
    extractedFilesCount: extraction.extractedFilesCount,
    skippedEntriesCount: extraction.skippedEntriesCount,
    skippedReasons: extraction.skippedReasons,
    status: 'acquired',
  };
  const fresh = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
  upsertManifestRecord(fresh, updated);
  saveManifest(fresh, DEFAULT_EVAL_CONFIG.manifestPath);
  console.log(`[rehydrate] Extracted ${existing.fullName}: ${extraction.extractedFilesCount} files`);
  return updated;
}

function countPyFiles(dir: string): number {
  if (!fs.existsSync(dir)) return 0;
  let count = 0;
  const walk = (d: string) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile() && ent.name.toLowerCase().endsWith('.py')) count++;
    }
  };
  walk(dir);
  return count;
}

async function main() {
  // 1. Re-hydrate existing JS/TS official benchmarks + PyViCare (0 API calls)
  for (const name of ['OWASP/NodeGoat', 'juice-shop/juice-shop', 'openviess/PyViCare']) {
    await rehydratePinnedFromManifest(name);
  }

  // 2. Acquire Python official benchmarks + real-world Python repositories
  const allSpecs = [...PHASE9_PYTHON_BENCHMARKS, ...PHASE9_REAL_WORLD_PYTHON_REPOS];
  const results: Array<{
    fullName: string;
    dataset: string;
    ecosystem: string;
    status: string;
    commitSha: string;
    license: string;
    stars: number;
    extractedFiles: number;
    pyFiles: number;
    error?: string;
  }> = [];

  for (const spec of allSpecs) {
    const fullName = `${spec.owner}/${spec.repo}`;
    // Reuse if already on disk via manifest
    const manifest = loadManifest(DEFAULT_EVAL_CONFIG.manifestPath);
    const cached = manifest.repositories.find(
      (r) =>
        r.fullName.toLowerCase() === fullName.toLowerCase() &&
        r.status === 'acquired' &&
        r.snapshotDir &&
        fs.existsSync(path.join(r.snapshotDir, '.snapshot-complete.json')),
    );
    let rec: AcquiredRepositoryRecord;
    if (cached) {
      rec = cached;
      console.log(`[phase9-acquire] Reusing cached ${cached.fullName}@${cached.commitSha.slice(0, 10)}`);
    } else {
      rec = await acquireRepositoryAtCommit({
        owner: spec.owner,
        repo: spec.repo,
        dataset: spec.dataset,
        pinnedCommitSha: spec.pinnedCommitSha,
        queryTag: spec.queryTag,
        config: DEFAULT_EVAL_CONFIG,
        log: (m) => console.log(m),
      });
    }
    const pyFiles = rec.status === 'acquired' ? countPyFiles(rec.snapshotDir) : 0;
    results.push({
      fullName: rec.fullName,
      dataset: spec.dataset,
      ecosystem: spec.ecosystem,
      status: rec.status,
      commitSha: rec.commitSha,
      license: rec.license,
      stars: rec.stars,
      extractedFiles: rec.extractedFilesCount,
      pyFiles,
      error: rec.error,
    });
  }

  console.log('\n=== PHASE 9 PYTHON REPOSITORY ACQUISITION SUMMARY ===');
  for (const r of results) {
    console.log(
      `${r.status.toUpperCase().padEnd(8)} | ${r.dataset.padEnd(9)} | ${r.ecosystem.padEnd(14)} | ${r.fullName.padEnd(42)} | ${r.commitSha.slice(0, 12)} | py=${String(r.pyFiles).padStart(4)} | total=${String(r.extractedFiles).padStart(4)} | ★${r.stars} | ${r.license}${r.error ? ` | ERR: ${r.error}` : ''}`,
    );
  }
}

if (process.argv[1]?.endsWith('acquirePhase9PythonRepos.ts')) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
