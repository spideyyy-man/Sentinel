import fs from 'fs';
import path from 'path';
import JSZip from 'jszip';
import {
  classifyPathForIngestion,
  computeIngestionPriority,
  looksLikeBinaryBytes,
  sanitizeRelativePath,
} from '../../shared/ingestionFilter';
import type { IngestedFile, IngestionResult } from '../../shared/types';
import { DEFAULT_EVAL_CONFIG, type EvalLabConfig } from '../config/evalConfig';
import type { AcquiredRepositoryRecord, AcquisitionManifest } from '../types';

/** Deterministic seeded PRNG (Mulberry32) for 100% reproducible random repo sampling. */
export function createSeededRng(seed: number): () => number {
  let a = seed >>> 0;
  return function next(): number {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function seededShuffle<T>(items: T[], seed: number): T[] {
  const rng = createSeededRng(seed);
  const copy = [...items];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

interface GitHubRepoApiMeta {
  full_name: string;
  html_url: string;
  language: string | null;
  license: { spdx_id?: string; name?: string } | null;
  size: number; // KB
  stargazers_count: number;
  updated_at: string;
  default_branch: string;
  archived: boolean;
  disabled?: boolean;
  fork: boolean;
  is_template?: boolean;
  description?: string | null;
  topics?: string[];
}

interface GitHubCommitApiMeta {
  sha: string;
}

export interface DiscoveryQuery {
  tag: string;
  query: string;
  targetCount: number;
  perPage: number;
}

/**
 * Varied GitHub discovery queries covering JS/TS frontend, backend, REST APIs, full-stack,
 * and a small Python sample to test unsupported-ecosystem transparency.
 * Avoids only mega-popular repos by sweeping across star bands (15..2500 and 50..1500).
 */
export const DEFAULT_DISCOVERY_QUERIES: DiscoveryQuery[] = [
  {
    tag: 'express-node-api',
    query: 'express api language:JavaScript stars:25..2500 size:40..8000 archived:false fork:false',
    targetCount: 3,
    perPage: 20,
  },
  {
    tag: 'typescript-backend',
    query: 'express OR fastify OR nestjs language:TypeScript stars:20..2000 size:40..8000 archived:false fork:false',
    targetCount: 3,
    perPage: 20,
  },
  {
    tag: 'react-frontend-app',
    query: 'react app language:TypeScript stars:20..1800 size:40..8000 archived:false fork:false',
    targetCount: 2,
    perPage: 20,
  },
  {
    tag: 'nextjs-fullstack',
    query: 'nextjs fullstack OR nextjs dashboard language:TypeScript stars:15..2000 size:40..8000 archived:false fork:false',
    targetCount: 2,
    perPage: 20,
  },
  {
    tag: 'node-fullstack-js',
    query: 'mongodb express react language:JavaScript stars:15..1500 size:40..7000 archived:false fork:false',
    targetCount: 2,
    perPage: 20,
  },
  {
    tag: 'python-fastapi-django',
    query: 'fastapi OR django api language:Python stars:30..1500 size:40..5000 archived:false fork:false',
    targetCount: 2,
    perPage: 15,
  },
];

const EXCLUDED_NAME_OR_DESC_RE =
  /\b(?:awesome-|awesome\b|cheatsheet|cheat-sheet|interview|roadmap|mirror|dotfiles|boilerplate-list|curated list|collection of|resources|books|tutorials-list|leetcode|algorithms|free-programming|generated)\b/i;

function buildGitHubHeaders(acceptJson: boolean): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': 'Sentinel-Security-EvalLab/1.0',
  };
  if (acceptJson) {
    headers.Accept = 'application/vnd.github+json';
  }
  const token = process.env.GITHUB_TOKEN?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export function loadManifest(manifestPath: string = DEFAULT_EVAL_CONFIG.manifestPath): AcquisitionManifest {
  if (!fs.existsSync(manifestPath)) {
    return {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      randomSeed: DEFAULT_EVAL_CONFIG.defaultRandomSeed,
      repositories: [],
    };
  }
  try {
    const raw = fs.readFileSync(manifestPath, 'utf8');
    const parsed = JSON.parse(raw) as AcquisitionManifest;
    return {
      schemaVersion: parsed.schemaVersion || 1,
      updatedAt: parsed.updatedAt || new Date().toISOString(),
      randomSeed: parsed.randomSeed || DEFAULT_EVAL_CONFIG.defaultRandomSeed,
      repositories: Array.isArray(parsed.repositories) ? parsed.repositories : [],
    };
  } catch {
    return {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      randomSeed: DEFAULT_EVAL_CONFIG.defaultRandomSeed,
      repositories: [],
    };
  }
}

export function saveManifest(
  manifest: AcquisitionManifest,
  manifestPath: string = DEFAULT_EVAL_CONFIG.manifestPath,
): void {
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  manifest.updatedAt = new Date().toISOString();
  const tmpPath = `${manifestPath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(manifest, null, 2), 'utf8');
  fs.renameSync(tmpPath, manifestPath);
}

export function upsertManifestRecord(
  manifest: AcquisitionManifest,
  record: AcquiredRepositoryRecord,
): void {
  const idx = manifest.repositories.findIndex(
    (r) =>
      r.fullName.toLowerCase() === record.fullName.toLowerCase() &&
      r.commitSha === record.commitSha,
  );
  if (idx >= 0) {
    manifest.repositories[idx] = record;
  } else {
    manifest.repositories.push(record);
  }
}

async function fetchJsonWithRateLimit<T>(
  url: string,
  timeoutMs: number,
  log?: (msg: string) => void,
): Promise<{ ok: true; data: T; remaining: number } | { ok: false; status: number; error: string }> {
  let resp: Response;
  try {
    resp = await fetch(url, {
      headers: buildGitHubHeaders(true),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: `Network error reaching GitHub API: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const remaining = Number(resp.headers.get('x-ratelimit-remaining') ?? '60');
  if (resp.status === 403 && remaining === 0) {
    const resetEpoch = Number(resp.headers.get('x-ratelimit-reset') ?? '0');
    const resetStr = resetEpoch > 0 ? new Date(resetEpoch * 1000).toISOString() : 'unknown';
    log?.(`[github] Rate limit exhausted (resets at ${resetStr}).`);
    return {
      ok: false,
      status: 403,
      error: `GitHub API rate limit exhausted (resets at ${resetStr}).`,
    };
  }

  if (!resp.ok) {
    return {
      ok: false,
      status: resp.status,
      error: `GitHub API HTTP ${resp.status} for ${url}`,
    };
  }

  const data = (await resp.json()) as T;
  return { ok: true, data, remaining };
}

function makeSnapshotFolderName(owner: string, repo: string, commitSha: string): string {
  const safeOwner = owner.replace(/[^a-zA-Z0-9._-]/g, '_');
  const safeRepo = repo.replace(/[^a-zA-Z0-9._-]/g, '_');
  const shortSha = commitSha.slice(0, 12);
  return `${safeOwner}__${safeRepo}@${shortSha}`;
}

/**
 * Safely extract a ZIP archive buffer to an isolated directory on disk.
 * Rejects path traversal, absolute paths, Unix symlinks, oversized files, and zip bombs.
 */
export async function safelyExtractZipToDirectory(
  zipBuffer: Buffer,
  destDir: string,
  limits: {
    maxEntries: number;
    maxFileBytes: number;
    maxUncompressedBytes: number;
  },
): Promise<{
  extractedFilesCount: number;
  skippedEntriesCount: number;
  skippedReasons: string[];
  totalExtractedBytes: number;
}> {
  if (zipBuffer.length < 4 || zipBuffer[0] !== 0x50 || zipBuffer[1] !== 0x4b) {
    throw new Error('Archive failed ZIP magic-byte verification (expected PK header).');
  }

  const zip = await JSZip.loadAsync(zipBuffer, { checkCRC32: true });
  const entries = Object.values(zip.files);

  // Determine if archive has a single top-level GitHub wrapper directory (e.g. repo-sha/)
  const nonDirNames: string[] = [];
  for (const e of entries) {
    if (!e.dir) nonDirNames.push(e.name.replace(/\\/g, '/'));
  }
  let rootPrefix = '';
  if (nonDirNames.length > 0 && nonDirNames.every((n) => n.includes('/'))) {
    const firstSegments = new Set(nonDirNames.map((n) => n.split('/')[0]));
    if (firstSegments.size === 1) {
      rootPrefix = `${Array.from(firstSegments)[0]}/`;
    }
  }

  // Extract into a staging directory first so interrupted extractions never leave partial snapshots
  const stagingDir = `${destDir}.extracting-${Date.now()}`;
  fs.rmSync(stagingDir, { recursive: true, force: true });
  fs.mkdirSync(stagingDir, { recursive: true });
  const resolvedStaging = path.resolve(stagingDir);

  let seen = 0;
  let extractedFilesCount = 0;
  let skippedEntriesCount = 0;
  let totalExtractedBytes = 0;
  const skippedReasonCounts = new Map<string, number>();

  const recordSkip = (reason: string) => {
    skippedEntriesCount++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  try {
    for (const entry of entries) {
      if (entry.dir) continue;
      seen++;
      if (seen > limits.maxEntries) {
        throw new Error(`Archive exceeded maximum entry ceiling (${limits.maxEntries}).`);
      }

      // Reject symlinks via Unix mode bits (0120000)
      const rawUnixPerm =
        typeof entry.unixPermissions === 'number'
          ? entry.unixPermissions
          : Number(entry.unixPermissions ?? 0);
      const unixMode = (Number.isFinite(rawUnixPerm) ? rawUnixPerm : 0) & 0o170000;
      if (unixMode === 0o120000) {
        recordSkip('Symbolic link rejected');
        continue;
      }

      const rawUnsafeName = String(
        (entry as unknown as { unsafeOriginalName?: string }).unsafeOriginalName || entry.name,
      ).replace(/\\/g, '/');
      if (
        rawUnsafeName.includes('..') ||
        rawUnsafeName.startsWith('/') ||
        /^[a-zA-Z]:/.test(rawUnsafeName)
      ) {
        recordSkip('Unsafe path rejected (traversal/absolute)');
        continue;
      }
      let rawRel = entry.name.replace(/\\/g, '/');
      if (rootPrefix && rawRel.startsWith(rootPrefix)) {
        rawRel = rawRel.slice(rootPrefix.length);
      }

      const sanitized = sanitizeRelativePath(rawRel);
      if (!sanitized.ok) {
        recordSkip('Unsafe path rejected (traversal/absolute)');
        continue;
      }

      // Pre-filter binary assets and ignored build/dependency dirs to keep local disk & memory lean
      const decision = classifyPathForIngestion(sanitized.normalized);
      if (!decision.accepted) {
        recordSkip(decision.reason);
        continue;
      }

      const rawBytes = await entry.async('uint8array');
      if (rawBytes.byteLength > limits.maxFileBytes) {
        recordSkip('File exceeded single-file size limit');
        continue;
      }

      totalExtractedBytes += rawBytes.byteLength;
      if (totalExtractedBytes > limits.maxUncompressedBytes) {
        throw new Error(
          `Archive exceeded safe uncompressed extraction ceiling (${Math.round(limits.maxUncompressedBytes / (1024 * 1024))} MB).`,
        );
      }

      if (looksLikeBinaryBytes(rawBytes)) {
        recordSkip('Binary file skipped (content signature)');
        continue;
      }

      const targetPath = path.resolve(resolvedStaging, sanitized.normalized);
      // Strict containment check (Windows + POSIX safe)
      if (
        targetPath !== resolvedStaging &&
        !targetPath.startsWith(resolvedStaging + path.sep)
      ) {
        recordSkip('Path escaped extraction root');
        continue;
      }

      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, Buffer.from(rawBytes));
      extractedFilesCount++;
    }

    fs.rmSync(destDir, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(destDir), { recursive: true });
    fs.renameSync(stagingDir, destDir);
  } catch (err) {
    fs.rmSync(stagingDir, { recursive: true, force: true });
    throw err;
  }

  return {
    extractedFilesCount,
    skippedEntriesCount,
    skippedReasons: Array.from(skippedReasonCounts.entries()).map(([r, c]) => `${r} (${c})`),
    totalExtractedBytes,
  };
}

export async function acquireRepositoryAtCommit(options: {
  owner: string;
  repo: string;
  dataset: 'benchmark' | 'random' | 'targeted';
  pinnedCommitSha?: string;
  seed?: number;
  queryTag?: string;
  maxArchiveBytes?: number;
  config?: EvalLabConfig;
  log?: (msg: string) => void;
}): Promise<AcquiredRepositoryRecord> {
  const config = options.config ?? DEFAULT_EVAL_CONFIG;
  const fullName = `${options.owner}/${options.repo}`;
  const manifest = loadManifest(config.manifestPath);

  // If pinned commit already exists and snapshot is intact on disk, resume immediately without network!
  if (options.pinnedCommitSha) {
    const existing = manifest.repositories.find(
      (r) =>
        r.fullName.toLowerCase() === fullName.toLowerCase() &&
        r.commitSha === options.pinnedCommitSha &&
        r.status === 'acquired',
    );
    if (existing && fs.existsSync(path.join(existing.snapshotDir, '.snapshot-complete.json'))) {
      options.log?.(`[acquire] Reusing verified snapshot for ${fullName}@${existing.commitSha.slice(0, 10)}`);
      return existing;
    }
  }

  // 1. Fetch repo metadata from GitHub API
  const metaResp = await fetchJsonWithRateLimit<GitHubRepoApiMeta>(
    `https://api.github.com/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}`,
    config.apiTimeoutMs,
    options.log,
  );
  if (!metaResp.ok) {
    return {
      id: `${options.owner}__${options.repo}`,
      owner: options.owner,
      repo: options.repo,
      fullName,
      url: `https://github.com/${fullName}`,
      dataset: options.dataset,
      language: 'Unknown',
      license: 'Unknown',
      sizeKb: 0,
      stars: 0,
      updatedAt: '',
      defaultBranch: 'main',
      commitSha: options.pinnedCommitSha || '',
      acquiredAt: new Date().toISOString(),
      snapshotDir: '',
      archiveBytes: 0,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'failed',
      error: metaResp.error,
    };
  }

  const meta = metaResp.data;
  let commitSha = options.pinnedCommitSha || '';

  // 2. Resolve exact commit SHA of default branch if not pinned
  if (!commitSha) {
    const commitResp = await fetchJsonWithRateLimit<GitHubCommitApiMeta>(
      `https://api.github.com/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/commits/${encodeURIComponent(meta.default_branch)}`,
      config.apiTimeoutMs,
      options.log,
    );
    if (!commitResp.ok || !commitResp.data?.sha) {
      return {
        id: `${options.owner}__${options.repo}`,
        owner: options.owner,
        repo: options.repo,
        fullName: meta.full_name,
        url: meta.html_url,
        dataset: options.dataset,
        language: meta.language || 'Unknown',
        license: meta.license?.spdx_id || meta.license?.name || 'None',
        sizeKb: meta.size || 0,
        stars: meta.stargazers_count || 0,
        updatedAt: meta.updated_at || '',
        defaultBranch: meta.default_branch || 'main',
        commitSha: '',
        acquiredAt: new Date().toISOString(),
        snapshotDir: '',
        archiveBytes: 0,
        extractedFilesCount: 0,
        skippedEntriesCount: 0,
        skippedReasons: [],
        seed: options.seed,
        queryTag: options.queryTag,
        status: 'failed',
        error: commitResp.ok ? 'Missing commit SHA in response' : commitResp.error,
      };
    }
    commitSha = commitResp.data.sha;
  }

  const snapshotDir = path.join(
    config.snapshotsDir,
    makeSnapshotFolderName(options.owner, options.repo, commitSha),
  );
  const markerPath = path.join(snapshotDir, '.snapshot-complete.json');

  // Check resume marker on disk
  if (fs.existsSync(markerPath)) {
    const existing = manifest.repositories.find(
      (r) =>
        r.fullName.toLowerCase() === meta.full_name.toLowerCase() &&
        r.commitSha === commitSha &&
        r.status === 'acquired',
    );
    if (existing) {
      options.log?.(`[acquire] Snapshot already cached: ${meta.full_name}@${commitSha.slice(0, 10)}`);
      return existing;
    }
  }

  // 3. Download exact commit SHA snapshot ZIP from codeload.github.com
  const maxBytes =
    options.maxArchiveBytes ??
    (options.dataset === 'benchmark' ? config.maxBenchmarkArchiveBytes : config.maxArchiveBytes);
  const zipUrl = `https://codeload.github.com/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/zip/${encodeURIComponent(commitSha)}`;
  options.log?.(`[acquire] Downloading ${meta.full_name}@${commitSha.slice(0, 10)} ...`);

  let zipResp: Response;
  try {
    zipResp = await fetch(zipUrl, {
      headers: buildGitHubHeaders(false),
      signal: AbortSignal.timeout(config.downloadTimeoutMs),
    });
  } catch (err) {
    return {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: 0,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'failed',
      error: `Download timeout/error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!zipResp.ok) {
    return {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: 0,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'failed',
      error: `Archive download HTTP ${zipResp.status}`,
    };
  }

  const contentLength = Number(zipResp.headers.get('content-length') || 0);
  if (contentLength > maxBytes) {
    return {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: contentLength,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'skipped',
      error: `Archive size (${Math.round(contentLength / (1024 * 1024))} MB) exceeded evaluation limit (${Math.round(maxBytes / (1024 * 1024))} MB).`,
    };
  }

  const arrayBuffer = await zipResp.arrayBuffer();
  const buffer = Buffer.from(arrayBuffer);
  if (buffer.byteLength > maxBytes) {
    return {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: buffer.byteLength,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'skipped',
      error: `Downloaded archive (${Math.round(buffer.byteLength / (1024 * 1024))} MB) exceeded limit.`,
    };
  }

  // 4. Safe extraction with traversal/symlink/zip-bomb guards
  try {
    const extraction = await safelyExtractZipToDirectory(buffer, snapshotDir, {
      maxEntries: config.maxEntriesPerArchive,
      maxFileBytes: config.maxFileBytes,
      maxUncompressedBytes: config.maxUncompressedBytes,
    });

    const record: AcquiredRepositoryRecord = {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: buffer.byteLength,
      extractedFilesCount: extraction.extractedFilesCount,
      skippedEntriesCount: extraction.skippedEntriesCount,
      skippedReasons: extraction.skippedReasons,
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'acquired',
    };

    fs.writeFileSync(
      markerPath,
      JSON.stringify({ fullName: record.fullName, commitSha, acquiredAt: record.acquiredAt }, null, 2),
      'utf8',
    );

    const freshManifest = loadManifest(config.manifestPath);
    upsertManifestRecord(freshManifest, record);
    saveManifest(freshManifest, config.manifestPath);

    options.log?.(
      `[acquire] Acquired ${record.fullName}@${commitSha.slice(0, 10)} (${extraction.extractedFilesCount} text files, ${extraction.skippedEntriesCount} skipped)`,
    );
    return record;
  } catch (err) {
    return {
      id: makeSnapshotFolderName(options.owner, options.repo, commitSha),
      owner: options.owner,
      repo: options.repo,
      fullName: meta.full_name,
      url: meta.html_url,
      dataset: options.dataset,
      language: meta.language || 'Unknown',
      license: meta.license?.spdx_id || meta.license?.name || 'None',
      sizeKb: meta.size || 0,
      stars: meta.stargazers_count || 0,
      updatedAt: meta.updated_at || '',
      defaultBranch: meta.default_branch,
      commitSha,
      acquiredAt: new Date().toISOString(),
      snapshotDir,
      archiveBytes: buffer.byteLength,
      extractedFilesCount: 0,
      skippedEntriesCount: 0,
      skippedReasons: [],
      seed: options.seed,
      queryTag: options.queryTag,
      status: 'failed',
      error: `Safe extraction rejected archive: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Discover and acquire a reproducible random sample of real public GitHub repositories.
 * If repositories for the given seed already exist in manifest.json, reuses them first
 * so regression runs reproduce the exact same repositories and commit SHAs.
 */
export async function discoverAndAcquireRandomRepositories(options: {
  seed: number;
  targetCount: number;
  excludeFullNames?: Set<string>;
  config?: EvalLabConfig;
  log?: (msg: string) => void;
}): Promise<AcquiredRepositoryRecord[]> {
  const config = options.config ?? DEFAULT_EVAL_CONFIG;
  const exclude = new Set<string>(
    Array.from(options.excludeFullNames ?? []).map((n) => n.toLowerCase()),
  );

  // 1. Check manifest for already acquired random repos under this exact seed (reproducible resume)
  const manifest = loadManifest(config.manifestPath);
  const existingForSeed = manifest.repositories.filter(
    (r) =>
      r.dataset === 'random' &&
      r.seed === options.seed &&
      r.status === 'acquired' &&
      fs.existsSync(path.join(r.snapshotDir, '.snapshot-complete.json')),
  );

  const acquired: AcquiredRepositoryRecord[] = [];
  for (const rec of existingForSeed) {
    if (acquired.length >= options.targetCount) break;
    exclude.add(rec.fullName.toLowerCase());
    acquired.push(rec);
  }

  if (acquired.length >= options.targetCount) {
    options.log?.(
      `[discover] Reusing ${acquired.length} recorded random repositories for seed=${options.seed}`,
    );
    return acquired;
  }

  // 2. Discover additional repos via GitHub Search API with deterministic seeded shuffling
  const candidatesByTag: { tag: string; items: GitHubRepoApiMeta[]; target: number }[] = [];

  for (let qi = 0; qi < DEFAULT_DISCOVERY_QUERIES.length; qi++) {
    const q = DEFAULT_DISCOVERY_QUERIES[qi];
    const searchUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(q.query)}&sort=updated&order=desc&per_page=${q.perPage}`;
    const resp = await fetchJsonWithRateLimit<{ items?: GitHubRepoApiMeta[] }>(
      searchUrl,
      config.apiTimeoutMs,
      options.log,
    );
    if (!resp.ok) {
      options.log?.(`[discover] Query "${q.tag}" skipped: ${resp.error}`);
      if (resp.status === 403) break; // Respect rate limits strictly
      continue;
    }

    const filtered = (resp.data.items || []).filter((item) => {
      if (!item || !item.full_name) return false;
      if (item.archived || item.fork || item.disabled || item.is_template) return false;
      if (item.size < 30 || item.size > 12_000) return false;
      if (exclude.has(item.full_name.toLowerCase())) return false;
      const nameAndDesc = `${item.full_name} ${item.description || ''}`;
      if (EXCLUDED_NAME_OR_DESC_RE.test(nameAndDesc)) return false;
      return true;
    });

    const shuffled = seededShuffle(filtered, options.seed + qi * 997);
    candidatesByTag.push({ tag: q.tag, items: shuffled, target: q.targetCount });
  }

  // Round-robin across ecosystem tags so the sample stays genuinely diverse
  const picked: { item: GitHubRepoApiMeta; tag: string }[] = [];
  const perTagPicked = new Map<string, number>();
  let progress = true;

  while (acquired.length + picked.length < options.targetCount && progress) {
    progress = false;
    for (const bucket of candidatesByTag) {
      if (acquired.length + picked.length >= options.targetCount) break;
      const used = perTagPicked.get(bucket.tag) || 0;
      if (used >= bucket.target) continue;
      while (bucket.items.length > 0) {
        const next = bucket.items.shift()!;
        const lower = next.full_name.toLowerCase();
        if (exclude.has(lower)) continue;
        exclude.add(lower);
        picked.push({ item: next, tag: bucket.tag });
        perTagPicked.set(bucket.tag, used + 1);
        progress = true;
        break;
      }
    }
  }

  // Fill any remainder from remaining shuffled candidates
  if (acquired.length + picked.length < options.targetCount) {
    for (const bucket of candidatesByTag) {
      while (bucket.items.length > 0 && acquired.length + picked.length < options.targetCount) {
        const next = bucket.items.shift()!;
        const lower = next.full_name.toLowerCase();
        if (exclude.has(lower)) continue;
        exclude.add(lower);
        picked.push({ item: next, tag: bucket.tag });
      }
    }
  }

  // Acquire with bounded concurrency (max 2)
  const queue = [...picked];
  const workers = Array.from({ length: Math.min(config.maxConcurrentDownloads, Math.max(1, queue.length)) }, async () => {
    while (queue.length > 0) {
      const next = queue.shift();
      if (!next) break;
      const [owner, repo] = next.item.full_name.split('/');
      const rec = await acquireRepositoryAtCommit({
        owner,
        repo,
        dataset: 'random',
        seed: options.seed,
        queryTag: next.tag,
        config,
        log: options.log,
      });
      if (rec.status === 'acquired' && rec.extractedFilesCount >= 3) {
        acquired.push(rec);
      } else {
        options.log?.(
          `[discover] Excluded ${rec.fullName}: status=${rec.status}, files=${rec.extractedFilesCount} ${rec.error ? `(${rec.error})` : ''}`,
        );
      }
    }
  });
  await Promise.all(workers);

  const finalManifest = loadManifest(config.manifestPath);
  finalManifest.randomSeed = options.seed;
  saveManifest(finalManifest, config.manifestPath);

  return acquired;
}

/**
 * Load a safe extracted snapshot directory into Sentinel's production IngestionResult contract.
 * Enforces identical file/size ceilings as Sentinel's safeIngest pipeline without loading binaries.
 */
export function loadSnapshotAsIngestionResult(
  record: AcquiredRepositoryRecord,
  config: EvalLabConfig = DEFAULT_EVAL_CONFIG,
): IngestionResult {
  const rootDir = path.resolve(record.snapshotDir);
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Snapshot directory does not exist: ${rootDir}`);
  }

  const files: IngestedFile[] = [];
  const skippedReasonCounts = new Map<string, number>();
  let totalFilesSeen = 0;
  let skippedFiles = 0;
  let totalBytes = 0;

  const recordSkip = (reason: string) => {
    skippedFiles++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  const candidates: Array<{ fullPath: string; normalized: string }> = [];

  const walkDir = (currentDir: string) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    // Sort deterministically across Windows/Linux filesystems
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.name === '.snapshot-complete.json') continue;
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isSymbolicLink()) {
        totalFilesSeen++;
        recordSkip('Symbolic link skipped for security');
        continue;
      }
      if (entry.isDirectory()) {
        const relDir = path.relative(rootDir, fullPath).replace(/\\/g, '/');
        const dirDecision = classifyPathForIngestion(`${relDir}/placeholder.js`);
        if (!dirDecision.accepted && dirDecision.category === 'ignored_dir') {
          recordSkip(dirDecision.reason);
          continue;
        }
        walkDir(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;

      totalFilesSeen++;
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      const sanitized = sanitizeRelativePath(relPath);
      if (!sanitized.ok) {
        recordSkip('Unsafe path rejected');
        continue;
      }

      const decision = classifyPathForIngestion(sanitized.normalized);
      if (!decision.accepted) {
        recordSkip(decision.reason);
        continue;
      }

      candidates.push({ fullPath, normalized: sanitized.normalized });
    }
  };

  walkDir(rootDir);

  candidates.sort((a, b) => {
    const prioDiff =
      computeIngestionPriority(a.normalized) - computeIngestionPriority(b.normalized);
    return prioDiff !== 0 ? prioDiff : a.normalized.localeCompare(b.normalized);
  });

  for (const { fullPath, normalized } of candidates) {
    if (files.length >= config.maxFilesPerRepo) {
      recordSkip(`Exceeded ${config.maxFilesPerRepo} analyzable files limit`);
      continue;
    }

    const stat = fs.statSync(fullPath);
    if (stat.size > config.maxFileBytes) {
      recordSkip('File exceeded 1.5 MB single-file analysis limit');
      continue;
    }

    const buf = fs.readFileSync(fullPath);
    if (looksLikeBinaryBytes(buf)) {
      recordSkip('Binary file skipped (content signature)');
      continue;
    }

    totalBytes += buf.byteLength;
    if (totalBytes > config.maxUncompressedBytes) {
      recordSkip('Exceeded total uncompressed analysis limit');
      break;
    }

    files.push({
      path: normalized,
      content: buf.toString('utf8'),
      size: buf.byteLength,
    });
  }

  return {
    projectName: record.fullName,
    sourceType: 'github',
    sourceLabel: `${record.url}@${record.commitSha.slice(0, 12)}`,
    files,
    totalFilesSeen: Math.max(totalFilesSeen, record.extractedFilesCount + record.skippedEntriesCount),
    skippedFiles: skippedFiles + record.skippedEntriesCount,
    skippedReasons: [
      ...record.skippedReasons.map((r) => `archive: ${r}`),
      ...Array.from(skippedReasonCounts.entries()).map(([r, c]) => `${r} (${c})`),
    ],
    totalBytes,
  };
}
