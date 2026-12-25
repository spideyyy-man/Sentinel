import type {
  AdvisoryMetadata,
  EngineStatus,
  FindingReference,
  IngestedFile,
  ScanMode,
  Severity,
} from '../../shared/types';
import { buildCodeEvidence } from './evidenceHelper';
import { isNotShipped } from './filePurpose';
import type { RawDetection } from './layer1ConfigSecrets';
import { getRulePerspectives } from './threatMappingRegistry';

export interface ResolvedDependency {
  name: string;
  resolvedVersion: string;
  rawSpec: string;
  dependencyType: 'direct' | 'transitive';
  isDev: boolean;
  sourceFile: IngestedFile;
  line: number;
  lockfileSource?: string;
}

export interface LockfileParseResult {
  kind: 'package-lock.json' | 'pnpm-lock.yaml' | 'yarn.lock';
  file: IngestedFile;
  status: 'parsed' | 'malformed' | 'unsupported';
  reason?: string;
  dependencies: ResolvedDependency[];
}

export interface OsvQueryOptions {
  fetchImpl?: typeof fetch;
  bypassCache?: boolean;
  allowOfflineFallback?: boolean;
  retryDelayMs?: number;
  signal?: AbortSignal;
  offlineMode?: boolean;
}

interface OsvVulnDetail {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  severity?: { type: string; score: string }[];
  affected?: {
    package?: { name?: string; ecosystem?: string };
    ranges?: {
      type?: string;
      events?: { introduced?: string; fixed?: string; last_affected?: string }[];
    }[];
  }[];
  references?: { type?: string; url?: string }[];
}

const BACKEND_ONLY_DEPS = new Set(['express', 'pg', 'multer', 'cors', 'jsonwebtoken', 'mongoose']);
const FRONTEND_COMMON_DEPS = new Set([
  'react',
  'react-dom',
  'react-router',
  'react-router-dom',
  'vue',
  'next',
  'lodash',
  'axios',
  'dompurify',
  'marked',
  'moment',
  'jquery',
]);

// Minimal deterministic offline baseline ONLY used when the live OSV.dev host is unreachable at network level
const VERIFIED_KNOWN_NPM_ADVISORIES: Record<
  string,
  { maxAffected: string; id: string; severity: Severity; summary: string; fixedIn: string }[]
> = {
  lodash: [
    {
      maxAffected: '4.17.20',
      id: 'GHSA-35jh-r3h4-6jhm',
      severity: 'High',
      summary: 'Command Injection and Prototype Pollution in lodash < 4.17.21',
      fixedIn: '4.17.21',
    },
  ],
  express: [
    {
      maxAffected: '4.19.1',
      id: 'GHSA-rv95-896h-c2vc',
      severity: 'Medium',
      summary: 'Express.js Open Redirect in malformed URLs (< 4.19.2)',
      fixedIn: '4.19.2',
    },
  ],
  jsonwebtoken: [
    {
      maxAffected: '8.5.1',
      id: 'GHSA-27h2-hvpr-p74q',
      severity: 'High',
      summary: 'Insecure key retrieval / unrestricted key type in jsonwebtoken <= 8.5.1',
      fixedIn: '9.0.0',
    },
  ],
};

// Bounded in-memory LRU cache for /v1/vulns/:id detail responses across scans
const MAX_VULN_DETAIL_CACHE_ENTRIES = 500;
const vulnDetailCache = new Map<string, OsvVulnDetail>();

function setCachedVulnDetail(vulnId: string, detail: OsvVulnDetail): void {
  if (vulnDetailCache.has(vulnId)) {
    vulnDetailCache.delete(vulnId);
  }
  vulnDetailCache.set(vulnId, detail);
  while (vulnDetailCache.size > MAX_VULN_DETAIL_CACHE_ENTRIES) {
    const oldestKey = vulnDetailCache.keys().next().value;
    if (oldestKey) vulnDetailCache.delete(oldestKey);
    else break;
  }
}

function buildCombinedSignal(timeoutMs: number, parentSignal?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!parentSignal) return timeoutSignal;
  return AbortSignal.any([parentSignal, timeoutSignal]);
}

const EXACT_SEMVER_RE = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

export function extractExactPinnedVersion(rawSpec: string): string | null {
  const trimmed = rawSpec.trim();
  const match = trimmed.match(EXACT_SEMVER_RE);
  return match ? match[1] : null;
}

function compareSemver(a: string, b: string): number {
  const pa = a.split('-')[0].split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('-')[0].split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

function findLineContaining(lines: string[], needle: string, fallback = 1): number {
  const idx = lines.findIndex((l) => l.includes(needle));
  return idx >= 0 ? idx + 1 : fallback;
}

function directoryOf(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? '' : filePath.slice(0, idx);
}

function extractNameFromNodeModulesKey(pkgPath: string): string | null {
  const marker = 'node_modules/';
  const lastIdx = pkgPath.lastIndexOf(marker);
  if (lastIdx === -1) return null;
  const remainder = pkgPath.slice(lastIdx + marker.length).trim();
  return remainder.length > 0 ? remainder : null;
}

export function parsePackageLockJson(
  lockFile: IngestedFile,
  directDepNames: Set<string>,
): LockfileParseResult {
  let parsed: {
    lockfileVersion?: unknown;
    packages?: Record<string, { name?: string; version?: string; dev?: boolean }>;
    dependencies?: Record<string, { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }>;
  };

  try {
    parsed = JSON.parse(lockFile.content);
  } catch {
    return {
      kind: 'package-lock.json',
      file: lockFile,
      status: 'malformed',
      reason: `Could not parse ${lockFile.path} as valid JSON.`,
      dependencies: [],
    };
  }

  if (!parsed || typeof parsed !== 'object') {
    return {
      kind: 'package-lock.json',
      file: lockFile,
      status: 'malformed',
      reason: `${lockFile.path} does not contain a JSON object.`,
      dependencies: [],
    };
  }

  const lfVersion = Number(parsed.lockfileVersion);
  if (!Number.isFinite(lfVersion) || ![1, 2, 3].includes(lfVersion)) {
    return {
      kind: 'package-lock.json',
      file: lockFile,
      status: 'unsupported',
      reason: `Unsupported package-lock.json lockfileVersion (${String(parsed.lockfileVersion ?? 'missing')}); supported versions are 1, 2, and 3.`,
      dependencies: [],
    };
  }

  const lines = lockFile.content.split(/\r?\n/);
  const dedup = new Map<string, ResolvedDependency>();

  if (lfVersion >= 2 && parsed.packages && typeof parsed.packages === 'object') {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (!pkgPath || pkgPath === '') continue;
      if (!meta || typeof meta.version !== 'string') continue;
      const version = extractExactPinnedVersion(meta.version);
      if (!version) continue;
      const pkgName = meta.name || extractNameFromNodeModulesKey(pkgPath);
      if (!pkgName) continue;

      const isTopLevelNodeModules =
        pkgPath.startsWith('node_modules/') &&
        !pkgPath.slice('node_modules/'.length).includes('node_modules/');
      const isDirect = directDepNames.size > 0 ? directDepNames.has(pkgName) && isTopLevelNodeModules : isTopLevelNodeModules;

      const key = `${pkgName}@${version}`;
      const existing = dedup.get(key);
      if (!existing || (isDirect && existing.dependencyType === 'transitive')) {
        dedup.set(key, {
          name: pkgName,
          resolvedVersion: version,
          rawSpec: version,
          dependencyType: isDirect ? 'direct' : 'transitive',
          isDev: Boolean(meta.dev),
          sourceFile: lockFile,
          line: findLineContaining(lines, `"${pkgPath}"`),
          lockfileSource: lockFile.path,
        });
      }
    }
  } else if (parsed.dependencies && typeof parsed.dependencies === 'object') {
    const walkV1 = (
      map: Record<string, { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }>,
      depth: number,
    ) => {
      for (const [name, meta] of Object.entries(map)) {
        if (!meta || typeof meta !== 'object') continue;
        if (typeof meta.version === 'string') {
          const version = extractExactPinnedVersion(meta.version);
          if (version) {
            const isDirect = depth === 0 && (directDepNames.size === 0 || directDepNames.has(name));
            const key = `${name}@${version}`;
            const existing = dedup.get(key);
            if (!existing || (isDirect && existing.dependencyType === 'transitive')) {
              dedup.set(key, {
                name,
                resolvedVersion: version,
                rawSpec: version,
                dependencyType: isDirect ? 'direct' : 'transitive',
                isDev: Boolean(meta.dev),
                sourceFile: lockFile,
                line: findLineContaining(lines, `"${name}"`),
                lockfileSource: lockFile.path,
              });
            }
          }
        }
        if (meta.dependencies && typeof meta.dependencies === 'object') {
          walkV1(
            meta.dependencies as Record<
              string,
              { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }
            >,
            depth + 1,
          );
        }
      }
    };
    walkV1(parsed.dependencies, 0);
  } else {
    return {
      kind: 'package-lock.json',
      file: lockFile,
      status: 'malformed',
      reason: `${lockFile.path} contains neither "packages" nor "dependencies" sections.`,
      dependencies: [],
    };
  }

  return {
    kind: 'package-lock.json',
    file: lockFile,
    status: 'parsed',
    dependencies: Array.from(dedup.values()),
  };
}

function parsePnpmPackageHeader(rawKey: string): { name: string; version: string } | null {
  // Strip outer quotes and trailing colon
  let key = rawKey.trim().replace(/:$/, '').trim();
  if ((key.startsWith("'") && key.endsWith("'")) || (key.startsWith('"') && key.endsWith('"'))) {
    key = key.slice(1, -1);
  }
  // Remove leading slash (pnpm v6)
  if (key.startsWith('/')) key = key.slice(1);
  // Strip peer dependency suffix e.g. (react@18.2.0) or _react@18.2.0
  const parenIdx = key.indexOf('(');
  if (parenIdx !== -1) key = key.slice(0, parenIdx);
  // "_" is legal in package names (string_decoder, @types/babel__core); only strip it after the version.
  key = key.replace(/([@/]\d+\.\d+\.\d+[^_]*)_.*$/, '$1');

  // Supports @scope/pkg@1.2.3, pkg@1.2.3, and legacy @scope/pkg/1.2.3 or pkg/1.2.3
  const atIdx = key.lastIndexOf('@');
  if (atIdx > 0) {
    const name = key.slice(0, atIdx);
    const version = extractExactPinnedVersion(key.slice(atIdx + 1));
    if (name && version) return { name, version };
  }
  const slashIdx = key.lastIndexOf('/');
  if (slashIdx > 0) {
    const name = key.slice(0, slashIdx);
    const version = extractExactPinnedVersion(key.slice(slashIdx + 1));
    if (name && version) return { name, version };
  }
  return null;
}

export function parsePnpmLockYaml(
  lockFile: IngestedFile,
  directDepNames: Set<string>,
): LockfileParseResult {
  const content = lockFile.content;
  const lines = content.split(/\r?\n/);

  const versionMatch = content.match(/^lockfileVersion:\s*['"]?([0-9]+(?:\.[0-9]+)?)['"]?/m);
  if (!versionMatch) {
    return {
      kind: 'pnpm-lock.yaml',
      file: lockFile,
      status: 'malformed',
      reason: `${lockFile.path} is missing a valid lockfileVersion header.`,
      dependencies: [],
    };
  }

  const majorVersion = parseInt(versionMatch[1].split('.')[0], 10);
  if (![5, 6, 9].includes(majorVersion)) {
    return {
      kind: 'pnpm-lock.yaml',
      file: lockFile,
      status: 'unsupported',
      reason: `Unsupported pnpm-lock.yaml lockfileVersion "${versionMatch[1]}"; supported major versions are 6 and 9.`,
      dependencies: [],
    };
  }

  // Locate `packages:` top-level section
  let inPackages = false;
  const dedup = new Map<string, ResolvedDependency>();
  let currentKey: string | null = null;
  let currentDev = false;
  let currentLine = 1;

  const commitCurrent = () => {
    if (!currentKey) return;
    const parsedPkg = parsePnpmPackageHeader(currentKey);
    if (parsedPkg) {
      const k = `${parsedPkg.name}@${parsedPkg.version}`;
      const isDirect = directDepNames.has(parsedPkg.name);
      if (!dedup.has(k)) {
        dedup.set(k, {
          name: parsedPkg.name,
          resolvedVersion: parsedPkg.version,
          rawSpec: parsedPkg.version,
          dependencyType: isDirect ? 'direct' : 'transitive',
          isDev: currentDev,
          sourceFile: lockFile,
          line: currentLine,
          lockfileSource: lockFile.path,
        });
      }
    }
    currentKey = null;
    currentDev = false;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Top-level YAML section (indent 0)
    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      commitCurrent();
      inPackages = /^packages:\s*$/.test(trimmed);
      continue;
    }

    if (!inPackages) continue;

    // Level-1 package key (indent 2 spaces)
    const indentMatch = line.match(/^( +)(.*)$/);
    if (!indentMatch) continue;
    const indent = indentMatch[1].length;
    const body = indentMatch[2];

    if (indent === 2 && body.endsWith(':')) {
      commitCurrent();
      currentKey = body;
      currentLine = i + 1;
      currentDev = false;
    } else if (indent > 2 && currentKey) {
      if (/^dev:\s*true\b/.test(body)) {
        currentDev = true;
      }
    }
  }
  commitCurrent();

  if (dedup.size === 0 && /packages:\s*/.test(content)) {
    return {
      kind: 'pnpm-lock.yaml',
      file: lockFile,
      status: 'malformed',
      reason: `${lockFile.path} has a packages section but no parseable resolved package entries.`,
      dependencies: [],
    };
  }

  return {
    kind: 'pnpm-lock.yaml',
    file: lockFile,
    status: 'parsed',
    dependencies: Array.from(dedup.values()),
  };
}

function extractYarnPackageName(headerLine: string): string | null {
  // Handle single or comma-separated descriptors:
  // Classic: lodash@^4.17.15, lodash@~4.17.15:  OR  "@scope/pkg@^1.0.0":
  // Berry:   "lodash@npm:^4.17.15":  OR  "@scope/pkg@npm:^1.0.0":
  const cleaned = headerLine.trim().replace(/:$/, '');
  const firstDescriptor = cleaned.split(',')[0].trim().replace(/^["']|["']$/g, '');
  if (!firstDescriptor || firstDescriptor === '__metadata') return null;
  // Local workspace packages are not registry packages.
  if (firstDescriptor.includes('@workspace:')) return null;

  // Strip @npm: / @patch: / @workspace: protocol specifier
  const npmProtoIdx = firstDescriptor.indexOf('@npm:');
  if (npmProtoIdx > 0) {
    // Alias "alias@npm:real@range" installs "real".
    const target = firstDescriptor.slice(npmProtoIdx + '@npm:'.length);
    const targetAt = target.lastIndexOf('@');
    if (targetAt > 0) return target.slice(0, targetAt);
    return firstDescriptor.slice(0, npmProtoIdx);
  }

  // For scoped packages (@scope/name@range), find '@' after index 0
  const searchFrom = firstDescriptor.startsWith('@') ? 1 : 0;
  const atIdx = firstDescriptor.indexOf('@', searchFrom);
  if (atIdx <= 0) return null;
  return firstDescriptor.slice(0, atIdx);
}

export function parseYarnLock(
  lockFile: IngestedFile,
  directDepNames: Set<string>,
): LockfileParseResult {
  const content = lockFile.content;
  const lines = content.split(/\r?\n/);

  // Detect Yarn Berry __metadata version
  const metaVersionMatch = content.match(/__metadata:\s*\r?\n\s+version:\s*(\d+)/);
  if (metaVersionMatch) {
    const berryVersion = parseInt(metaVersionMatch[1], 10);
    if (berryVersion < 4 || berryVersion > 9) {
      return {
        kind: 'yarn.lock',
        file: lockFile,
        status: 'unsupported',
        reason: `Unsupported yarn.lock Berry metadata version (${berryVersion}); supported versions are 4–9.`,
        dependencies: [],
      };
    }
  }

  const dedup = new Map<string, ResolvedDependency>();
  let currentName: string | null = null;
  let currentLine = 1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      if (trimmed.endsWith(':')) {
        currentName = extractYarnPackageName(trimmed);
        currentLine = i + 1;
      } else {
        currentName = null;
      }
      continue;
    }

    if (currentName) {
      // Classic: `  version "4.17.15"`  |  Berry: `  version: 4.17.15` or `  version: "4.17.15"`
      const verMatch = trimmed.match(/^version:?\s+["']?([^"'\s]+)["']?/);
      if (verMatch) {
        const version = extractExactPinnedVersion(verMatch[1]);
        if (version) {
          const key = `${currentName}@${version}`;
          if (!dedup.has(key)) {
            dedup.set(key, {
              name: currentName,
              resolvedVersion: version,
              rawSpec: version,
              dependencyType: directDepNames.has(currentName) ? 'direct' : 'transitive',
              isDev: false,
              sourceFile: lockFile,
              line: currentLine,
              lockfileSource: lockFile.path,
            });
          }
        }
        currentName = null;
      }
    }
  }

  if (dedup.size === 0 && content.trim().length > 0) {
    return {
      kind: 'yarn.lock',
      file: lockFile,
      status: 'malformed',
      reason: `${lockFile.path} could not be parsed into valid Yarn dependency entries.`,
      dependencies: [],
    };
  }

  return {
    kind: 'yarn.lock',
    file: lockFile,
    status: 'parsed',
    dependencies: Array.from(dedup.values()),
  };
}

function mapCvssScoreToSeverity(scoreStr: string): Severity | null {
  const numeric = parseFloat(scoreStr);
  if (Number.isFinite(numeric)) {
    if (numeric >= 9.0) return 'Critical';
    if (numeric >= 7.0) return 'High';
    if (numeric >= 4.0) return 'Medium';
    return 'Low';
  }
  return null;
}

function mapOsvSeverity(vuln: OsvVulnDetail): Severity {
  const dbSev = vuln.database_specific?.severity?.toUpperCase();
  if (dbSev === 'CRITICAL') return 'Critical';
  if (dbSev === 'HIGH') return 'High';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'Medium';
  if (dbSev === 'LOW') return 'Low';
  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      const mapped = mapCvssScoreToSeverity(s.score);
      if (mapped) return mapped;
    }
  }
  return 'High';
}

function extractRangesAndFixes(
  vuln: OsvVulnDetail,
  pkgName: string,
): { affectedRanges: string[]; fixedVersions: string[] } {
  const affectedRanges: string[] = [];
  const fixedVersions: string[] = [];

  for (const aff of vuln.affected || []) {
    if (aff.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) {
      continue;
    }
    for (const range of aff.ranges || []) {
      const parts: string[] = [];
      for (const ev of range.events || []) {
        if (ev.introduced) parts.push(`>= ${ev.introduced}`);
        if (ev.fixed) {
          parts.push(`< ${ev.fixed}`);
          if (!fixedVersions.includes(ev.fixed)) fixedVersions.push(ev.fixed);
        }
        if (ev.last_affected) parts.push(`<= ${ev.last_affected}`);
      }
      if (parts.length > 0) {
        const expr = parts.join(', ');
        if (!affectedRanges.includes(expr)) affectedRanges.push(expr);
      }
    }
  }

  return { affectedRanges, fixedVersions };
}

async function fetchWithRetry(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  retryDelayMs: number,
  maxRetries = 2,
): Promise<Response> {
  let attempt = 0;
  let lastResp: Response | null = null;
  while (attempt <= maxRetries) {
    const resp = await fetchImpl(url, init);
    if (resp.status !== 429 && resp.status !== 503) {
      return resp;
    }
    lastResp = resp;
    attempt++;
    if (attempt <= maxRetries) {
      const retryAfterHeader = resp.headers.get('retry-after');
      const retrySec = retryAfterHeader ? parseInt(retryAfterHeader, 10) : NaN;
      const delay = Number.isFinite(retrySec)
        ? Math.min(retrySec * 1000, retryDelayMs * 4)
        : retryDelayMs * attempt;
      if (delay > 0) {
        await new Promise((r) => setTimeout(r, delay));
      }
    }
  }
  return lastResp!;
}

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await worker(items[idx]);
    }
  });
  await Promise.all(runners);
  return results;
}

export async function runLayer4Dependencies(
  files: IngestedFile[],
  mode: ScanMode,
  options?: OsvQueryOptions,
): Promise<{
  detections: RawDetection[];
  filesAnalyzed: number;
  osvStatus: EngineStatus;
  osvNote: string;
  resolvedPackageCount: number;
  unresolvedRangeCount: number;
  lockfileIssues: string[];
}> {
  const fetchImpl = options?.fetchImpl || fetch;
  const bypassCache = Boolean(options?.bypassCache);
  const allowOfflineFallback = options?.allowOfflineFallback ?? true;
  const retryDelayMs = options?.retryDelayMs ?? 250;
  const parentSignal = options?.signal;
  const offlineMode =
    options?.offlineMode ?? process.env.SENTINEL_OFFLINE_MODE === 'true';

  const detections: RawDetection[] = [];
  const pkgFiles = files.filter((f) => {
    const base = f.path.toLowerCase().split('/').pop() || '';
    return base === 'package.json';
  });

  if (pkgFiles.length === 0) {
    return {
      detections: [],
      filesAnalyzed: 0,
      osvStatus: 'skipped',
      osvNote: 'No package.json file found in project.',
      resolvedPackageCount: 0,
      unresolvedRangeCount: 0,
      lockfileIssues: [],
    };
  }

  let filesAnalyzed = 0;
  let unresolvedRangeCount = 0;
  const unresolvedRangeNames: string[] = [];
  const lockfileIssues: string[] = [];
  const queryDeps: ResolvedDependency[] = [];
  let hadValidLockfile = false;
  const LOCKFILE = /^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|deno\.lock)$/i;
  const lockedDirs = new Set(files.filter((f) => LOCKFILE.test(f.path.split('/').pop() ?? '')).map((f) => directoryOf(f.path)));
  // shortcut: the workspace globs are not matched, so a package left out of them counts as locked.
  const workspaceDirs = new Set(files.filter((f) => /(?:^|\/)pnpm-workspace\.yaml$/.test(f.path) || (/(?:^|\/)package\.json$/.test(f.path) && /"workspaces"\s*:/.test(f.content))).map((f) => directoryOf(f.path)));
  const isLocked = (dir: string) => {
    if (lockedDirs.has(dir)) return true;
    for (let up = dir; up; ) {
      up = directoryOf(up);
      if (lockedDirs.has(up) && workspaceDirs.has(up)) return true;
    }
    return false;
  };
  const ownPackages = new Set(pkgFiles.map((f) => /"name"\s*:\s*"([^"]+)"/.exec(f.content)?.[1]));
  let missingLock: RawDetection | undefined;

  for (const pkgFile of pkgFiles) {
    filesAnalyzed++;
    let parsed: {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };

    try {
      parsed = JSON.parse(pkgFile.content);
    } catch {
      lockfileIssues.push(`Could not parse ${pkgFile.path}; its dependencies were not checked.`);
      detections.push({
        ruleId: 'SC-MALFORMED-PACKAGE-JSON',
        vulnFamily: `corrupted-manifest-${pkgFile.path}`,
        title: `Malformed JSON in ${pkgFile.path}`,
        description: `Could not parse ${pkgFile.path} as valid JSON; dependency vulnerability checks could not be completed for this file.`,
        vulnerabilityCategory: 'Dependency Manifest Integrity',
        severity: 'Informational',
        confidence: 'High',
        verificationStatus: 'Needs Review',
        verificationRationale: 'JSON parser threw a syntax error reading package.json.',
        engine: 'Layer 4 — Dependency Intelligence',
        file: pkgFile.path,
        line: 1,
        evidence: buildCodeEvidence(pkgFile, 1, 'Layer 4 — Dependency Intelligence'),
        perspectives: [
          { perspective: 'supply_chain', categoryCode: 'SC-04', categoryName: 'Lockfile & Dependency Integrity' },
        ],
        userFriendlyExplanation:
          'Your `package.json` contains invalid JSON syntax, which prevented Sentinel from checking its packages.',
        technicalExplanation: 'Manifest parsing failed before dependency extraction.',
        attackScenario: 'Corrupted manifests prevent reproducible installs and automated CVE auditing.',
        potentialImpact: 'Reduced visibility into third-party dependency vulnerabilities.',
        recommendedRemediation: 'Fix the JSON syntax error in `package.json` and re-run the scan.',
        verificationMethod: 'Run `node -e "JSON.parse(require(\'fs\').readFileSync(\'package.json\',\'utf8\'))"` without errors.',
        references: [],
        affectedComponents: ['Package Manifest'],
      });
      continue;
    }

    const lines = pkgFile.content.split(/\r?\n/);
    const pkgDir = directoryOf(pkgFile.path);
    const directDepNames = new Set<string>();
    const rawManifestEntries: { name: string; rawSpec: string; isDev: boolean; line: number }[] = [];

    const collectManifest = (map: Record<string, string> | undefined, isDev: boolean) => {
      if (!map || typeof map !== 'object') return;
      for (const [name, rawSpec] of Object.entries(map)) {
        if (typeof rawSpec !== 'string') continue;
        if (mode === 'frontend' && !FRONTEND_COMMON_DEPS.has(name) && !name.startsWith('@types/')) {
          if (BACKEND_ONLY_DEPS.has(name)) continue;
        }
        directDepNames.add(name);
        const line = findLineContaining(lines, `"${name}"`);
        rawManifestEntries.push({ name, rawSpec, isDev, line });

        // With a lockfile the range is resolved once and stays put; a package of this repository is not downloaded.
        if (/^(?:\*|latest)$/i.test(rawSpec.trim()) && !isLocked(pkgDir) && !ownPackages.has(name) && !isNotShipped(pkgFile.path)) {
          detections.push({
            ruleId: 'SC-WILDCARD-VERSION',
            vulnFamily: `wildcard-dependency-version-${name}`,
            title: `Unpinned Wildcard Version Range for "${name}" (${rawSpec})`,
            description: `Dependency "${name}" uses an unconstrained version specifier ("${rawSpec}").`,
            vulnerabilityCategory: 'Supply Chain Integrity',
            cweId: 'CWE-1104',
            severity: 'Low',
            confidence: 'Medium',
            verificationStatus: 'Confirmed',
            verificationRationale: 'Confirmed directly from package.json dependency specification.',
            engine: 'Layer 4 — Dependency Intelligence',
            file: pkgFile.path,
            line,
            evidence: buildCodeEvidence(pkgFile, line, 'Layer 4 — Dependency Intelligence'),
            perspectives: [
              { perspective: 'supply_chain', categoryCode: 'SC-04', categoryName: 'Lockfile & Dependency Integrity' },
            ],
            userFriendlyExplanation: 'Using `*` or `latest` pulls arbitrary future versions without review.',
            technicalExplanation: 'Unpinned semver ranges break reproducible builds and increase exposure to compromised releases.',
            attackScenario: 'A newly published malicious or breaking release is pulled automatically during CI installation.',
            potentialImpact: 'Unverified third-party code entering production builds.',
            recommendedRemediation: 'Pin the package to a specific semver range and commit a lockfile.',
            verificationMethod: 'Check package.json for explicit semver versions.',
            references: [{ standard: 'CWE', id: 'CWE-1104', label: 'Use of Unmaintained Third Party Components' }],
            affectedComponents: [`Dependency: ${name}`],
          });
        }
      }
    };

    collectManifest(parsed.dependencies, false);
    if (mode !== 'frontend') {
      collectManifest(parsed.devDependencies, true);
    }

    // Locate sibling lockfile in the same directory (preferred) or root lockfile
    const findSiblingLockfile = (filename: string) =>
      files.find((f) => {
        const lower = f.path.toLowerCase();
        const expected = pkgDir ? `${pkgDir.toLowerCase()}/${filename}` : filename;
        return lower === expected;
      });

    const pkgLock = findSiblingLockfile('package-lock.json');
    const pnpmLock = findSiblingLockfile('pnpm-lock.yaml');
    const yarnLock = findSiblingLockfile('yarn.lock');

    let parsedLock: LockfileParseResult | null = null;
    if (pkgLock) {
      filesAnalyzed++;
      parsedLock = parsePackageLockJson(pkgLock, directDepNames);
    } else if (pnpmLock) {
      filesAnalyzed++;
      parsedLock = parsePnpmLockYaml(pnpmLock, directDepNames);
    } else if (yarnLock) {
      filesAnalyzed++;
      parsedLock = parseYarnLock(yarnLock, directDepNames);
    }

    if (parsedLock && parsedLock.status === 'parsed') {
      hadValidLockfile = true;
      for (const dep of parsedLock.dependencies) {
        if (mode === 'frontend' && (dep.isDev || BACKEND_ONLY_DEPS.has(dep.name))) {
          continue;
        }
        queryDeps.push(dep);
      }
    } else {
      if (parsedLock && (parsedLock.status === 'malformed' || parsedLock.status === 'unsupported')) {
        const issueMsg = parsedLock.reason || `${parsedLock.file.path} could not be parsed.`;
        lockfileIssues.push(issueMsg);
        detections.push({
          ruleId: parsedLock.status === 'malformed' ? 'SC-MALFORMED-LOCKFILE' : 'SC-UNSUPPORTED-LOCKFILE',
          vulnFamily: `lockfile-issue-${parsedLock.file.path}`,
          title:
            parsedLock.status === 'malformed'
              ? `Malformed Dependency Lockfile (${parsedLock.file.path})`
              : `Unsupported Lockfile Format (${parsedLock.file.path})`,
          description: `${issueMsg} Transitive dependency resolution was skipped and only exact pinned package.json versions could be queried.`,
          vulnerabilityCategory: 'Dependency Integrity',
          cweId: 'CWE-353',
          owaspCategory: 'A08:2021 Software and Data Integrity Failures',
          severity: 'Low',
          confidence: 'High',
          verificationStatus: 'Needs Review',
          verificationRationale: issueMsg,
          engine: 'Layer 4 — Dependency Intelligence',
          file: parsedLock.file.path,
          line: 1,
          evidence: buildCodeEvidence(parsedLock.file, 1, 'Layer 4 — Dependency Intelligence'),
          perspectives: [
            { perspective: 'supply_chain', categoryCode: 'SC-04', categoryName: 'Lockfile & Dependency Integrity' },
          ],
          userFriendlyExplanation:
            'Sentinel found a lockfile but could not parse its resolved package versions, reducing transitive CVE coverage.',
          technicalExplanation: issueMsg,
          attackScenario: 'Corrupted or unsupported lockfiles prevent deterministic CVE verification of transitive packages.',
          potentialImpact: 'Incomplete dependency vulnerability visibility until a supported lockfile is generated.',
          recommendedRemediation: 'Regenerate the lockfile with npm (v1–v3), pnpm (v6/v9), or Yarn (v1/Berry) and re-scan.',
          verificationMethod: 'Re-run lockfile generation and verify it parses cleanly.',
          references: [{ standard: 'OWASP', id: 'A08:2021', label: 'Software and Data Integrity Failures' }],
          affectedComponents: [parsedLock.file.path],
        });
      } else if (rawManifestEntries.length > 0) {
        lockfileIssues.push(`No lockfile found alongside ${pkgFile.path}; transitive dependencies could not be resolved.`);
        if (isLocked(pkgDir) || isNotShipped(pkgFile.path)) {
          // Installed through the lockfile of the workspace, or not part of the app.
        } else if (missingLock) {
          missingLock.description += ` The same holds for ${pkgFile.path}.`;
          (missingLock.additionalEvidence ??= []).push(buildCodeEvidence(pkgFile, 1, 'Layer 4 — Dependency Intelligence'));
        } else detections.push(missingLock = {
          ruleId: 'SC-MISSING-LOCKFILE',
          vulnFamily: `missing-lockfile-${pkgFile.path}`,
          title: 'No Dependency Lockfile Found (package-lock.json / yarn.lock / pnpm-lock.yaml)',
          description:
            'The project declares npm dependencies without a committed lockfile, preventing cryptographic integrity verification and resolved-version CVE auditing of transitive packages.',
          vulnerabilityCategory: 'Dependency Integrity',
          cweId: 'CWE-353',
          owaspCategory: 'A08:2021 Software and Data Integrity Failures',
          severity: 'Low',
          confidence: 'Medium',
          verificationStatus: 'Confirmed',
          verificationRationale: 'Confirmed absence of lockfiles in ingested project files.',
          engine: 'Layer 4 — Dependency Intelligence',
          file: pkgFile.path,
          line: 1,
          evidence: buildCodeEvidence(pkgFile, 1, 'Layer 4 — Dependency Intelligence'),
          perspectives: [
            { perspective: 'supply_chain', categoryCode: 'SC-04', categoryName: 'Lockfile & Dependency Integrity' },
            { perspective: 'business', categoryCode: 'BT-08', categoryName: 'Third-Party & Ecosystem Compromise' },
          ],
          userFriendlyExplanation:
            'A lockfile records the exact versions and security checksums of every library your project uses. Without one, Sentinel can only check exact pinned versions and cannot verify semver ranges or transitive packages.',
          technicalExplanation:
            'Without a lockfile, semver ranges (^, ~, >=) cannot be deterministically resolved without guessing, and transitive dependencies remain unverified.',
          attackScenario: 'A compromised minor transitive release is installed in production despite passing earlier local tests.',
          potentialImpact: 'Non-reproducible builds and incomplete dependency vulnerability visibility.',
          recommendedRemediation:
            'Generate and commit `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` and install with frozen lockfiles in CI/CD.',
          verificationMethod: 'Verify a lockfile exists in the repository root and matches `package.json`.',
          references: [{ standard: 'OWASP', id: 'A08:2021', label: 'Software and Data Integrity Failures' }],
          affectedComponents: ['Dependency Lockfile'],
        });
      }

      // Version correctness without a valid lockfile:
      // Query ONLY exact pinned versions; NEVER guess a minimum version from semver ranges (^, ~, >=, etc.)
      for (const entry of rawManifestEntries) {
        const exact = extractExactPinnedVersion(entry.rawSpec);
        if (exact) {
          queryDeps.push({
            name: entry.name,
            resolvedVersion: exact,
            rawSpec: entry.rawSpec,
            dependencyType: 'direct',
            isDev: entry.isDev,
            sourceFile: pkgFile,
            line: entry.line,
          });
        } else {
          unresolvedRangeCount++;
          if (unresolvedRangeNames.length < 6) {
            unresolvedRangeNames.push(`${entry.name}@${entry.rawSpec}`);
          }
        }
      }
    }
  }

  // Deduplicate identical package@resolvedVersion queries while keeping direct preference
  const uniqueQueryMap = new Map<string, ResolvedDependency>();
  for (const dep of queryDeps) {
    const key = `${dep.name}@${dep.resolvedVersion}`;
    const existing = uniqueQueryMap.get(key);
    if (!existing || (dep.dependencyType === 'direct' && existing.dependencyType === 'transitive')) {
      uniqueQueryMap.set(key, dep);
    }
  }
  const uniqueDeps = Array.from(uniqueQueryMap.values());

  if (uniqueDeps.length === 0) {
    const partialReason =
      unresolvedRangeCount > 0
        ? `No lockfile available to resolve ${unresolvedRangeCount} semver range dependency specifier(s) (${unresolvedRangeNames.join(', ')}). Sentinel does not guess versions from ranges.`
        : 'No resolvable npm dependencies found.';
    return {
      detections,
      filesAnalyzed,
      osvStatus: unresolvedRangeCount > 0 || lockfileIssues.length > 0 ? 'partial' : 'skipped',
      osvNote: partialReason,
      resolvedPackageCount: 0,
      unresolvedRangeCount,
      lockfileIssues,
    };
  }

  // Query OSV.dev in batches of 100 packages — capturing EVERY vulnerability returned per package
  const BATCH_SIZE = 100;
  let batchesSucceeded = 0;
  let batchesFailed = 0;
  let lastHttpError: string | null = null;
  let sawNetworkError = false;
  let truncatedResults = false;

  const matchedPairs: { dep: ResolvedDependency; vulnId: string }[] = [];

  if (offlineMode) {
    batchesFailed = 1;
    sawNetworkError = true;
    lastHttpError = 'Offline mode enabled (SENTINEL_OFFLINE_MODE=true); live OSV.dev queries were skipped.';
  } else {
    for (let start = 0; start < uniqueDeps.length; start += BATCH_SIZE) {
      if (parentSignal?.aborted) {
        throw new Error('Scan cancelled during dependency advisory lookup.');
      }
      const batch = uniqueDeps.slice(start, start + BATCH_SIZE);
      const queries = batch.map((d) => ({
        version: d.resolvedVersion,
        package: { name: d.name, ecosystem: 'npm' },
      }));

      try {
        const resp = await fetchWithRetry(
          fetchImpl,
          'https://api.osv.dev/v1/querybatch',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'User-Agent': 'Sentinel-Security-Analyzer/1.0',
            },
            body: JSON.stringify({ queries }),
            signal: buildCombinedSignal(8000, parentSignal),
          },
          retryDelayMs,
        );

        if (!resp.ok) {
          batchesFailed++;
          lastHttpError =
            resp.status === 429
              ? 'OSV.dev API rate limit exceeded (HTTP 429) after retries.'
              : `OSV.dev API returned HTTP ${resp.status}.`;
          continue;
        }

        const data = (await resp.json()) as {
          results?: { vulns?: { id: string; modified?: string }[]; next_page_token?: string }[];
        };
        if (!Array.isArray(data.results)) {
          batchesFailed++;
          lastHttpError = 'OSV.dev returned a response without a results array.';
          continue;
        }
        batchesSucceeded++;
        const results = data.results;
        if (results.some((r) => r?.next_page_token)) truncatedResults = true;

        for (let i = 0; i < batch.length; i++) {
          const dep = batch[i];
          const res = results[i];
          if (!dep || !res?.vulns || res.vulns.length === 0) continue;

          // Capture ALL advisories returned for this package — never truncate to res.vulns[0]
          const seenForDep = new Set<string>();
          for (const v of res.vulns) {
            if (!v?.id || seenForDep.has(v.id)) continue;
            seenForDep.add(v.id);
            matchedPairs.push({ dep, vulnId: v.id });
          }
        }
      } catch (err) {
        if (parentSignal?.aborted) {
          throw err;
        }
        batchesFailed++;
        sawNetworkError = true;
        lastHttpError =
          err instanceof Error ? `OSV.dev request failed (${err.message}).` : 'OSV.dev network request failed.';
      }
    }
  }

  // Fetch /v1/vulns/:id details with deduplication, caching, bounded concurrency, and retry
  if (matchedPairs.length > 0) {
    const uniqueVulnIds = Array.from(new Set(matchedPairs.map((m) => m.vulnId)));
    const detailMap = new Map<string, OsvVulnDetail>();

    await mapWithConcurrency(uniqueVulnIds, 8, async (vulnId) => {
      if (parentSignal?.aborted) return;
      if (!bypassCache && vulnDetailCache.has(vulnId)) {
        const cached = vulnDetailCache.get(vulnId)!;
        setCachedVulnDetail(vulnId, cached);
        detailMap.set(vulnId, cached);
        return;
      }
      try {
        const detailResp = await fetchWithRetry(
          fetchImpl,
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`,
          {
            headers: { 'User-Agent': 'Sentinel-Security-Analyzer/1.0' },
            signal: buildCombinedSignal(5000, parentSignal),
          },
          retryDelayMs,
        );
        if (detailResp.ok) {
          const detail = (await detailResp.json()) as OsvVulnDetail;
          if (!bypassCache) {
            setCachedVulnDetail(vulnId, detail);
          }
          detailMap.set(vulnId, detail);
        }
      } catch {
        // Keep base OSV ID even if detail enrichment fails
      }
    });

    for (const { dep, vulnId } of matchedPairs) {
      const detail = detailMap.get(vulnId);
      const summary =
        detail?.summary ||
        detail?.details?.split('\n')[0]?.slice(0, 200) ||
        `Known vulnerability ${vulnId} affecting ${dep.name}@${dep.resolvedVersion}`;
      const sev: Severity = detail ? mapOsvSeverity(detail) : 'High';
      const { affectedRanges, fixedVersions } = detail
        ? extractRangesAndFixes(detail, dep.name)
        : { affectedRanges: [], fixedVersions: [] };

      const advisoryMeta: AdvisoryMetadata = {
        id: vulnId,
        packageName: dep.name,
        ecosystem: 'npm',
        resolvedVersion: dep.resolvedVersion,
        dependencyType: dep.dependencyType,
        affectedRanges,
        fixedVersions,
        lockfileSource: dep.lockfileSource,
      };

      const refs: FindingReference[] = [
        {
          standard: 'OSV',
          id: vulnId,
          label: `OSV Advisory ${vulnId}`,
          url: `https://osv.dev/vulnerability/${vulnId}`,
        },
        { standard: 'OWASP', id: 'A06:2021', label: 'Vulnerable and Outdated Components' },
      ];
      for (const r of (detail?.references || []).slice(0, 3)) {
        if (r.url && /^https?:\/\//i.test(r.url)) {
          refs.push({
            standard: 'Guidance',
            id: r.type || 'Advisory',
            label: r.url,
            url: r.url,
          });
        }
      }

      const depScopeLabel = dep.dependencyType === 'transitive' ? 'transitive dependency' : 'direct dependency';
      const fixText =
        fixedVersions.length > 0
          ? `Upgrade \`${dep.name}\` to a patched version (${fixedVersions.join(' or ')}), regenerate your lockfile, and re-run tests.`
          : `Upgrade \`${dep.name}\` to the latest patched release or replace the package, update your lockfile, and re-run automated tests.`;

      detections.push({
        ruleId: `OSV-${vulnId}`,
        // Unique per package + resolved version + advisory ID so multiple CVEs on the same package are NEVER collapsed
        vulnFamily: `vulnerable-dep-${dep.name}-${dep.resolvedVersion}-${vulnId}`,
        sinkKey: `osv:${dep.name}@${dep.resolvedVersion}:${vulnId}`,
        title: `Vulnerable ${dep.dependencyType === 'transitive' ? 'Transitive ' : ''}Dependency: ${dep.name}@${dep.resolvedVersion} (${vulnId})`,
        description: `${summary}. Confirmed via OSV.dev for ${depScopeLabel} "${dep.name}" resolved at npm version ${dep.resolvedVersion}.`,
        vulnerabilityCategory: 'Vulnerable Third-Party Component',
        cweId: 'CWE-1395',
        owaspCategory: 'A06:2021 Vulnerable and Outdated Components',
        severity: sev,
        confidence: 'High',
        verificationStatus: 'Confirmed',
        verificationRationale: dep.lockfileSource
          ? `Exact resolved lockfile version (${dep.name}@${dep.resolvedVersion} from ${dep.lockfileSource}) matched OSV.dev advisory ${vulnId}.`
          : `Exact pinned version (${dep.name}@${dep.resolvedVersion}) matched OSV.dev advisory ${vulnId}.`,
        engine: 'Layer 4 — OSV.dev Dependency Intelligence',
        file: dep.sourceFile.path,
        line: dep.line,
        evidence: buildCodeEvidence(dep.sourceFile, dep.line, 'Layer 4 — OSV.dev Dependency Intelligence'),
        perspectives: getRulePerspectives('OSV-VULN'),
        advisory: advisoryMeta,
        userFriendlyExplanation: `Your project resolves ${depScopeLabel} \`${dep.name}@${dep.resolvedVersion}\`, which is affected by published vulnerability ${vulnId}. ${fixedVersions.length > 0 ? `Fixed in: ${fixedVersions.join(', ')}.` : ''}`,
        technicalExplanation: `OSV.dev advisory ${vulnId} affects npm package \`${dep.name}\` at resolved version ${dep.resolvedVersion} (${depScopeLabel}).${affectedRanges.length > 0 ? ` Affected range(s): ${affectedRanges.join('; ')}.` : ''}${fixedVersions.length > 0 ? ` Fixed in: ${fixedVersions.join(', ')}.` : ''} Summary: ${summary}.`,
        attackScenario:
          'An attacker targets known public exploit patterns against the vulnerable library version exposed through application endpoints or build pipelines.',
        potentialImpact:
          'Depends on library reachability; may enable prototype pollution, code execution, authentication bypass, or denial of service.',
        recommendedRemediation: fixText,
        verificationMethod: `Inspect your lockfile to confirm \`${dep.name}\` resolves outside affected range(s) for ${vulnId}${fixedVersions.length > 0 ? ` (e.g. >= ${fixedVersions[0]})` : ''}.`,
        references: refs,
        affectedComponents: [`npm:${dep.name}@${dep.resolvedVersion}`],
      });
    }
  }

  // Offline verified baseline ONLY if all batches failed due to network unreachability (not HTTP 429/500 rate limits)
  if (batchesSucceeded === 0 && sawNetworkError && allowOfflineFallback) {
    for (const dep of uniqueDeps) {
      const known = VERIFIED_KNOWN_NPM_ADVISORIES[dep.name];
      if (!known) continue;
      for (const adv of known) {
        if (compareSemver(dep.resolvedVersion, adv.maxAffected) <= 0) {
          detections.push({
            ruleId: `OSV-OFFLINE-${adv.id}`,
            vulnFamily: `vulnerable-dep-${dep.name}-${dep.resolvedVersion}-${adv.id}`,
            sinkKey: `osv:${dep.name}@${dep.resolvedVersion}:${adv.id}`,
            title: `Vulnerable Dependency: ${dep.name}@${dep.resolvedVersion} (${adv.id})`,
            description: `${adv.summary}. Matched offline verified advisory baseline (live OSV.dev unreachable).`,
            vulnerabilityCategory: 'Vulnerable Third-Party Component',
            cweId: 'CWE-1395',
            owaspCategory: 'A06:2021 Vulnerable and Outdated Components',
            severity: adv.severity,
            confidence: 'High',
            verificationStatus: 'Confirmed',
            verificationRationale: `Exact version ${dep.resolvedVersion} <= ${adv.maxAffected} matched against published advisory ${adv.id}.`,
            engine: 'Layer 4 — Offline Advisory Baseline (OSV fallback)',
            file: dep.sourceFile.path,
            line: dep.line,
            evidence: buildCodeEvidence(dep.sourceFile, dep.line, 'Layer 4 — Offline Advisory Baseline'),
            perspectives: getRulePerspectives('OSV-VULN'),
            advisory: {
              id: adv.id,
              packageName: dep.name,
              ecosystem: 'npm',
              resolvedVersion: dep.resolvedVersion,
              dependencyType: dep.dependencyType,
              affectedRanges: [`<= ${adv.maxAffected}`],
              fixedVersions: [adv.fixedIn],
              lockfileSource: dep.lockfileSource,
            },
            userFriendlyExplanation: `Your project depends on \`${dep.name}@${dep.resolvedVersion}\`, which is affected by published security advisory ${adv.id}.`,
            technicalExplanation: `${adv.summary}. Patched in version ${adv.fixedIn} or later.`,
            attackScenario: 'Attackers exploit known public weaknesses in outdated npm packages.',
            potentialImpact: 'Potential compromise depending on how the vulnerable function is called.',
            recommendedRemediation: `Upgrade \`${dep.name}\` to \`>= ${adv.fixedIn}\` and regenerate your lockfile.`,
            verificationMethod: `Confirm installed version of \`${dep.name}\` is \`>= ${adv.fixedIn}\`.`,
            references: [
              {
                standard: 'OSV',
                id: adv.id,
                label: `Advisory ${adv.id}`,
                url: `https://osv.dev/vulnerability/${adv.id}`,
              },
            ],
            affectedComponents: [`npm:${dep.name}@${dep.resolvedVersion}`],
          });
        }
      }
    }
  }

  // Compute honest OSV engine status & diagnostic summary
  let osvStatus: EngineStatus = 'executed';
  const noteParts: string[] = [];

  if (batchesSucceeded === 0 && batchesFailed > 0) {
    osvStatus = sawNetworkError && allowOfflineFallback ? 'partial' : 'failed';
    noteParts.push(lastHttpError || 'OSV.dev query failed.');
    if (sawNetworkError && allowOfflineFallback) {
      noteParts.push('Evaluated minimal offline verified-CVE baseline only; full transitive CVE coverage is unavailable offline.');
    }
  } else if (batchesFailed > 0) {
    osvStatus = 'partial';
    noteParts.push(`Some OSV batches failed (${lastHttpError || 'transient error'}).`);
  } else {
    noteParts.push(
      `Queried live OSV.dev for ${uniqueDeps.length} resolved npm package(s)${hadValidLockfile ? ' (direct + transitive via lockfile)' : ' (exact pinned versions only)'}.`,
    );
  }

  if (unresolvedRangeCount > 0) {
    if (osvStatus === 'executed') osvStatus = 'partial';
    noteParts.push(
      `${unresolvedRangeCount} semver range specifier(s) (${unresolvedRangeNames.join(', ')}) were not queried because no valid lockfile was present (Sentinel does not guess versions from ranges).`,
    );
  }

  if (truncatedResults) {
    if (osvStatus === 'executed') osvStatus = 'partial';
    noteParts.push('OSV.dev paginated some results; the advisory list is incomplete.');
  }

  if (lockfileIssues.length > 0 && osvStatus === 'executed') {
    osvStatus = 'partial';
  }
  if (lockfileIssues.length > 0) {
    noteParts.push(lockfileIssues[0]);
  }

  return {
    detections,
    filesAnalyzed,
    osvStatus,
    osvNote: noteParts.join(' '),
    resolvedPackageCount: uniqueDeps.length,
    unresolvedRangeCount,
    lockfileIssues,
  };
}
