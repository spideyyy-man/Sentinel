import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  INGESTION_LIMITS,
  classifyPathForIngestion,
  computeIngestionPriority,
  looksLikeBinaryBytes,
  sanitizeRelativePath,
} from '../../shared/ingestionFilter';
import type {
  IngestedFile,
  IngestionResult,
  SampleProjectDetail,
  SampleProjectFilePreview,
  SampleProjectMetadata,
  ScanMode,
} from '../../shared/types';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export interface SampleProjectDefinition {
  readonly id: string;
  readonly name: string;
  readonly language: 'JavaScript / TypeScript' | 'Python';
  readonly languageId: 'javascript_typescript' | 'python';
  readonly framework: string;
  readonly projectType: 'vulnerable' | 'secure';
  readonly typeLabel: string;
  readonly relativeDir: string;
  readonly shortDescription: string;
  readonly demonstratesLabel: string;
  readonly recommendedMode: ScanMode;
}

export class SampleProjectError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'SampleProjectError';
    this.statusCode = statusCode;
  }
}

const SAMPLE_ID_PATTERN = /^[a-z0-9-]+$/;

/**
 * Strictly allowlisted built-in sample projects.
 * Sample paths are NEVER constructed directly from raw request input.
 */
export const SAMPLE_PROJECT_DEFINITIONS: readonly SampleProjectDefinition[] = Object.freeze([
  Object.freeze({
    id: 'js-vulnerable-express-api',
    name: 'Express API',
    language: 'JavaScript / TypeScript',
    languageId: 'javascript_typescript',
    framework: 'Express',
    projectType: 'vulnerable',
    typeLabel: 'Intentionally Vulnerable',
    relativeDir: 'javascript/vulnerable-express-api',
    shortDescription:
      'Multi-file Express order and invoicing API separating routes, controllers, and service helpers.',
    demonstratesLabel: 'Demonstrates cross-file SQLi, CMDi, IDOR & Express config risks',
    recommendedMode: 'fullstack',
  }),
  Object.freeze({
    id: 'js-secure-express-api',
    name: 'Express Secure API',
    language: 'JavaScript / TypeScript',
    languageId: 'javascript_typescript',
    framework: 'Express',
    projectType: 'secure',
    typeLabel: 'Secure Reference',
    relativeDir: 'javascript/secure-express-api',
    shortDescription:
      'Hardened Express API using parameterized queries, allowlisted execFile, hardened production config, and ownership enforcement.',
    demonstratesLabel: 'Negative control · safe queries, commands, auth & Express config',
    recommendedMode: 'fullstack',
  }),
  Object.freeze({
    id: 'py-vulnerable-flask-api',
    name: 'Flask API',
    language: 'Python',
    languageId: 'python',
    framework: 'Flask',
    projectType: 'vulnerable',
    typeLabel: 'Intentionally Vulnerable',
    relativeDir: 'python/vulnerable-flask-api',
    shortDescription:
      'Multi-file Flask backend with blueprint routes, SQL helpers, Jinja2 templates, XML import, and production config risks.',
    demonstratesLabel: 'Demonstrates cross-file SQLi, CMDi, IDOR, Jinja2 XSS, XXE & config',
    recommendedMode: 'fullstack',
  }),
  Object.freeze({
    id: 'py-secure-flask-api',
    name: 'Flask Secure API',
    language: 'Python',
    languageId: 'python',
    framework: 'Flask',
    projectType: 'secure',
    typeLabel: 'Secure Reference',
    relativeDir: 'python/secure-flask-api',
    shortDescription:
      'Hardened Flask API with parameterized SQL, shell=False, autoescaped Jinja2, hardened XMLParser, base->prod config override & owner checks.',
    demonstratesLabel: 'Negative control · safe SQL, commands, templates, XML & config',
    recommendedMode: 'fullstack',
  }),
]);

const SAMPLE_BY_ID = new Map<string, SampleProjectDefinition>(
  SAMPLE_PROJECT_DEFINITIONS.map((def) => [def.id, def]),
);

export function isValidSampleProjectId(sampleId: unknown): sampleId is string {
  return (
    typeof sampleId === 'string' &&
    SAMPLE_ID_PATTERN.test(sampleId) &&
    SAMPLE_BY_ID.has(sampleId)
  );
}

export function getSampleProjectDefinition(sampleId: string): SampleProjectDefinition {
  if (!isValidSampleProjectId(sampleId)) {
    throw new SampleProjectError('Unknown or invalid sample project identifier.', 404);
  }
  const def = SAMPLE_BY_ID.get(sampleId);
  if (!def) {
    throw new SampleProjectError('Unknown or invalid sample project identifier.', 404);
  }
  return def;
}

export function resolveSampleProjectsRoot(rootOverride?: string): string {
  if (rootOverride) {
    const resolvedOverride = path.resolve(rootOverride);
    if (!fs.existsSync(resolvedOverride)) {
      throw new SampleProjectError('Configured sample projects root directory does not exist.', 500);
    }
    return fs.realpathSync(resolvedOverride);
  }

  const candidates = [
    path.resolve(process.cwd(), 'sample-projects'),
    path.resolve(__dirname, '../../sample-projects'),
    path.resolve(__dirname, 'sample-projects'),
    path.resolve(__dirname, '../sample-projects'),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      try {
        const stat = fs.statSync(candidate);
        if (stat.isDirectory()) {
          return fs.realpathSync(candidate);
        }
      } catch {
        // Continue checking fallback candidates
      }
    }
  }

  throw new SampleProjectError('Built-in sample projects directory could not be located.', 500);
}

function assertPathInsideRoot(realTarget: string, realRoot: string): void {
  const prefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  if (realTarget !== realRoot && !realTarget.startsWith(prefix)) {
    throw new SampleProjectError('Sample project path escaped its allowlisted root directory.', 400);
  }
}

function resolveAllowlistedSampleDir(sampleId: string, rootOverride?: string): {
  definition: SampleProjectDefinition;
  sampleDirReal: string;
} {
  const definition = getSampleProjectDefinition(sampleId);
  const samplesRootReal = resolveSampleProjectsRoot(rootOverride);
  const candidateDir = path.resolve(samplesRootReal, definition.relativeDir);

  if (!fs.existsSync(candidateDir)) {
    throw new SampleProjectError(`Built-in sample project "${definition.name}" is missing on disk.`, 500);
  }

  const lstat = fs.lstatSync(candidateDir);
  if (lstat.isSymbolicLink() || !lstat.isDirectory()) {
    throw new SampleProjectError('Sample project directory failed integrity validation.', 400);
  }

  const sampleDirReal = fs.realpathSync(candidateDir);
  assertPathInsideRoot(sampleDirReal, samplesRootReal);

  return { definition, sampleDirReal };
}

/**
 * Safely resolves an individual relative file path inside an allowlisted sample project.
 * Explicitly rejects path traversal, absolute paths, null bytes, and symlinks.
 */
export function resolveSafeSampleFilePath(
  sampleId: string,
  requestedRelativePath: string,
  rootOverride?: string,
): string {
  const { sampleDirReal } = resolveAllowlistedSampleDir(sampleId, rootOverride);

  if (
    typeof requestedRelativePath !== 'string' ||
    requestedRelativePath.trim().length === 0 ||
    requestedRelativePath.includes('\0') ||
    requestedRelativePath.startsWith('/') ||
    requestedRelativePath.startsWith('\\') ||
    /^[a-zA-Z]:/.test(requestedRelativePath)
  ) {
    throw new SampleProjectError('Unsafe sample file path rejected.', 400);
  }

  const sanitized = sanitizeRelativePath(requestedRelativePath);
  if (!sanitized.ok) {
    throw new SampleProjectError('Sample file path traversal rejected.', 400);
  }

  const segments = sanitized.normalized.split('/');
  let current = sampleDirReal;
  for (const segment of segments) {
    current = path.join(current, segment);
    if (!fs.existsSync(current)) {
      throw new SampleProjectError('Requested sample file was not found.', 404);
    }
    const segStat = fs.lstatSync(current);
    if (segStat.isSymbolicLink()) {
      throw new SampleProjectError('Symbolic links are forbidden inside sample projects.', 400);
    }
  }

  const targetReal = fs.realpathSync(current);
  assertPathInsideRoot(targetReal, sampleDirReal);

  const finalStat = fs.lstatSync(targetReal);
  if (!finalStat.isFile()) {
    throw new SampleProjectError('Requested sample path is not a readable regular file.', 400);
  }

  return targetReal;
}

function inferPreviewLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.ts') || lower.endsWith('.tsx') || lower.endsWith('.mts') || lower.endsWith('.cts')) {
    return 'typescript';
  }
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
    return 'javascript';
  }
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.html') || lower.endsWith('.htm') || lower.endsWith('.ejs') || lower.endsWith('.j2') || lower.endsWith('.jinja') || lower.endsWith('.jinja2')) {
    return 'html';
  }
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.md')) return 'markdown';
  if (lower.endsWith('.txt') || lower.endsWith('.toml') || lower.endsWith('.yml') || lower.endsWith('.yaml')) {
    return 'text';
  }
  return 'text';
}

interface CollectedSampleFiles {
  definition: SampleProjectDefinition;
  files: IngestedFile[];
  totalFilesSeen: number;
  skippedFiles: number;
  skippedReasons: string[];
  totalBytes: number;
  discoveryDurationMs: number;
}

function collectSampleFiles(sampleId: string, rootOverride?: string): CollectedSampleFiles {
  const t0 = performance.now();
  const { definition, sampleDirReal } = resolveAllowlistedSampleDir(sampleId, rootOverride);

  const files: IngestedFile[] = [];
  const skippedReasonCounts = new Map<string, number>();
  let totalFilesSeen = 0;
  let skippedFiles = 0;
  let totalBytes = 0;

  const recordSkip = (reason: string) => {
    skippedFiles++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  const walk = (currentDir: string, relPrefix: string) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const lstat = fs.lstatSync(fullPath);

      if (lstat.isSymbolicLink()) {
        throw new SampleProjectError(
          `Symbolic link "${entry.name}" is forbidden inside built-in sample project "${definition.id}".`,
          400,
        );
      }

      const realEntry = fs.realpathSync(fullPath);
      assertPathInsideRoot(realEntry, sampleDirReal);

      const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

      if (lstat.isDirectory()) {
        walk(realEntry, relPath);
        continue;
      }

      if (!lstat.isFile()) {
        recordSkip('Non-regular filesystem entry skipped');
        continue;
      }

      totalFilesSeen++;
      if (totalFilesSeen > INGESTION_LIMITS.maxTotalEntriesSeen) {
        throw new SampleProjectError('Sample project exceeded safe file entry limits.', 400);
      }

      const sanitized = sanitizeRelativePath(relPath);
      if (!sanitized.ok) {
        throw new SampleProjectError('Sample project contained an unsafe relative path.', 400);
      }

      const decision = classifyPathForIngestion(sanitized.normalized);
      if (!decision.accepted) {
        recordSkip(decision.reason);
        continue;
      }

      if (files.length >= INGESTION_LIMITS.maxFiles) {
        recordSkip(`Exceeded ${INGESTION_LIMITS.maxFiles} analyzable files limit`);
        continue;
      }

      if (lstat.size > INGESTION_LIMITS.maxFileBytes) {
        recordSkip('File exceeded 1.5 MB single-file analysis limit');
        continue;
      }

      const rawBytes = fs.readFileSync(realEntry);
      if (looksLikeBinaryBytes(rawBytes)) {
        recordSkip('Binary file skipped (content signature)');
        continue;
      }

      totalBytes += rawBytes.byteLength;
      if (totalBytes > INGESTION_LIMITS.maxUncompressedBytes) {
        throw new SampleProjectError('Sample project exceeded safe total size limit.', 400);
      }

      files.push({
        path: sanitized.normalized,
        content: rawBytes.toString('utf8'),
        size: rawBytes.byteLength,
      });
    }
  };

  walk(sampleDirReal, '');

  const discoveryDurationMs = Math.max(0, Math.round((performance.now() - t0) * 100) / 100);

  return {
    definition,
    files,
    totalFilesSeen,
    skippedFiles,
    skippedReasons: Array.from(skippedReasonCounts.entries()).map(
      ([reason, count]) => `${reason} (${count})`,
    ),
    totalBytes,
    discoveryDurationMs,
  };
}

function toSampleMetadata(collected: CollectedSampleFiles): SampleProjectMetadata {
  const { definition, files, totalBytes } = collected;
  return {
    id: definition.id,
    name: definition.name,
    language: definition.language,
    languageId: definition.languageId,
    framework: definition.framework,
    projectType: definition.projectType,
    typeLabel: definition.typeLabel,
    fileCount: files.length,
    totalBytes,
    shortDescription: definition.shortDescription,
    demonstratesLabel: definition.demonstratesLabel,
    recommendedMode: definition.recommendedMode,
  };
}

export function listSampleProjects(rootOverride?: string): SampleProjectMetadata[] {
  return SAMPLE_PROJECT_DEFINITIONS.map((def) => {
    const collected = collectSampleFiles(def.id, rootOverride);
    return toSampleMetadata(collected);
  });
}

export function getSampleProjectDetail(
  sampleId: string,
  rootOverride?: string,
): SampleProjectDetail {
  const collected = collectSampleFiles(sampleId, rootOverride);
  const sortedForPreview = [...collected.files].sort((a, b) => {
    const aIsReadme = a.path.toLowerCase() === 'readme.md';
    const bIsReadme = b.path.toLowerCase() === 'readme.md';
    if (aIsReadme && !bIsReadme) return -1;
    if (!aIsReadme && bIsReadme) return 1;
    return a.path.localeCompare(b.path);
  });

  const files: SampleProjectFilePreview[] = sortedForPreview.map((f) => ({
    path: f.path,
    size: f.size,
    language: inferPreviewLanguage(f.path),
    content: f.content,
  }));

  return {
    sample: toSampleMetadata(collected),
    files,
  };
}

export function loadSampleProjectForScan(
  sampleId: string,
  rootOverride?: string,
): IngestionResult {
  const collected = collectSampleFiles(sampleId, rootOverride);
  const prioritized = [...collected.files].sort((a, b) => {
    const prioDiff = computeIngestionPriority(a.path) - computeIngestionPriority(b.path);
    return prioDiff !== 0 ? prioDiff : a.path.localeCompare(b.path);
  });

  return {
    projectName: `${collected.definition.name} (${collected.definition.projectType === 'vulnerable' ? 'Sample · Vulnerable' : 'Sample · Secure'})`,
    sourceType: 'sample',
    sourceLabel: `Built-in Sample · ${collected.definition.name} (${collected.definition.framework})`,
    files: prioritized,
    totalFilesSeen: collected.totalFilesSeen,
    skippedFiles: collected.skippedFiles,
    skippedReasons: collected.skippedReasons,
    totalBytes: collected.totalBytes,
    discoveryDurationMs: collected.discoveryDurationMs,
  };
}
