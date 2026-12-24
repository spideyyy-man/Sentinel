import JSZip from 'jszip';
import { crc32 } from 'zlib';
import {
  INGESTION_LIMITS,
  classifyPathForIngestion,
  computeIngestionPriority,
  looksLikeBinaryBytes,
  sanitizeRelativePath,
} from '../../shared/ingestionFilter';
import type { IngestedFile, IngestionResult } from '../../shared/types';

export { INGESTION_LIMITS };

export function sanitizeArchivePath(
  rawPath: string,
): { ok: true; normalized: string } | { ok: false; reason: string } {
  return sanitizeRelativePath(rawPath);
}

const CORRUPT_ZIP_MESSAGE = 'Corrupted or unsupported ZIP archive. Could not parse archive entries.';

/** Size and checksum the archive declares for an entry (JSZip keeps them on a private field). */
function declaredEntryInfo(entry: JSZip.JSZipObject): { size?: number; crc?: number } {
  const data = (entry as unknown as { _data?: { uncompressedSize?: number; crc32?: number } })._data;
  return {
    size: typeof data?.uncompressedSize === 'number' ? data.uncompressedSize >>> 0 : undefined,
    crc: typeof data?.crc32 === 'number' ? data.crc32 >>> 0 : undefined,
  };
}

/** Inflates one entry, stopping as soon as it grows past `limit` instead of after it is all in memory. */
function inflateBounded(entry: JSZip.JSZipObject, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const stream = entry.nodeStream();
    stream.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > limit) {
        stream.pause();
        chunks.length = 0;
        reject(new Error(CORRUPT_ZIP_MESSAGE));
        return;
      }
      chunks.push(chunk);
    });
    stream.on('error', () => reject(new Error(CORRUPT_ZIP_MESSAGE)));
    stream.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

function stripSingleRootPrefix(files: IngestedFile[]): IngestedFile[] {
  if (files.length === 0) return files;
  const firstSegments = files.map((f) => f.path.split('/')[0]);
  const allHaveSubpath = files.every((f) => f.path.includes('/'));
  if (allHaveSubpath && new Set(firstSegments).size === 1) {
    const prefix = firstSegments[0] + '/';
    return files.map((f) => ({
      ...f,
      path: f.path.slice(prefix.length),
    }));
  }
  return files;
}

export async function ingestZipBuffer(
  buffer: Buffer,
  originalFilename: string,
  sourceType: 'zip' | 'github' = 'zip',
  sourceLabel?: string,
): Promise<IngestionResult> {
  if (!buffer || buffer.length === 0) {
    throw new Error('Uploaded archive is empty.');
  }
  if (buffer.length > INGESTION_LIMITS.maxUploadBytes) {
    throw new Error(
      `Archive exceeds the ${Math.round(INGESTION_LIMITS.maxUploadBytes / (1024 * 1024))} MB upload limit.`,
    );
  }
  // Verify ZIP magic bytes (PK\x03\x04 or empty archive PK\x05\x06)
  if (buffer.length < 4 || buffer[0] !== 0x50 || buffer[1] !== 0x4b) {
    throw new Error('Invalid ZIP file header. Please upload a valid .zip archive.');
  }

  let zip: JSZip;
  try {
    // No checkCRC32 here: it inflates every entry, unbounded. CRC is verified per accepted entry below.
    zip = await JSZip.loadAsync(buffer);
  } catch {
    throw new Error(CORRUPT_ZIP_MESSAGE);
  }

  const files: IngestedFile[] = [];
  const skippedReasonCounts = new Map<string, number>();
  let totalFilesSeen = 0;
  let skippedFiles = 0;
  let totalUncompressedBytes = 0;

  const recordSkip = (reason: string) => {
    skippedFiles++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  const acceptedEntries: Array<{ entry: JSZip.JSZipObject; normalized: string }> = [];
  const entries = Object.values(zip.files);
  for (const entry of entries) {
    if (entry.dir) continue;
    totalFilesSeen++;

    if (totalFilesSeen > INGESTION_LIMITS.maxTotalEntriesSeen) {
      throw new Error('Archive contains too many entries and exceeded safe extraction limits.');
    }

    // Reject symlinks stored via Unix external attributes (0120000 in upper 16 bits)
    const rawUnixPerm =
      typeof entry.unixPermissions === 'number'
        ? entry.unixPermissions
        : Number(entry.unixPermissions ?? 0);
    const unixMode = (Number.isFinite(rawUnixPerm) ? rawUnixPerm : 0) & 0o170000;
    if (unixMode === 0o120000) {
      recordSkip('Symbolic link skipped for security');
      continue;
    }

    const sanitized = sanitizeRelativePath(entry.name);
    if (!sanitized.ok) {
      recordSkip('Unsafe path rejected (traversal/absolute)');
      continue;
    }

    // Pre-read filtering: never read or count ignored directories/binary assets against analyzable limit
    const decision = classifyPathForIngestion(sanitized.normalized);
    if (!decision.accepted) {
      recordSkip(decision.reason);
      continue;
    }

    acceptedEntries.push({ entry, normalized: sanitized.normalized });
  }

  // Strip common single archive root segment when computing priority so root configs & routes rank first
  const firstSegs = acceptedEntries.map((e) => e.normalized.split('/')[0]);
  const hasSingleRoot =
    acceptedEntries.length > 0 &&
    acceptedEntries.every((e) => e.normalized.includes('/')) &&
    new Set(firstSegs).size === 1;
  const rootPrefixLen = hasSingleRoot ? firstSegs[0].length + 1 : 0;

  acceptedEntries.sort((a, b) => {
    const relA = a.normalized.slice(rootPrefixLen);
    const relB = b.normalized.slice(rootPrefixLen);
    const prioDiff = computeIngestionPriority(relA) - computeIngestionPriority(relB);
    return prioDiff !== 0 ? prioDiff : relA.localeCompare(relB);
  });

  for (const { entry, normalized } of acceptedEntries) {
    if (files.length >= INGESTION_LIMITS.maxFiles) {
      recordSkip(`Exceeded ${INGESTION_LIMITS.maxFiles} analyzable files limit`);
      continue;
    }

    const declared = declaredEntryInfo(entry);
    if ((declared.size ?? 0) > INGESTION_LIMITS.maxFileBytes) {
      recordSkip('File exceeded 1.5 MB single-file analysis limit');
      continue;
    }

    if (totalUncompressedBytes + (declared.size ?? 0) > INGESTION_LIMITS.maxUncompressedBytes) {
      throw new Error(
        `Archive exceeded the ${Math.round(INGESTION_LIMITS.maxUncompressedBytes / (1024 * 1024))} MB safe decompression ceiling (zip-bomb guard).`,
      );
    }

    // An entry that inflates past its own declared size is lying about it: stop there.
    const rawBytes = await inflateBounded(entry, declared.size ?? INGESTION_LIMITS.maxFileBytes);
    if (declared.crc !== undefined && crc32(rawBytes) !== declared.crc) {
      throw new Error(CORRUPT_ZIP_MESSAGE);
    }
    totalUncompressedBytes += rawBytes.byteLength;

    if (looksLikeBinaryBytes(rawBytes)) {
      recordSkip('Binary file skipped (content signature)');
      continue;
    }

    const content = Buffer.from(rawBytes).toString('utf8');
    files.push({
      path: normalized,
      content,
      size: rawBytes.byteLength,
    });
  }

  if (totalFilesSeen === 0) {
    throw new Error('The ZIP archive contains no files.');
  }

  const normalizedFiles = stripSingleRootPrefix(files);
  const projectName = originalFilename.replace(/\.zip$/i, '').trim() || 'uploaded-project';

  return {
    projectName,
    sourceType,
    sourceLabel: sourceLabel || originalFilename,
    files: normalizedFiles,
    totalFilesSeen,
    skippedFiles,
    skippedReasons: Array.from(skippedReasonCounts.entries()).map(
      ([reason, count]) => `${reason} (${count})`,
    ),
    totalBytes: totalUncompressedBytes,
  };
}

export interface UploadedFolderFileInput {
  originalname: string;
  buffer: Buffer;
  size: number;
}

export interface ClientFolderSkipMetadata {
  totalFilesSeen?: number;
  skippedCount?: number;
  skippedReasons?: string[];
}

export function ingestUploadedFolderFiles(
  uploadedFiles: UploadedFolderFileInput[],
  relativePaths: string[],
  projectName: string,
  clientMeta?: ClientFolderSkipMetadata,
): IngestionResult {
  if (!Array.isArray(uploadedFiles) || uploadedFiles.length === 0) {
    throw new Error('No readable source files were received from the selected folder.');
  }

  const files: IngestedFile[] = [];
  const skippedReasonCounts = new Map<string, number>();
  let serverSkipped = 0;
  let totalBytes = 0;

  const recordSkip = (reason: string) => {
    serverSkipped++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  for (let i = 0; i < uploadedFiles.length; i++) {
    const file = uploadedFiles[i];
    const rawPath =
      typeof relativePaths[i] === 'string' && relativePaths[i].trim().length > 0
        ? relativePaths[i]
        : file.originalname;

    const sanitized = sanitizeRelativePath(rawPath);
    if (!sanitized.ok) {
      recordSkip('Unsafe path rejected (traversal/absolute)');
      continue;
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

    const byteSize = file.buffer.byteLength;
    if (byteSize > INGESTION_LIMITS.maxFileBytes) {
      recordSkip('File exceeded 1.5 MB single-file analysis limit');
      continue;
    }

    totalBytes += byteSize;
    if (totalBytes > INGESTION_LIMITS.maxUncompressedBytes) {
      throw new Error(
        `Selected folder exceeds the ${Math.round(INGESTION_LIMITS.maxUncompressedBytes / (1024 * 1024))} MB safe analysis limit.`,
      );
    }

    if (looksLikeBinaryBytes(file.buffer)) {
      recordSkip('Binary file skipped (content signature)');
      continue;
    }

    const content = file.buffer.toString('utf8');
    files.push({
      path: sanitized.normalized,
      content,
      size: byteSize,
    });
  }

  const normalizedFiles = stripSingleRootPrefix(files);
  const safeName = projectName.replace(/[^\w.\-\s]/g, '').trim() || 'local-folder-project';

  const clientSkipped =
    typeof clientMeta?.skippedCount === 'number' && clientMeta.skippedCount > 0
      ? Math.floor(clientMeta.skippedCount)
      : 0;

  const combinedReasons: string[] = [];
  if (Array.isArray(clientMeta?.skippedReasons)) {
    for (const reason of clientMeta.skippedReasons) {
      if (typeof reason === 'string' && reason.trim().length > 0) {
        combinedReasons.push(reason.trim());
      }
    }
  }
  for (const [reason, count] of skippedReasonCounts.entries()) {
    combinedReasons.push(`${reason} (${count})`);
  }

  const totalFilesSeen = Math.max(
    uploadedFiles.length + clientSkipped,
    typeof clientMeta?.totalFilesSeen === 'number' ? Math.floor(clientMeta.totalFilesSeen) : 0,
  );

  return {
    projectName: safeName,
    sourceType: 'folder',
    sourceLabel: safeName,
    files: normalizedFiles,
    totalFilesSeen,
    skippedFiles: serverSkipped + clientSkipped,
    skippedReasons: combinedReasons,
    totalBytes,
  };
}

export function ingestFileBatch(
  rawFiles: { path: string; content: string }[],
  projectName: string,
  sourceType: 'folder' | 'fixture' | 'sample' = 'folder',
  sourceLabel?: string,
  clientMeta?: ClientFolderSkipMetadata,
): IngestionResult {
  if (!Array.isArray(rawFiles) || rawFiles.length === 0) {
    throw new Error('Selected folder contains no files.');
  }

  const files: IngestedFile[] = [];
  const skippedReasonCounts = new Map<string, number>();
  let skippedFiles = 0;
  let totalBytes = 0;

  const recordSkip = (reason: string) => {
    skippedFiles++;
    skippedReasonCounts.set(reason, (skippedReasonCounts.get(reason) || 0) + 1);
  };

  for (const item of rawFiles) {
    if (!item || typeof item.path !== 'string' || typeof item.content !== 'string') {
      recordSkip('Malformed file payload skipped');
      continue;
    }
    const sanitized = sanitizeRelativePath(item.path);
    if (!sanitized.ok) {
      recordSkip('Unsafe path rejected (traversal/absolute)');
      continue;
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
    const size = Buffer.byteLength(item.content, 'utf8');
    if (size > INGESTION_LIMITS.maxFileBytes) {
      recordSkip('File exceeded 1.5 MB single-file analysis limit');
      continue;
    }
    if (looksLikeBinaryBytes(Buffer.from(item.content.slice(0, 4096), 'utf8'))) {
      recordSkip('Binary file skipped (content signature)');
      continue;
    }
    totalBytes += size;
    if (totalBytes > INGESTION_LIMITS.maxUncompressedBytes) {
      throw new Error(
        `Selected folder exceeds the ${Math.round(INGESTION_LIMITS.maxUncompressedBytes / (1024 * 1024))} MB safe analysis limit.`,
      );
    }
    files.push({
      path: sanitized.normalized,
      content: item.content,
      size,
    });
  }

  const normalizedFiles = stripSingleRootPrefix(files);
  const safeName = projectName.replace(/[^\w.\-\s]/g, '').trim() || 'local-folder-project';

  const clientSkipped =
    typeof clientMeta?.skippedCount === 'number' && clientMeta.skippedCount > 0
      ? Math.floor(clientMeta.skippedCount)
      : 0;

  const combinedReasons: string[] = [];
  if (Array.isArray(clientMeta?.skippedReasons)) {
    for (const reason of clientMeta.skippedReasons) {
      if (typeof reason === 'string' && reason.trim().length > 0) {
        combinedReasons.push(reason.trim());
      }
    }
  }
  for (const [reason, count] of skippedReasonCounts.entries()) {
    combinedReasons.push(`${reason} (${count})`);
  }

  const totalFilesSeen = Math.max(
    rawFiles.length + clientSkipped,
    typeof clientMeta?.totalFilesSeen === 'number' ? Math.floor(clientMeta.totalFilesSeen) : 0,
  );

  return {
    projectName: safeName,
    sourceType,
    sourceLabel: sourceLabel || safeName,
    files: normalizedFiles,
    totalFilesSeen,
    skippedFiles: skippedFiles + clientSkipped,
    skippedReasons: combinedReasons,
    totalBytes,
  };
}

export function parseGitHubRepoUrl(rawUrl: string): { owner: string; repo: string; branch?: string } {
  const trimmed = rawUrl.trim();
  if (/(?:^|[\\/])\.\.(?:$|[\\/])|%2e%2e/i.test(trimmed)) {
    throw new Error('GitHub URL contains unsafe path traversal segments.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Enter a valid GitHub repository URL, e.g. https://github.com/owner/repo');
  }
  if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') {
    throw new Error('Only public https://github.com/<owner>/<repo> URLs are permitted.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in GitHub URLs are not permitted.');
  }
  const segments = parsed.pathname.replace(/^\/+|\/+$/g, '').split('/').filter(Boolean);
  if (segments.length < 2) {
    throw new Error('GitHub URL must include both owner and repository name.');
  }
  const owner = segments[0];
  const repo = segments[1].replace(/\.git$/i, '');
  if (!/^[a-zA-Z0-9-]{1,39}$/.test(owner) || !/^[a-zA-Z0-9._-]{1,100}$/.test(repo) || repo === '.' || repo === '..') {
    throw new Error('Repository owner or name contains unsupported characters.');
  }

  let branch: string | undefined;
  if (segments[2] === 'tree') {
    if (segments.length < 4) {
      throw new Error('GitHub branch URL is missing a branch name after /tree/.');
    }
    const rawBranch = segments.slice(3).map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch {
        return seg;
      }
    }).join('/');

    if (
      rawBranch.length > 120 ||
      rawBranch.includes('..') ||
      rawBranch.startsWith('/') ||
      rawBranch.endsWith('/') ||
      !/^[a-zA-Z0-9._/-]+$/.test(rawBranch)
    ) {
      throw new Error('GitHub branch name contains unsupported or unsafe characters.');
    }
    branch = rawBranch;
  }

  return { owner, repo, branch };
}

export interface GitHubIngestionOptions {
  fetchFn?: typeof fetch;
  githubToken?: string;
}

/** Reads a download body, aborting once it passes the upload limit (Content-Length is often absent). */
async function readArchiveBounded(resp: Response): Promise<Buffer> {
  const tooLarge = 'Repository archive exceeds the 25 MB download size limit.';
  if (!resp.body) {
    const buffer = Buffer.from(await resp.arrayBuffer());
    if (buffer.byteLength > INGESTION_LIMITS.maxUploadBytes) throw new Error(tooLarge);
    return buffer;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > INGESTION_LIMITS.maxUploadBytes) {
      await reader.cancel();
      throw new Error(tooLarge);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

export async function ingestGitHubRepository(
  rawUrl: string,
  options?: GitHubIngestionOptions,
): Promise<IngestionResult> {
  const { owner, repo, branch } = parseGitHubRepoUrl(rawUrl);
  const fetchFn = options?.fetchFn ?? globalThis.fetch;
  const token = options?.githubToken !== undefined ? options.githubToken : process.env.GITHUB_TOKEN;

  const apiHeaders: Record<string, string> = {
    'User-Agent': 'Sentinel-Security-Analyzer/1.0',
    Accept: 'application/vnd.github+json',
  };
  const downloadHeaders: Record<string, string> = {
    'User-Agent': 'Sentinel-Security-Analyzer/1.0',
  };
  if (token && token.trim()) {
    apiHeaders.Authorization = `Bearer ${token.trim()}`;
    downloadHeaders.Authorization = `Bearer ${token.trim()}`;
  }

  let targetBranch = branch;
  if (!targetBranch) {
    let metaResp: Response;
    try {
      metaResp = await fetchFn(`https://api.github.com/repos/${owner}/${repo}`, {
        headers: apiHeaders,
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      throw new Error(`Could not reach GitHub API for ${owner}/${repo}. Please retry or upload a ZIP archive.`);
    }
    if (metaResp.status === 401) {
      throw new Error(
        `GitHub rejected authentication for ${owner}/${repo}. Verify your server-side GITHUB_TOKEN configuration or upload a ZIP archive.`,
      );
    }
    if (metaResp.status === 404) {
      throw new Error(
        `Repository ${owner}/${repo} was not found or is private. Configure server-side GITHUB_TOKEN for private access, or upload a ZIP archive.`,
      );
    }
    if (metaResp.status === 403) {
      throw new Error('GitHub API rate limit reached or access denied. Upload a ZIP archive or retry later.');
    }
    if (!metaResp.ok) {
      throw new Error(`GitHub repository lookup failed (HTTP ${metaResp.status}).`);
    }
    const meta = (await metaResp.json()) as { default_branch?: string };
    targetBranch = meta.default_branch || 'main';
  }

  const encodedBranchPath = targetBranch
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
  const zipUrl = `https://codeload.github.com/${owner}/${repo}/zip/refs/heads/${encodedBranchPath}`;

  let zipResp: Response;
  try {
    zipResp = await fetchFn(zipUrl, {
      headers: downloadHeaders,
      signal: AbortSignal.timeout(20000),
    });
  } catch {
    throw new Error(`Timed out or failed while downloading ${owner}/${repo} (${targetBranch}).`);
  }

  if (zipResp.status === 401 || zipResp.status === 403) {
    throw new Error(
      `Access denied downloading ${owner}/${repo} (branch: ${targetBranch}). Verify repository visibility or server-side GITHUB_TOKEN permissions.`,
    );
  }
  if (!zipResp.ok) {
    throw new Error(
      `Could not download archive for ${owner}/${repo} (branch: ${targetBranch}, HTTP ${zipResp.status}).`,
    );
  }

  const contentLength = Number(zipResp.headers.get('content-length') || 0);
  if (contentLength > INGESTION_LIMITS.maxUploadBytes) {
    throw new Error('Repository archive exceeds the 25 MB download size limit.');
  }

  const buffer = await readArchiveBounded(zipResp);

  return ingestZipBuffer(
    buffer,
    `${owner}/${repo}`,
    'github',
    `https://github.com/${owner}/${repo} (${targetBranch})`,
  );
}
