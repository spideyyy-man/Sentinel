import {
  INGESTION_LIMITS,
  classifyPathForIngestion,
  isIgnoredDirectoryName,
  looksLikeBinaryBytes,
  sanitizeRelativePath,
} from '../../shared/ingestionFilter';

export interface PreparedFolderFile {
  path: string;
  file: File;
  size: number;
}

export interface PreparedFolderResult {
  folderName: string;
  files: PreparedFolderFile[];
  totalFilesSeen: number;
  skippedCount: number;
  skippedReasons: string[];
  totalAcceptedBytes: number;
}

export interface FolderReadProgress {
  scanned: number;
  accepted: number;
  skipped: number;
}

interface RawCandidate {
  path: string;
  file: File;
}

const SNIFF_CONCURRENCY = 8;

async function sniffIsBinary(file: File): Promise<boolean> {
  const slice = file.slice(0, 4096);
  const buffer = await slice.arrayBuffer();
  return looksLikeBinaryBytes(new Uint8Array(buffer));
}

export async function processFolderCandidates(
  candidates: RawCandidate[],
  folderName: string,
  preSkipped?: { count: number; reasons: Map<string, number> },
  onProgress?: (progress: FolderReadProgress) => void,
): Promise<PreparedFolderResult> {
  const reasonCounts = new Map<string, number>(preSkipped?.reasons ?? []);
  let skippedCount = preSkipped?.count ?? 0;
  let totalFilesSeen = candidates.length + skippedCount;

  const recordSkip = (reason: string) => {
    skippedCount++;
    reasonCounts.set(reason, (reasonCounts.get(reason) || 0) + 1);
  };

  // Phase 1: Synchronous pre-read filtering BEFORE reading any bytes.
  // Ignored directories, binary assets, and oversized files never consume the 800-file analyzable budget.
  const preFiltered: { path: string; file: File }[] = [];
  let runningBytes = 0;

  for (const cand of candidates) {
    const sanitized = sanitizeRelativePath(cand.path);
    if (!sanitized.ok) {
      recordSkip('Unsafe path rejected (traversal/absolute)');
      continue;
    }

    const decision = classifyPathForIngestion(sanitized.normalized);
    if (!decision.accepted) {
      recordSkip(decision.reason);
      continue;
    }

    if (cand.file.size > INGESTION_LIMITS.maxFileBytes) {
      recordSkip('File exceeded 1.5 MB single-file analysis limit');
      continue;
    }

    if (preFiltered.length >= INGESTION_LIMITS.maxFiles) {
      recordSkip(`Exceeded ${INGESTION_LIMITS.maxFiles} analyzable files limit`);
      continue;
    }

    runningBytes += cand.file.size;
    if (runningBytes > INGESTION_LIMITS.maxUncompressedBytes) {
      throw new Error(
        `Selected folder exceeds the ${Math.round(INGESTION_LIMITS.maxUncompressedBytes / (1024 * 1024))} MB safe analysis limit.`,
      );
    }

    preFiltered.push({ path: sanitized.normalized, file: cand.file });
  }

  onProgress?.({
    scanned: totalFilesSeen,
    accepted: 0,
    skipped: skippedCount,
  });

  // Phase 2: Bounded-concurrency header sniffing (first 4 KB only) to reject disguised binary files
  const accepted: PreparedFolderFile[] = [];
  let totalAcceptedBytes = 0;
  let nextIdx = 0;

  const workers = Array.from(
    { length: Math.min(SNIFF_CONCURRENCY, Math.max(1, preFiltered.length)) },
    async () => {
      while (nextIdx < preFiltered.length) {
        const idx = nextIdx++;
        const item = preFiltered[idx];
        try {
          const isBin = await sniffIsBinary(item.file);
          if (isBin) {
            recordSkip('Binary file skipped (content signature)');
          } else {
            accepted.push({
              path: item.path,
              file: item.file,
              size: item.file.size,
            });
            totalAcceptedBytes += item.file.size;
          }
        } catch {
          recordSkip('Unreadable local file skipped');
        }

        if (idx % 12 === 0 || idx === preFiltered.length - 1) {
          onProgress?.({
            scanned: totalFilesSeen,
            accepted: accepted.length,
            skipped: skippedCount,
          });
        }
      }
    },
  );

  await Promise.all(workers);

  // Deterministic ordering by relative path
  accepted.sort((a, b) => a.path.localeCompare(b.path));

  const skippedReasons = Array.from(reasonCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([reason, count]) => `${reason} (${count})`);

  return {
    folderName: folderName || 'local-project',
    files: accepted,
    totalFilesSeen,
    skippedCount,
    skippedReasons,
    totalAcceptedBytes,
  };
}

export async function readFolderFromFileList(
  fileList: FileList | File[],
  onProgress?: (progress: FolderReadProgress) => void,
): Promise<PreparedFolderResult> {
  const all = Array.from(fileList);
  const firstRel = (all[0] as File & { webkitRelativePath?: string })?.webkitRelativePath || '';
  const folderName = firstRel.includes('/') ? firstRel.split('/')[0] : 'local-project';

  const candidates: RawCandidate[] = all.map((file) => ({
    path: (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
    file,
  }));

  return processFolderCandidates(candidates, folderName, undefined, onProgress);
}

// Type declarations for File System Access API (showDirectoryPicker)
interface FsHandleBase {
  kind: 'file' | 'directory';
  name: string;
}

interface FsFileHandle extends FsHandleBase {
  kind: 'file';
  getFile(): Promise<File>;
}

export interface FsDirectoryHandle extends FsHandleBase {
  kind: 'directory';
  values(): AsyncIterableIterator<FsFileHandle | FsDirectoryHandle>;
}

export function canUseNativeDirectoryPicker(): boolean {
  if (typeof window === 'undefined') return false;
  const hasPicker = typeof (window as unknown as { showDirectoryPicker?: unknown }).showDirectoryPicker === 'function';
  if (!hasPicker) return false;
  // Cross-origin iframes throw SecurityError when invoking showDirectoryPicker
  try {
    return window.self === window.top;
  } catch {
    return false;
  }
}

export async function readFolderFromDirectoryHandle(
  rootHandle: FsDirectoryHandle,
  onProgress?: (progress: FolderReadProgress) => void,
): Promise<PreparedFolderResult> {
  const candidates: RawCandidate[] = [];
  const preSkipReasons = new Map<string, number>();
  let preSkippedCount = 0;

  const walk = async (dir: FsDirectoryHandle, prefix: string) => {
    for await (const entry of dir.values()) {
      if (candidates.length + preSkippedCount >= INGESTION_LIMITS.maxTotalEntriesSeen) {
        break;
      }
      const nextPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.kind === 'directory') {
        if (isIgnoredDirectoryName(entry.name)) {
          preSkippedCount++;
          const reason = `Ignored build/dependency directory (${entry.name})`;
          preSkipReasons.set(reason, (preSkipReasons.get(reason) || 0) + 1);
          continue;
        }
        await walk(entry, nextPath);
      } else {
        // Pre-filter by path before even calling entry.getFile()
        const decision = classifyPathForIngestion(nextPath);
        if (!decision.accepted) {
          preSkippedCount++;
          preSkipReasons.set(decision.reason, (preSkipReasons.get(decision.reason) || 0) + 1);
          continue;
        }
        const file = await entry.getFile();
        candidates.push({ path: nextPath, file });
      }
    }
  };

  await walk(rootHandle, rootHandle.name);

  return processFolderCandidates(
    candidates,
    rootHandle.name,
    { count: preSkippedCount, reasons: preSkipReasons },
    onProgress,
  );
}

// Type declarations for webkitGetAsEntry folder drag-and-drop
interface WebkitEntry {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
}

interface WebkitFileEntry extends WebkitEntry {
  isFile: true;
  file(successCallback: (file: File) => void, errorCallback?: (err: unknown) => void): void;
}

interface WebkitDirectoryReader {
  readEntries(
    successCallback: (entries: WebkitEntry[]) => void,
    errorCallback?: (err: unknown) => void,
  ): void;
}

interface WebkitDirectoryEntry extends WebkitEntry {
  isDirectory: true;
  createReader(): WebkitDirectoryReader;
}

function readAllDirectoryEntries(reader: WebkitDirectoryReader): Promise<WebkitEntry[]> {
  return new Promise((resolve, reject) => {
    const out: WebkitEntry[] = [];
    const readBatch = () => {
      reader.readEntries(
        (batch) => {
          if (batch.length === 0) {
            resolve(out);
          } else {
            out.push(...batch);
            readBatch();
          }
        },
        (err) => reject(err),
      );
    };
    readBatch();
  });
}

function readEntryAsFile(entry: WebkitFileEntry): Promise<File> {
  return new Promise((resolve, reject) => {
    entry.file(resolve, reject);
  });
}

export async function readFolderFromDataTransfer(
  dataTransfer: DataTransfer,
  onProgress?: (progress: FolderReadProgress) => void,
): Promise<PreparedFolderResult> {
  const candidates: RawCandidate[] = [];
  const preSkipReasons = new Map<string, number>();
  let preSkippedCount = 0;
  let folderName = 'dropped-folder';

  const items = Array.from(dataTransfer.items || []);
  const entries: WebkitEntry[] = [];
  for (const item of items) {
    const getEntry = (item as DataTransferItem & { webkitGetAsEntry?: () => WebkitEntry | null })
      .webkitGetAsEntry;
    if (typeof getEntry === 'function') {
      const entry = getEntry.call(item);
      if (entry) entries.push(entry);
    }
  }

  if (entries.length === 0) {
    // Fallback to plain FileList
    return readFolderFromFileList(dataTransfer.files, onProgress);
  }

  if (entries.length === 1 && entries[0].isDirectory) {
    folderName = entries[0].name;
  }

  const walkEntry = async (entry: WebkitEntry, prefix: string) => {
    if (candidates.length + preSkippedCount >= INGESTION_LIMITS.maxTotalEntriesSeen) {
      return;
    }
    const nextPath = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      if (isIgnoredDirectoryName(entry.name)) {
        preSkippedCount++;
        const reason = `Ignored build/dependency directory (${entry.name})`;
        preSkipReasons.set(reason, (preSkipReasons.get(reason) || 0) + 1);
        return;
      }
      const reader = (entry as WebkitDirectoryEntry).createReader();
      const children = await readAllDirectoryEntries(reader);
      for (const child of children) {
        await walkEntry(child, nextPath);
      }
    } else if (entry.isFile) {
      const decision = classifyPathForIngestion(nextPath);
      if (!decision.accepted) {
        preSkippedCount++;
        preSkipReasons.set(decision.reason, (preSkipReasons.get(decision.reason) || 0) + 1);
        return;
      }
      const file = await readEntryAsFile(entry as WebkitFileEntry);
      candidates.push({ path: nextPath, file });
    }
  };

  for (const entry of entries) {
    await walkEntry(entry, '');
  }

  return processFolderCandidates(
    candidates,
    folderName,
    { count: preSkippedCount, reasons: preSkipReasons },
    onProgress,
  );
}
