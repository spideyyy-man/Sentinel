import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  FileArchive,
  FolderOpen,
  GitBranch,
  Layers,
  Server,
  Monitor,
  FlaskConical,
  Check,
  History,
  Trash2,
} from 'lucide-react';
import { INGESTION_LIMITS } from '../../shared/ingestionFilter';
import type { ScanMode, ScanSummaryItem } from '../../shared/types';
import {
  canUseNativeDirectoryPicker,
  readFolderFromDataTransfer,
  readFolderFromDirectoryHandle,
  readFolderFromFileList,
  type FolderReadProgress,
  type FsDirectoryHandle,
  type PreparedFolderFile,
  type PreparedFolderResult,
} from '../utils/folderIngestion';

export type InputTab = 'zip' | 'folder' | 'github';

export interface IntakeSubmission {
  type: InputTab | 'fixture';
  mode: ScanMode;
  zipFile?: File;
  folderName?: string;
  folderFiles?: PreparedFolderFile[];
  folderMeta?: {
    totalFilesSeen: number;
    skippedCount: number;
    skippedReasons: string[];
  };
  githubUrl?: string;
}

interface HomeIntakeScreenProps {
  isSubmitting: boolean;
  error: string | null;
  recentScans?: ScanSummaryItem[];
  onClearError: () => void;
  onSubmit: (payload: IntakeSubmission) => void;
  onOpenScan?: (scanId: string) => void;
  onDeleteScan?: (scanId: string) => void;
}

const SECOND_PHRASE = 'We find what could break.';

const SCOPE_OPTIONS: {
  id: ScanMode;
  label: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: 'frontend',
    label: 'Frontend',
    description: 'Client secrets, XSS/DOM sinks, token storage, redirects, frontend deps, and separate code quality signals.',
    icon: Monitor,
  },
  {
    id: 'backend',
    label: 'Backend',
    description: 'SQLi, command injection, path traversal, SSRF, BOLA/IDOR, JWT, hashing, CORS, uploads, and container config.',
    icon: Server,
  },
  {
    id: 'fullstack',
    label: 'Full Stack',
    description: 'Combined frontend + backend analysis plus client-server trust boundary and cross-layer checks.',
    icon: Layers,
  },
];

export const HomeIntakeScreen: React.FC<HomeIntakeScreenProps> = ({
  isSubmitting,
  error,
  recentScans = [],
  onClearError,
  onSubmit,
  onOpenScan,
  onDeleteScan,
}) => {
  const [typedText, setTypedText] = useState('');
  const [typingDone, setTypingDone] = useState(false);

  const [inputTab, setInputTab] = useState<InputTab>('zip');
  const [scanMode, setScanMode] = useState<ScanMode>('fullstack');

  const [zipFile, setZipFile] = useState<File | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [isFolderDragOver, setIsFolderDragOver] = useState(false);

  const [folderSelection, setFolderSelection] = useState<PreparedFolderResult | null>(null);
  const [isReadingFolder, setIsReadingFolder] = useState(false);
  const [folderProgress, setFolderProgress] = useState<FolderReadProgress | null>(null);

  const [githubUrl, setGithubUrl] = useState('');
  const [localValidationError, setLocalValidationError] = useState<string | null>(null);

  const zipInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const nativePickerSupported = canUseNativeDirectoryPicker();

  // Imperatively configure webkitdirectory & directory attributes on the fallback file input
  useEffect(() => {
    const input = folderInputRef.current;
    if (!input) return;
    input.setAttribute('webkitdirectory', '');
    input.setAttribute('directory', '');
    (input as HTMLInputElement & { webkitdirectory?: boolean }).webkitdirectory = true;
  }, [inputTab]);

  // One-time entrance typewriting effect respecting prefers-reduced-motion
  useEffect(() => {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduced) {
      setTypedText(SECOND_PHRASE);
      setTypingDone(true);
      return;
    }

    let idx = 0;
    const startTimer = window.setTimeout(() => {
      const interval = window.setInterval(() => {
        idx += 1;
        setTypedText(SECOND_PHRASE.slice(0, idx));
        if (idx >= SECOND_PHRASE.length) {
          window.clearInterval(interval);
          setTypingDone(true);
        }
      }, 42);
      return () => window.clearInterval(interval);
    }, 320);

    return () => window.clearTimeout(startTimer);
  }, []);

  const clearErrors = () => {
    setLocalValidationError(null);
    onClearError();
  };

  const handleZipSelect = (file: File | undefined) => {
    clearErrors();
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setLocalValidationError('Unsupported file format. Please upload a .zip archive.');
      setZipFile(null);
      return;
    }
    if (file.size === 0) {
      setLocalValidationError('The selected .zip archive is empty.');
      setZipFile(null);
      return;
    }
    if (file.size > INGESTION_LIMITS.maxUploadBytes) {
      setLocalValidationError('Archive exceeds the 25 MB upload limit.');
      setZipFile(null);
      return;
    }
    setZipFile(file);
  };

  const handleZipInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    try {
      handleZipSelect(file);
    } finally {
      // Reset input value so re-selecting the exact same ZIP file always fires onChange
      e.target.value = '';
    }
  };

  const applyFolderResult = (result: PreparedFolderResult) => {
    if (result.files.length === 0) {
      setLocalValidationError(
        `No analyzable source or configuration files were found in "${result.folderName}" (${result.skippedCount} file(s) skipped as binaries, media, or ignored directories).`,
      );
      setFolderSelection(null);
    } else {
      setFolderSelection(result);
    }
  };

  const handleFolderInputChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    clearErrors();
    const list = e.target.files;
    if (!list || list.length === 0) {
      e.target.value = '';
      return;
    }
    // Snapshot File array before resetting input value
    const filesSnapshot = Array.from(list);
    e.target.value = '';

    setIsReadingFolder(true);
    setFolderProgress(null);
    try {
      const result = await readFolderFromFileList(filesSnapshot, setFolderProgress);
      applyFolderResult(result);
    } catch (err) {
      setLocalValidationError(
        err instanceof Error
          ? err.message
          : 'Unable to read the selected local folder in this browser.',
      );
      setFolderSelection(null);
    } finally {
      setIsReadingFolder(false);
    }
  };

  const handleNativeDirectoryPick = async () => {
    clearErrors();
    const picker = (
      window as unknown as {
        showDirectoryPicker?: (opts?: { mode?: 'read' }) => Promise<FsDirectoryHandle>;
      }
    ).showDirectoryPicker;

    if (typeof picker !== 'function') {
      folderInputRef.current?.click();
      return;
    }

    try {
      const dirHandle = await picker({ mode: 'read' });
      setIsReadingFolder(true);
      setFolderProgress(null);
      const result = await readFolderFromDirectoryHandle(dirHandle, setFolderProgress);
      applyFolderResult(result);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        // User cancelled the folder dialog — do not show an error
        return;
      }
      if (err instanceof DOMException && (err.name === 'SecurityError' || err.name === 'NotAllowedError')) {
        // Sandboxed iframe / policy blocked showDirectoryPicker — fall back cleanly to directory input
        setLocalValidationError(
          'Browser blocked direct directory picker in this frame. Use "Browse Folder" below or drag and drop your folder.',
        );
        return;
      }
      setLocalValidationError(
        err instanceof Error ? err.message : 'Unable to read the selected directory.',
      );
      setFolderSelection(null);
    } finally {
      setIsReadingFolder(false);
    }
  };

  const handleFolderDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsFolderDragOver(false);
    clearErrors();

    setIsReadingFolder(true);
    setFolderProgress(null);
    try {
      const result = await readFolderFromDataTransfer(e.dataTransfer, setFolderProgress);
      applyFolderResult(result);
    } catch (err) {
      setLocalValidationError(
        err instanceof Error ? err.message : 'Could not read dropped folder items.',
      );
      setFolderSelection(null);
    } finally {
      setIsReadingFolder(false);
    }
  };

  const handlePrimarySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    clearErrors();

    if (inputTab === 'zip') {
      if (!zipFile) {
        setLocalValidationError('Select or drop a .zip project archive first.');
        return;
      }
      onSubmit({ type: 'zip', mode: scanMode, zipFile });
      return;
    }

    if (inputTab === 'folder') {
      if (!folderSelection || folderSelection.files.length === 0) {
        setLocalValidationError('Select or drop a local project folder containing source files first.');
        return;
      }
      onSubmit({
        type: 'folder',
        mode: scanMode,
        folderName: folderSelection.folderName,
        folderFiles: folderSelection.files,
        folderMeta: {
          totalFilesSeen: folderSelection.totalFilesSeen,
          skippedCount: folderSelection.skippedCount,
          skippedReasons: folderSelection.skippedReasons,
        },
      });
      return;
    }

    if (inputTab === 'github') {
      const trimmed = githubUrl.trim();
      if (!trimmed) {
        setLocalValidationError('Enter a public GitHub repository URL (e.g. https://github.com/owner/repo).');
        return;
      }
      if (!/^https:\/\/github\.com\/[a-zA-Z0-9-]+\/[a-zA-Z0-9._-]+/i.test(trimmed)) {
        setLocalValidationError('URL must be a valid public https://github.com/<owner>/<repo> address.');
        return;
      }
      onSubmit({ type: 'github', mode: scanMode, githubUrl: trimmed });
    }
  };

  const displayedError = localValidationError || error;
  const activeScopeMeta = SCOPE_OPTIONS.find((s) => s.id === scanMode)!;

  return (
    <main className="relative z-10 mx-auto flex min-h-[calc(100vh-4rem)] w-full max-w-[1440px] flex-col justify-center px-4 py-8 sm:px-6 lg:px-8">
      <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
        {/* Left column: Hero statement + Integrated smoked-glass intake */}
        <div className="lg:col-span-6 xl:col-span-6 flex flex-col gap-7 animate-sentinel-enter">
          <div className="space-y-4">
            <h1 className="font-display text-4xl font-semibold leading-[1.06] tracking-[-0.025em] text-[#F4F7F6] sm:text-5xl xl:text-[64px] [text-wrap:balance]">
              <span className="block">You build.</span>
              <span className="block text-[#F4F7F6]">
                {typedText}
                <span
                  aria-hidden="true"
                  className={`sentinel-cursor ${typingDone ? 'opacity-80' : ''}`}
                />
              </span>
            </h1>

            <p className="max-w-xl text-base leading-relaxed text-[#AAB6BC] sm:text-[17px]">
              Discover vulnerabilities. Understand the risks. Secure your application before it reaches production.
            </p>
          </div>

          {/* Integrated Smoked-Glass Intake Panel */}
          <form
            onSubmit={handlePrimarySubmit}
            className="sentinel-glass rounded-xl p-5 sm:p-6 space-y-5"
            noValidate
          >
            {/* Project Input Method Tabs */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs text-[#AAB6BC]">
                  Project Source
                </span>
                <span className="font-mono text-[11px] text-[#AAB6BC]/80">
                  Static analysis · Uploaded code is never executed
                </span>
              </div>

              <div
                role="tablist"
                aria-label="Project input method"
                className="grid grid-cols-3 gap-1.5 rounded-lg bg-[#0B1015]/80 p-1 border border-[#F4F7F6]/[0.06]"
              >
                {(
                  [
                    { id: 'zip', label: 'ZIP Archive', icon: FileArchive },
                    { id: 'folder', label: 'Local Folder', icon: FolderOpen },
                    { id: 'github', label: 'GitHub Repo', icon: GitBranch },
                  ] as const
                ).map((tab) => {
                  const Icon = tab.icon;
                  const active = inputTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => {
                        setInputTab(tab.id);
                        clearErrors();
                      }}
                      className={`inline-flex items-center justify-center gap-2 rounded-md px-3 py-2 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                        active
                          ? 'bg-[#19242C] text-[#F4F7F6] border border-[#F4F7F6]/12'
                          : 'text-[#AAB6BC] hover:text-[#F4F7F6] border border-transparent'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Active Input Surface */}
            {inputTab === 'zip' && (
              <div>
                <input
                  ref={zipInputRef}
                  id="sentinel-zip-input"
                  type="file"
                  accept=".zip,application/zip"
                  className="sr-only"
                  onChange={handleZipInputChange}
                />
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsDragOver(true);
                  }}
                  onDragLeave={() => setIsDragOver(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setIsDragOver(false);
                    handleZipSelect(e.dataTransfer.files?.[0]);
                  }}
                  className={`rounded-lg border border-dashed p-5 text-center transition-colors ${
                    isDragOver
                      ? 'border-[#69DDA5] bg-[#69DDA5]/8'
                      : zipFile
                        ? 'border-[#69DDA5]/45 bg-[#19242C]/65'
                        : 'border-[#F4F7F6]/16 bg-[#0B1015]/55 hover:border-[#F4F7F6]/30'
                  }`}
                >
                  {zipFile ? (
                    <div className="flex flex-col sm:flex-row items-center justify-between gap-3 text-left">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="flex h-9 w-9 items-center justify-center rounded-md bg-[#69DDA5]/15 text-[#69DDA5] shrink-0">
                          <Check className="h-4 w-4" aria-hidden="true" />
                        </div>
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#F4F7F6] truncate">{zipFile.name}</p>
                          <p className="font-mono text-xs text-[#AAB6BC] tabular-nums">
                            {(zipFile.size / 1024).toFixed(1)} KB · Validated ZIP ready
                          </p>
                        </div>
                      </div>
                      <label
                        htmlFor="sentinel-zip-input"
                        className="text-xs font-medium text-[#AAB6BC] hover:text-[#F4F7F6] underline underline-offset-4 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Change file
                      </label>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <p className="text-sm text-[#F4F7F6]">
                        Drag and drop your project <span className="font-mono text-[#69DDA5]">.zip</span> archive here
                      </p>
                      <p className="text-xs text-[#AAB6BC]">
                        Up to 25 MB · Path-traversal and decompression-bomb protected
                      </p>
                      <div className="pt-1">
                        <label
                          htmlFor="sentinel-zip-input"
                          className="inline-block rounded-md border border-[#F4F7F6]/16 bg-[#19242C] px-4 py-2 text-xs font-medium text-[#F4F7F6] transition-colors hover:bg-[#202D35] cursor-pointer"
                        >
                          Browse ZIP file
                        </label>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {inputTab === 'folder' && (
              <div>
                <input
                  ref={folderInputRef}
                  id="sentinel-folder-input"
                  type="file"
                  multiple
                  // @ts-expect-error webkitdirectory is supported by Chromium/WebKit/Gecko directory pickers
                  webkitdirectory=""
                  directory=""
                  className="sr-only"
                  onChange={handleFolderInputChange}
                />
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsFolderDragOver(true);
                  }}
                  onDragLeave={() => setIsFolderDragOver(false)}
                  onDrop={handleFolderDrop}
                  className={`rounded-lg border border-dashed p-5 text-center space-y-2.5 transition-colors ${
                    isFolderDragOver
                      ? 'border-[#69DDA5] bg-[#69DDA5]/8'
                      : folderSelection
                        ? 'border-[#69DDA5]/45 bg-[#19242C]/65'
                        : 'border-[#F4F7F6]/16 bg-[#0B1015]/55 hover:border-[#F4F7F6]/30'
                  }`}
                >
                  {folderSelection ? (
                    <div className="space-y-2 text-left">
                      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                        <div className="flex items-center gap-3 min-w-0">
                          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-[#69DDA5]/15 text-[#69DDA5] shrink-0">
                            <Check className="h-4 w-4" aria-hidden="true" />
                          </div>
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-[#F4F7F6] truncate">
                              {folderSelection.folderName}
                            </p>
                            <p className="font-mono text-xs text-[#AAB6BC] tabular-nums">
                              {folderSelection.files.length} source files prepared ({(folderSelection.totalAcceptedBytes / 1024).toFixed(1)} KB) · {folderSelection.skippedCount} skipped
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          {nativePickerSupported && (
                            <button
                              type="button"
                              onClick={handleNativeDirectoryPick}
                              className="text-xs font-medium text-[#AAB6BC] hover:text-[#F4F7F6] underline underline-offset-4 whitespace-nowrap cursor-pointer"
                            >
                              Pick another
                            </button>
                          )}
                          <label
                            htmlFor="sentinel-folder-input"
                            className="text-xs font-medium text-[#AAB6BC] hover:text-[#F4F7F6] underline underline-offset-4 whitespace-nowrap cursor-pointer"
                          >
                            {nativePickerSupported ? 'Browse fallback' : 'Choose another folder'}
                          </label>
                        </div>
                      </div>
                      {folderSelection.skippedReasons.length > 0 && (
                        <p className="font-mono text-[11px] text-[#AAB6BC]/85 truncate">
                          Excluded: {folderSelection.skippedReasons.slice(0, 3).join(' · ')}
                        </p>
                      )}
                    </div>
                  ) : (
                    <>
                      <p className="text-sm text-[#F4F7F6]">
                        Drag and drop a local folder here, or select a directory with browser permission
                      </p>
                      <p className="text-xs text-[#AAB6BC]">
                        Binaries, images, <span className="font-mono">node_modules</span>, and <span className="font-mono">.git</span> are skipped before reading · Up to {INGESTION_LIMITS.maxFiles} source files / 60 MB
                      </p>
                      {isReadingFolder && folderProgress && (
                        <p className="font-mono text-xs text-[#69DDA5] tabular-nums">
                          Inspecting folder... {folderProgress.accepted} source accepted · {folderProgress.skipped} skipped
                        </p>
                      )}
                      <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                        {nativePickerSupported && (
                          <button
                            type="button"
                            disabled={isReadingFolder}
                            onClick={handleNativeDirectoryPick}
                            className="rounded-md border border-[#69DDA5]/35 bg-[#19242C] px-4 py-2 text-xs font-medium text-[#F4F7F6] transition-colors hover:bg-[#202D35] disabled:opacity-50 cursor-pointer"
                          >
                            {isReadingFolder ? 'Reading folder...' : 'Select Local Folder'}
                          </button>
                        )}
                        <label
                          htmlFor="sentinel-folder-input"
                          className={`inline-block rounded-md border border-[#F4F7F6]/16 bg-[#19242C] px-4 py-2 text-xs font-medium text-[#F4F7F6] transition-colors hover:bg-[#202D35] cursor-pointer ${
                            isReadingFolder ? 'opacity-50 pointer-events-none' : ''
                          }`}
                        >
                          {isReadingFolder
                            ? 'Reading folder...'
                            : nativePickerSupported
                              ? 'Browse Folder (Fallback)'
                              : 'Select Local Folder'}
                        </label>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {inputTab === 'github' && (
              <div className="space-y-2">
                <label htmlFor="sentinel-github-url" className="block text-xs font-medium text-[#AAB6BC]">
                  Public GitHub Repository URL
                </label>
                <input
                  id="sentinel-github-url"
                  type="url"
                  value={githubUrl}
                  onChange={(e) => {
                    setGithubUrl(e.target.value);
                    clearErrors();
                  }}
                  placeholder="https://github.com/owner/repository"
                  className="w-full rounded-lg border border-[#F4F7F6]/14 bg-[#0B1015]/85 px-3.5 py-2.5 font-mono text-sm text-[#F4F7F6] placeholder:text-[#AAB6BC]/50 focus:border-[#69DDA5] focus:outline-none"
                />
                <p className="text-xs text-[#AAB6BC]">
                  Public repositories are fetched securely on the server without running git hooks. Private repositories require a server-configured <span className="font-mono">GITHUB_TOKEN</span> (never exposed to the browser).
                </p>
              </div>
            )}

            {/* Scan Scope Selector */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-[#AAB6BC]">Scan Scope</span>
                <span className="font-mono text-[11px] text-[#69DDA5]">
                  Configures active detection engines
                </span>
              </div>
              <div role="radiogroup" aria-label="Scan scope" className="grid grid-cols-3 gap-2">
                {SCOPE_OPTIONS.map((opt) => {
                  const Icon = opt.icon;
                  const selected = scanMode === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => setScanMode(opt.id)}
                      className={`flex items-center justify-center gap-2 rounded-lg border px-3 py-2.5 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                        selected
                          ? 'border-[#69DDA5]/60 bg-[#69DDA5]/12 text-[#F4F7F6]'
                          : 'border-[#F4F7F6]/10 bg-[#0B1015]/50 text-[#AAB6BC] hover:border-[#F4F7F6]/20 hover:text-[#F4F7F6]'
                      }`}
                    >
                      <Icon className={`h-4 w-4 shrink-0 ${selected ? 'text-[#69DDA5]' : 'text-[#AAB6BC]'}`} aria-hidden="true" />
                      <span>{opt.label}</span>
                    </button>
                  );
                })}
              </div>
              <p className="text-xs leading-relaxed text-[#AAB6BC]">{activeScopeMeta.description}</p>
            </div>

            {/* Inline Error State */}
            {displayedError && (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-lg border border-[#EF7777]/35 bg-[#EF7777]/10 px-3.5 py-2.5 text-xs text-[#F4F7F6]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF7777]" aria-hidden="true" />
                <span>{displayedError}</span>
              </div>
            )}

            {/* Primary CTA + Transparent Built-In Test Fixture Action */}
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 pt-1">
              <button
                type="submit"
                disabled={isSubmitting}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-[#69DDA5] px-5 py-3 text-sm font-semibold text-[#0B1015] transition-colors hover:bg-[#7CE5B2] disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <span>{isSubmitting ? 'Starting Analysis...' : 'Analyse my project'}</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>

              <button
                type="button"
                disabled={isSubmitting}
                onClick={() => {
                  clearErrors();
                  onSubmit({ type: 'fixture', mode: scanMode });
                }}
                className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#F4F7F6]/14 bg-[#111920]/90 px-4 py-3 text-xs font-medium text-[#AAB6BC] transition-colors hover:border-[#F4F7F6]/28 hover:text-[#F4F7F6] disabled:opacity-50 whitespace-nowrap cursor-pointer"
                title="Runs Sentinel's real deterministic engines against the built-in synthetic TypeScript/React/Express test fixture"
              >
                <FlaskConical className="h-3.5 w-3.5 text-[#83B8EC] shrink-0" aria-hidden="true" />
                <span>Scan test fixture</span>
              </button>
            </div>
          </form>

          {recentScans.length > 0 && onOpenScan && (
            <section
              aria-label="Recent workspace scans"
              data-testid="recent-scans-panel"
              className="sentinel-glass-subtle rounded-xl px-4 py-3.5 space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-[0.05em] text-[#AAB6BC]">
                  <History className="h-3.5 w-3.5 text-[#69DDA5]" aria-hidden="true" />
                  Saved Workspace Scans
                </span>
                <span className="font-mono text-[10px] text-[#AAB6BC]/75">
                  Persisted in this workspace
                </span>
              </div>
              <ul className="divide-y divide-[#F4F7F6]/[0.06]">
                {recentScans.slice(0, 4).map((item) => (
                  <li key={item.scanId} className="flex items-center justify-between gap-2 py-2 first:pt-0.5 last:pb-0">
                    <button
                      type="button"
                      onClick={() => onOpenScan(item.scanId)}
                      className="flex flex-1 items-center justify-between gap-3 text-left min-w-0 group cursor-pointer"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-[#F4F7F6] group-hover:text-[#69DDA5] truncate transition-colors">
                          {item.projectName}
                        </p>
                        <p className="font-mono text-[10px] text-[#AAB6BC] truncate">
                          {item.mode === 'fullstack' ? 'Full Stack' : item.mode} · {item.status} ·{' '}
                          {item.uniqueFindingCount} finding{item.uniqueFindingCount === 1 ? '' : 's'}
                        </p>
                      </div>
                      <span className="font-mono text-[10px] text-[#83B8EC] shrink-0">
                        Open →
                      </span>
                    </button>
                    {onDeleteScan && item.status !== 'running' && (
                      <button
                        type="button"
                        aria-label={`Delete scan ${item.projectName}`}
                        onClick={() => onDeleteScan(item.scanId)}
                        className="rounded p-1 text-[#AAB6BC]/70 hover:bg-[#19242C] hover:text-[#EF7777] cursor-pointer shrink-0"
                        title="Remove saved scan"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </li>
                ))}
              </ul>
              <p
                data-testid="workspace-session-disclosure"
                className="border-t border-[#F4F7F6]/[0.06] pt-2 text-[11px] leading-relaxed text-[#AAB6BC]/80"
              >
                Scan history is scoped to this browser workspace cookie. Clearing browser cookies removes access to saved scans here; export important reports as JSON or HTML.
              </p>
            </section>
          )}
          {recentScans.length === 0 && (
            <p
              data-testid="workspace-session-disclosure"
              className="px-1 text-[11px] leading-relaxed text-[#AAB6BC]/75"
            >
              Anonymous workspace session: scan history belongs to this browser workspace. Clearing cookies removes access to prior scans; export important reports as JSON or HTML.
            </p>
          )}
        </div>

        {/* Right column: Open space showcasing the 3D application-protection container + concise legend */}
        <div className="hidden lg:flex lg:col-span-6 xl:col-span-6 flex-col justify-end min-h-[480px] pointer-events-none">
          <div className="ml-auto max-w-xs sentinel-glass-subtle rounded-lg px-4 py-3 space-y-1.5">
            <p className="font-mono text-[11px] text-[#69DDA5]">
              Application Architecture Model
            </p>
            <p className="text-xs leading-relaxed text-[#AAB6BC]">
              Conceptual view of frontend, backend, API conduits, and database boundaries under static inspection. Sentinel inspects source code before release and does not act as a runtime firewall.
            </p>
          </div>
        </div>
      </div>
    </main>
  );
};
