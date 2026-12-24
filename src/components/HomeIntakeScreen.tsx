import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Cpu,
  FileArchive,
  FlaskConical,
  FolderOpen,
  GitBranch,
  History,
  Layers,
  Loader2,
  Monitor,
  Server,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { INGESTION_LIMITS } from '../../shared/ingestionFilter';
import type {
  LanguageSelectionMode,
  SampleProjectDetail,
  SampleProjectMetadata,
  ScanMode,
  ScanSummaryItem,
} from '../../shared/types';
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
import { SampleCodePreviewModal } from './SampleCodePreviewModal';
import { SampleProjectLibrary } from './SampleProjectLibrary';

export type InputTab = 'zip' | 'folder' | 'github';

export interface IntakeSubmission {
  type: InputTab | 'fixture' | 'sample';
  mode: ScanMode;
  languageMode: LanguageSelectionMode;
  sampleId?: string;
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
  sampleProjects?: SampleProjectMetadata[];
  samplesLoading?: boolean;
  samplesError?: string | null;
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
    description:
      'Client secrets, XSS/DOM sinks, token storage, open redirects, frontend dependencies, and maintainability signals.',
    icon: Monitor,
  },
  {
    id: 'backend',
    label: 'Backend',
    description:
      'SQL/NoSQL injection, command injection, path traversal, SSRF, BOLA/IDOR, templates, XXE, contextual config, and container checks.',
    icon: Server,
  },
  {
    id: 'fullstack',
    label: 'Full Stack',
    description:
      'Combined frontend + backend static analysis across client-server trust boundaries and configuration.',
    icon: Layers,
  },
];

const LANGUAGE_OPTIONS: {
  id: LanguageSelectionMode;
  label: string;
}[] = [
  { id: 'auto', label: 'Auto-detect' },
  { id: 'javascript_typescript', label: 'JavaScript / TypeScript' },
  { id: 'python', label: 'Python' },
];

export const HomeIntakeScreen: React.FC<HomeIntakeScreenProps> = ({
  isSubmitting,
  error,
  recentScans = [],
  sampleProjects = [],
  samplesLoading = false,
  samplesError = null,
  onClearError,
  onSubmit,
  onOpenScan,
  onDeleteScan,
}) => {
  const [typedText, setTypedText] = useState('');
  const [typingDone, setTypingDone] = useState(false);

  const [inputTab, setInputTab] = useState<InputTab>('zip');
  const [scanMode, setScanMode] = useState<ScanMode>('fullstack');
  const [languageMode, setLanguageMode] = useState<LanguageSelectionMode>('auto');

  const [zipFile, setZipFile] = useState<File | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [isFolderDragOver, setIsFolderDragOver] = useState(false);

  const [folderSelection, setFolderSelection] = useState<PreparedFolderResult | null>(null);
  const [isReadingFolder, setIsReadingFolder] = useState(false);
  const [folderProgress, setFolderProgress] = useState<FolderReadProgress | null>(null);

  const [githubUrl, setGithubUrl] = useState('');
  const [localValidationError, setLocalValidationError] = useState<string | null>(null);

  const [previewSample, setPreviewSample] = useState<SampleProjectMetadata | null>(null);
  const [previewDetail, setPreviewDetail] = useState<SampleProjectDetail | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [submittingSampleId, setSubmittingSampleId] = useState<string | null>(null);
  const [lastSubmissionWasSample, setLastSubmissionWasSample] = useState(false);
  const [showConfigDetails, setShowConfigDetails] = useState(false);

  const zipInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const nativePickerSupported = canUseNativeDirectoryPicker();

  useEffect(() => {
    if (!isSubmitting) {
      setSubmittingSampleId(null);
    }
  }, [isSubmitting]);

  useEffect(() => {
    const input = folderInputRef.current;
    if (!input) return;
    input.setAttribute('webkitdirectory', '');
    input.setAttribute('directory', '');
    (input as HTMLInputElement & { webkitdirectory?: boolean }).webkitdirectory = true;
  }, [inputTab]);

  useEffect(() => {
    setTypedText(SECOND_PHRASE);
    setTypingDone(true);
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
        return;
      }
      if (
        err instanceof DOMException &&
        (err.name === 'SecurityError' || err.name === 'NotAllowedError')
      ) {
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

  const handleViewSampleProject = async (sample: SampleProjectMetadata) => {
    setPreviewSample(sample);
    setPreviewDetail(null);
    setPreviewError(null);
    setPreviewLoading(true);
    try {
      const resp = await fetch(`/api/samples/${encodeURIComponent(sample.id)}`, {
        credentials: 'same-origin',
      });
      const data = (await resp.json().catch(() => ({}))) as SampleProjectDetail & {
        error?: string;
      };
      if (!resp.ok || !Array.isArray(data.files)) {
        setPreviewError(data.error || 'Unable to load sample project source files.');
      } else {
        setPreviewDetail(data);
      }
    } catch {
      setPreviewError('Network error while loading sample project source files.');
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleScanSampleProject = (sample: SampleProjectMetadata) => {
    clearErrors();
    setPreviewSample(null);
    setSubmittingSampleId(sample.id);
    setLastSubmissionWasSample(true);
    onSubmit({
      type: 'sample',
      sampleId: sample.id,
      mode: scanMode,
      languageMode,
    });
  };

  const handlePrimarySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    clearErrors();
    setLastSubmissionWasSample(false);

    if (inputTab === 'zip') {
      if (!zipFile) {
        setLocalValidationError('Select or drop a .zip project archive first.');
        return;
      }
      onSubmit({ type: 'zip', mode: scanMode, languageMode, zipFile });
      return;
    }

    if (inputTab === 'folder') {
      if (!folderSelection || folderSelection.files.length === 0) {
        setLocalValidationError(
          'Select or drop a local project folder containing source files first.',
        );
        return;
      }
      onSubmit({
        type: 'folder',
        mode: scanMode,
        languageMode,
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
        setLocalValidationError(
          'Enter a public GitHub repository URL (e.g. https://github.com/owner/repo).',
        );
        return;
      }
      if (!/^https:\/\/github\.com\/[a-zA-Z0-9-]+\/[a-zA-Z0-9._-]+/i.test(trimmed)) {
        setLocalValidationError(
          'URL must be a valid public https://github.com/<owner>/<repo> address.',
        );
        return;
      }
      onSubmit({ type: 'github', mode: scanMode, languageMode, githubUrl: trimmed });
    }
  };

  const displayedError = localValidationError || (!lastSubmissionWasSample ? error : null);
  const activeScopeMeta = SCOPE_OPTIONS.find((s) => s.id === scanMode)!;

  // Explicit source readiness status for clear user feedback
  let sourceStatusLabel = 'No project selected';
  let sourceStatusColor = 'text-[#82939C]';
  if (isSubmitting && !lastSubmissionWasSample) {
    sourceStatusLabel = 'Uploading & validating...';
    sourceStatusColor = 'text-[#88BCE8]';
  } else if (displayedError) {
    sourceStatusLabel = 'Validation failed';
    sourceStatusColor = 'text-[#F07178]';
  } else if (isReadingFolder) {
    sourceStatusLabel = 'Inspecting folder...';
    sourceStatusColor = 'text-[#88BCE8]';
  } else if (inputTab === 'zip' && zipFile) {
    sourceStatusLabel = 'ZIP ready';
    sourceStatusColor = 'text-[#75DDB1]';
  } else if (inputTab === 'folder' && folderSelection) {
    sourceStatusLabel = 'Folder ready';
    sourceStatusColor = 'text-[#75DDB1]';
  } else if (inputTab === 'github' && githubUrl.trim().length > 0) {
    sourceStatusLabel = 'Repository URL entered';
    sourceStatusColor = 'text-[#75DDB1]';
  }

  return (
    <main
      id="sentinel-main"
      className="relative z-10 mx-auto flex w-full max-w-[1440px] flex-col px-4 sm:px-6 lg:px-8"
    >
      <section
        id="intake-section"
        className="grid min-h-[calc(100vh-3.75rem)] grid-cols-1 items-center gap-5 py-2.5 lg:grid-cols-12 lg:gap-8 lg:py-3 scroll-mt-16"
      >
        {/* Left column: Hero statement + Integrated graphite intake panel */}
        <div className="lg:col-span-6 xl:col-span-6 flex flex-col gap-2.5 animate-sentinel-enter">
          <div className="space-y-1.5 rounded-xl bg-[#0B1117]/80 p-3 backdrop-blur-[2px] lg:rounded-none lg:bg-transparent lg:p-0 lg:backdrop-blur-none">
            <div className="sentinel-editorial-kicker"><span aria-hidden="true" className="sentinel-kicker-mark"/>SENTINEL / LOCAL WORKSPACE</div>
            <h1 className="font-display sentinel-hero-heading text-3xl font-semibold leading-[1.05] tracking-[-0.028em] text-[#F1F5F5] sm:text-4xl xl:text-[44px] [text-wrap:balance]">
              <span className="block">You build.</span>
              <span className="block text-[#F1F5F5]">
                {typedText || SECOND_PHRASE}
                <span
                  aria-hidden="true"
                  className={`sentinel-cursor ${typingDone ? 'opacity-80' : ''}`}
                />
              </span>
            </h1>

            <p className="max-w-xl text-sm leading-snug text-[#C5D1D7] sm:text-[15px]">
              Discover vulnerabilities. Understand the risks. Secure your application before it reaches production.
            </p>
          </div>

          {/* Integrated Intake Panel */}
          <form
            onSubmit={handlePrimarySubmit}
            data-testid="intake-form"
            className="sentinel-glass sentinel-intake-studio rounded-xl p-3.5 sm:p-4 space-y-2.5"
            noValidate
          >
            {/* Step 1: Project Source */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-[#F1F5F5]">
                  Project Source
                </span>
                <span className={`font-mono text-[11px] ${sourceStatusColor}`}>
                  {sourceStatusLabel}
                </span>
              </div>

              <div
                role="tablist"
                aria-label="Project input method"
                className="grid grid-cols-3 gap-1 rounded-lg bg-[#0B1117] p-1 border border-[#30404B]"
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
                      className={`inline-flex items-center justify-center gap-1.5 rounded-md px-2.5 py-2 text-xs sm:text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                        active
                          ? 'bg-[#22323D] text-[#F1F5F5] border border-[#30404B]'
                          : 'text-[#B3C0C6] hover:text-[#F1F5F5] border border-transparent'
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Active Upload Destination */}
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
                  className={`rounded-lg border border-dashed p-3.5 text-center transition-colors ${
                    isDragOver
                      ? 'border-[#75DDB1] bg-[#18382E]/50'
                      : zipFile
                        ? 'border-[#75DDB1]/55 bg-[#192630]'
                        : 'border-[#30404B] bg-[#0B1117] hover:border-[#415665]'
                  }`}
                >
                  {zipFile ? (
                    <div className="flex flex-col sm:flex-row items-center justify-between gap-3 text-left">
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="flex h-8 w-8 items-center justify-center rounded-md bg-[#18382E] text-[#75DDB1] shrink-0">
                          <Check className="h-4 w-4" aria-hidden="true" />
                        </div>
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#F1F5F5] truncate">
                            {zipFile.name}
                          </p>
                          <p className="font-mono text-xs text-[#B3C0C6] tabular-nums">
                            {(zipFile.size / 1024).toFixed(1)} KB · Validated ZIP ready
                          </p>
                        </div>
                      </div>
                      <label
                        htmlFor="sentinel-zip-input"
                        className="text-xs font-medium text-[#75DDB1] hover:text-[#97EAC6] underline underline-offset-4 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Change file
                      </label>
                    </div>
                  ) : (
                    <div className="flex flex-col items-center justify-between gap-2.5 sm:flex-row sm:text-left">
                      <div className="space-y-0.5">
                        <p className="text-[13px] font-medium text-[#F1F5F5]">
                          Drop a project <span className="font-mono text-[#75DDB1]">.zip</span> archive here
                        </p>
                        <p className="text-xs text-[#82939C]">
                          Up to 25 MB · Path-traversal &amp; zip-bomb protected · Never executed
                        </p>
                      </div>
                      <label
                        htmlFor="sentinel-zip-input"
                        className="inline-flex shrink-0 items-center justify-center rounded-lg border border-[#30404B] bg-[#192630] px-3.5 py-2 text-xs font-medium text-[#F1F5F5] transition-colors hover:border-[#415665] hover:bg-[#22323D] whitespace-nowrap cursor-pointer"
                      >
                        Browse ZIP
                      </label>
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
                  className={`rounded-lg border border-dashed p-4 text-center space-y-2.5 transition-colors ${
                    isFolderDragOver
                      ? 'border-[#75DDB1] bg-[#18382E]/50'
                      : folderSelection
                        ? 'border-[#75DDB1]/55 bg-[#192630]'
                        : 'border-[#30404B] bg-[#0B1117] hover:border-[#415665]'
                  }`}
                >
                  {folderSelection ? (
                    <div className="space-y-2 text-left">
                      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                        <div className="flex items-center gap-3 min-w-0">
                          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-[#18382E] text-[#75DDB1] shrink-0">
                            <Check className="h-4 w-4" aria-hidden="true" />
                          </div>
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-[#F1F5F5] truncate">
                              {folderSelection.folderName}
                            </p>
                            <p className="font-mono text-xs text-[#B3C0C6] tabular-nums">
                              {folderSelection.files.length} source files ({(folderSelection.totalAcceptedBytes / 1024).toFixed(1)} KB) · {folderSelection.skippedCount} skipped
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          {nativePickerSupported && (
                            <button
                              type="button"
                              onClick={handleNativeDirectoryPick}
                              className="text-xs font-medium text-[#75DDB1] hover:text-[#97EAC6] underline underline-offset-4 whitespace-nowrap cursor-pointer"
                            >
                              Pick another
                            </button>
                          )}
                          <label
                            htmlFor="sentinel-folder-input"
                            className="text-xs font-medium text-[#B3C0C6] hover:text-[#F1F5F5] underline underline-offset-4 whitespace-nowrap cursor-pointer"
                          >
                            {nativePickerSupported ? 'Browse fallback' : 'Choose another'}
                          </label>
                        </div>
                      </div>
                      {folderSelection.skippedReasons.length > 0 && (
                        <p className="font-mono text-[11px] text-[#82939C] truncate">
                          Excluded: {folderSelection.skippedReasons.slice(0, 3).join(' · ')}
                        </p>
                      )}
                    </div>
                  ) : (
                    <>
                      <p className="text-[13px] font-medium text-[#F1F5F5]">
                        Drag and drop a local folder here, or select a directory
                      </p>
                      <p className="text-xs text-[#82939C]">
                        Binaries, <span className="font-mono">node_modules</span>, and <span className="font-mono">.git</span> are excluded · Up to {INGESTION_LIMITS.maxFiles} files / 60 MB
                      </p>
                      {isReadingFolder && folderProgress && (
                        <p className="inline-flex items-center gap-1.5 font-mono text-xs text-[#88BCE8] tabular-nums">
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          Inspecting folder... {folderProgress.accepted} accepted · {folderProgress.skipped} skipped
                        </p>
                      )}
                      <div className="flex flex-wrap items-center justify-center gap-2 pt-0.5">
                        {nativePickerSupported && (
                          <button
                            type="button"
                            disabled={isReadingFolder}
                            onClick={handleNativeDirectoryPick}
                            className="rounded-lg border border-[#75DDB1]/45 bg-[#18382E] px-3.5 py-2 text-xs font-medium text-[#75DDB1] transition-colors hover:bg-[#1F4A3D] disabled:opacity-50 cursor-pointer"
                          >
                            {isReadingFolder ? 'Reading folder...' : 'Select Local Folder'}
                          </button>
                        )}
                        <label
                          htmlFor="sentinel-folder-input"
                          className={`inline-block rounded-lg border border-[#30404B] bg-[#192630] px-3.5 py-2 text-xs font-medium text-[#F1F5F5] transition-colors hover:bg-[#22323D] cursor-pointer ${
                            isReadingFolder ? 'opacity-50 pointer-events-none' : ''
                          }`}
                        >
                          {isReadingFolder
                            ? 'Reading folder...'
                            : nativePickerSupported
                              ? 'Browse Folder'
                              : 'Select Local Folder'}
                        </label>
                      </div>
                    </>
                  )}
                </div>
              </div>
            )}

            {inputTab === 'github' && (
              <div className="space-y-1.5">
                <label
                  htmlFor="sentinel-github-url"
                  className="block text-xs font-medium text-[#B3C0C6]"
                >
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
                  className="w-full rounded-lg border border-[#30404B] bg-[#0B1117] px-3.5 py-2 font-mono text-sm text-[#F1F5F5] placeholder:text-[#64747D] focus:border-[#75DDB1] focus:outline-none transition-colors"
                />
                <p className="text-xs text-[#82939C]">
                  Fetched securely on the server without running git hooks. Private repositories require server-side <span className="font-mono">GITHUB_TOKEN</span>.
                </p>
              </div>
            )}

            {/* Inline Source Validation Error placed directly under active input */}
            {displayedError && (
              <div
                role="alert"
                className="animate-sentinel-panel flex items-start gap-2.5 rounded-lg border border-[#F07178]/45 bg-[#F07178]/10 px-3.5 py-2.5 text-xs text-[#F1F5F5]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#F07178]" aria-hidden="true" />
                <span>{displayedError}</span>
              </div>
            )}

            {/* Compact Grouped Scan Configuration: Language + Scope + Collapsible Details */}
            <div
              className="space-y-2.5 border-t border-[#30404B]/70 pt-2.5"
              data-testid="scan-configuration-section"
            >
              {/* Project Language */}
              <div className="space-y-1.5" data-testid="project-language-selector">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#F1F5F5]">
                    <Cpu className="h-3.5 w-3.5 text-[#83B8E5]" aria-hidden="true" />
                    Project Language
                  </span>
                  <span className="font-mono text-[11px] text-[#82939C]">
                    JS/TS &amp; Python engines
                  </span>
                </div>
                <div
                  role="radiogroup"
                  aria-label="Project language"
                  className="grid grid-cols-1 gap-1.5 sm:grid-cols-3"
                >
                  {LANGUAGE_OPTIONS.map((opt) => {
                    const selected = languageMode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        onClick={() => setLanguageMode(opt.id)}
                        className={`flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                          selected
                            ? 'border-[#75DDB1]/65 bg-[#18382E] text-[#F1F5F5]'
                            : 'border-[#30404B] bg-[#0B1117] text-[#B3C0C6] hover:border-[#415665] hover:text-[#F1F5F5]'
                        }`}
                      >
                        <Code2
                          className={`h-3.5 w-3.5 shrink-0 ${selected ? 'text-[#75DDB1]' : 'text-[#82939C]'}`}
                          aria-hidden="true"
                        />
                        <span>{opt.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Scan Scope */}
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#F1F5F5]">
                    Scan Scope
                  </span>
                  <button
                    type="button"
                    aria-expanded={showConfigDetails}
                    onClick={() => setShowConfigDetails((v) => !v)}
                    data-testid="toggle-scan-config-details"
                    className="inline-flex items-center gap-1 font-mono text-[11px] text-[#75DDB1] hover:text-[#97EAC6] transition-colors cursor-pointer"
                  >
                    <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
                    <span>{showConfigDetails ? 'Hide scan configuration details' : 'Scan configuration details'}</span>
                    {showConfigDetails ? (
                      <ChevronUp className="h-3 w-3" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="h-3 w-3" aria-hidden="true" />
                    )}
                  </button>
                </div>
                <div role="radiogroup" aria-label="Scan scope" className="grid grid-cols-3 gap-1.5">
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
                        className={`flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                          selected
                            ? 'border-[#75DDB1]/65 bg-[#18382E] text-[#F1F5F5]'
                            : 'border-[#30404B] bg-[#0B1117] text-[#B3C0C6] hover:border-[#415665] hover:text-[#F1F5F5]'
                        }`}
                      >
                        <Icon
                          className={`h-3.5 w-3.5 shrink-0 ${selected ? 'text-[#75DDB1]' : 'text-[#82939C]'}`}
                          aria-hidden="true"
                        />
                        <span>{opt.label}</span>
                      </button>
                    );
                  })}
                </div>

                {/* Collapsible Secondary Configuration & Scope Summary */}
                {showConfigDetails && (
                  <div
                    data-testid="scan-config-details-panel"
                    className="rounded-lg border border-[#30404B] bg-[#0B1117] px-3 py-2.5 text-xs space-y-1.5"
                  >
                    <p className="text-[#C5D1D7] leading-relaxed">
                      <span className="font-semibold text-[#F1F5F5]">{activeScopeMeta.label} scope:</span>{' '}
                      {activeScopeMeta.description}
                    </p>
                    <p className="font-mono text-[11px] text-[#82939C]">
                      Static AST, taint tracing, secrets, dependency advisories &amp; contextual config · Project code is never executed.
                    </p>
                  </div>
                )}
              </div>
            </div>

            {/* Sticky Primary Action Bar inside Intake Panel */}
            <div
              data-testid="intake-action-bar"
              className="sticky bottom-0 z-10 -mx-3.5 -mb-3.5 sm:-mx-4 sm:-mb-4 mt-2 flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 rounded-b-xl border-t border-[#30404B]/80 bg-[#111B23]/95 px-3.5 py-3 sm:px-4 backdrop-blur-sm"
            >
              <button
                type="submit"
                disabled={isSubmitting}
                data-testid="primary-analyze-cta"
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-[#75DDB1] px-5 py-2.5 text-sm font-semibold text-[#0B1117] transition-colors hover:bg-[#97EAC6] disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <span>{isSubmitting ? 'Starting Analysis...' : 'Analyse my project'}</span>
                <ArrowRight className="h-4 w-4 shrink-0" aria-hidden="true" />
              </button>

              <button
                type="button"
                disabled={isSubmitting}
                onClick={() => {
                  clearErrors();
                  setLastSubmissionWasSample(false);
                  onSubmit({ type: 'fixture', mode: scanMode, languageMode });
                }}
                className="inline-flex items-center justify-center gap-2 rounded-lg border border-[#30404B] bg-[#192630] px-4 py-2.5 text-[13px] font-medium text-[#C5D1D7] transition-colors hover:border-[#415665] hover:bg-[#22323D] hover:text-[#F1F5F5] disabled:opacity-50 whitespace-nowrap cursor-pointer"
                title="Runs Sentinel's real deterministic engines against the built-in TypeScript/React/Express test fixture"
              >
                <FlaskConical className="h-3.5 w-3.5 text-[#83B8E5] shrink-0" aria-hidden="true" />
                <span>Scan test fixture</span>
              </button>
            </div>
          </form>

          {/* Saved Workspace Scans */}
          {recentScans.length > 0 && onOpenScan && (
            <section
              aria-label="Recent workspace scans"
              data-testid="recent-scans-panel"
              className="sentinel-panel rounded-xl px-4 py-3.5 space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-[#B3C0C6]">
                  <History className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                  Saved Workspace Scans
                </span>
                <span className="font-mono text-[11px] text-[#82939C]">
                  Persisted locally
                </span>
              </div>
              <ul className="divide-y divide-[#22323D]">
                {recentScans.slice(0, 4).map((item) => (
                  <li
                    key={item.scanId}
                    className="flex items-center justify-between gap-2 py-2 first:pt-0.5 last:pb-0"
                  >
                    <button
                      type="button"
                      onClick={() => onOpenScan(item.scanId)}
                      className="flex flex-1 items-center justify-between gap-3 text-left min-w-0 group cursor-pointer"
                    >
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-[#F1F5F5] group-hover:text-[#75DDB1] truncate transition-colors">
                          {item.projectName}
                        </p>
                        <p className="font-mono text-[11px] text-[#82939C] truncate">
                          {item.mode === 'fullstack' ? 'Full Stack' : item.mode} · {item.status} ·{' '}
                          {item.uniqueFindingCount} finding{item.uniqueFindingCount === 1 ? '' : 's'}
                        </p>
                      </div>
                      <span className="font-mono text-[11px] text-[#83B8E5] group-hover:text-[#75DDB1] shrink-0">
                        Open →
                      </span>
                    </button>
                    {onDeleteScan &&
                      item.status !== 'queued' &&
                      item.status !== 'initializing' &&
                      item.status !== 'running' &&
                      item.status !== 'cancelling' && (
                      <button
                        type="button"
                        aria-label={`Delete scan ${item.projectName}`}
                        onClick={() => onDeleteScan(item.scanId)}
                        className="rounded p-1 text-[#82939C] hover:bg-[#192630] hover:text-[#F07178] cursor-pointer shrink-0 transition-colors"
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
                className="border-t border-[#22323D] pt-2 text-[11px] leading-relaxed text-[#82939C]"
              >
                Scan history is scoped to this browser workspace cookie. Clearing browser cookies removes access to saved scans; export important reports as JSON or HTML.
              </p>
            </section>
          )}
          {recentScans.length === 0 && (
            <p
              data-testid="workspace-session-disclosure"
              className="px-1 text-[11px] leading-relaxed text-[#82939C]"
            >
              Anonymous workspace session: scan history belongs to this browser workspace. Clearing cookies removes access to prior scans; export important reports as JSON or HTML.
            </p>
          )}
        </div>

        {/* Right column: Open space showcasing the 3D application-protection model */}
        <div className="hidden lg:flex lg:col-span-6 xl:col-span-6 flex-col justify-end min-h-[420px] xl:min-h-[470px] pointer-events-none">
          <div className="ml-auto max-w-[310px] sentinel-glass-subtle sentinel-model-caption rounded-xl px-3.5 py-2.5 space-y-1">
            <p className="font-mono text-[11px] font-medium text-[#75DDB1]">
              Application Architecture Model
            </p>
            <p className="text-xs leading-relaxed text-[#C5D1D7]">
              Conceptual view of frontend, backend, API conduits, and database boundaries under static inspection. Sentinel inspects source code before release and does not act as a runtime firewall.
            </p>
          </div>
        </div>
      </section>

      {/* Built-in Sample Project Library on solid graphite canvas */}
      <div className="sentinel-section-backdrop -mx-4 sm:-mx-6 lg:-mx-8 px-4 sm:px-6 lg:px-8 pt-12 pb-16 mt-4">
        <div className="border-t border-[#30404B] pt-10">
          <SampleProjectLibrary
            samples={sampleProjects}
            loading={samplesLoading}
            error={samplesError}
            submitError={lastSubmissionWasSample ? error : null}
            isSubmitting={isSubmitting}
            submittingSampleId={submittingSampleId}
            onViewProject={handleViewSampleProject}
            onScanSample={handleScanSampleProject}
          />
        </div>
      </div>

      {/* Read-Only Sample Code Preview Modal */}
      <SampleCodePreviewModal
        sample={previewSample}
        detail={previewDetail}
        loading={previewLoading}
        error={previewError}
        isSubmitting={isSubmitting}
        onClose={() => setPreviewSample(null)}
        onScanSample={handleScanSampleProject}
      />
    </main>
  );
};
