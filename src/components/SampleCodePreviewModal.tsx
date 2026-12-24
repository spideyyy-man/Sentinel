import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  Code2,
  FileCode2,
  FileText,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { SampleProjectDetail, SampleProjectMetadata } from '../../shared/types';

interface SampleCodePreviewModalProps {
  sample: SampleProjectMetadata | null;
  detail: SampleProjectDetail | null;
  loading: boolean;
  error: string | null;
  isSubmitting: boolean;
  onClose: () => void;
  onScanSample: (sample: SampleProjectMetadata) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export const SampleCodePreviewModal: React.FC<SampleCodePreviewModalProps> = ({
  sample,
  detail,
  loading,
  error,
  isSubmitting,
  onClose,
  onScanSample,
}) => {
  const [selectedFilePath, setSelectedFilePath] = useState<string | null>(null);

  useEffect(() => {
    if (detail && detail.files.length > 0) {
      setSelectedFilePath((prev) => {
        if (prev && detail.files.some((f) => f.path === prev)) return prev;
        return detail.files[0].path;
      });
    } else {
      setSelectedFilePath(null);
    }
  }, [detail]);

  useEffect(() => {
    if (!sample) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose, sample]);

  if (!sample) return null;

  const activeFile =
    detail?.files.find((f) => f.path === selectedFilePath) || detail?.files[0] || null;
  const codeLines = activeFile ? activeFile.content.replace(/\r\n/g, '\n').split('\n') : [];
  const isVulnerable = sample.projectType === 'vulnerable';

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="sample-preview-modal-title"
      data-testid="sample-code-preview-modal"
      className="animate-sentinel-fade fixed inset-0 z-50 flex items-center justify-center bg-[#06090D]/85 p-3 sm:p-6 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-[#2C3650] bg-[#121726] shadow-2xl">
        {/* Modal Header */}
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#2C3650] px-5 py-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-baseline gap-3">
              <h2
                id="sample-preview-modal-title"
                className="font-display text-lg font-semibold text-[#EEF1F8]"
              >
                {sample.name}
              </h2>
              <span
                className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                  isVulnerable ? 'text-[#F07178]' : 'text-[#75DDB1]'
                }`}
              >
                {isVulnerable ? (
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                )}
                <span>{sample.typeLabel}</span>
              </span>
            </div>
            <p className="font-mono text-xs text-[#B4BDD0]">
              {sample.language} · {sample.framework} · {sample.fileCount} files ·{' '}
              {formatBytes(sample.totalBytes)} · Read-only preview
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={isSubmitting}
              onClick={() => onScanSample(sample)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#9DB0FF] px-3.5 py-2 text-xs font-semibold text-[#0B0E17] transition-colors hover:bg-[#BCC9FF] disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <Play className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{isSubmitting ? 'Starting Scan...' : 'Scan this sample'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close sample project preview"
              className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-2 text-[#B4BDD0] transition-colors hover:bg-[#252E44] hover:text-[#EEF1F8] cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="flex min-h-[340px] flex-1 flex-col overflow-hidden md:flex-row">
          {loading ? (
            <div className="flex flex-1 items-center justify-center gap-2.5 p-10 text-sm text-[#B4BDD0]">
              <Loader2 className="h-4 w-4 animate-spin text-[#9DB0FF]" aria-hidden="true" />
              <span>Loading sample source files...</span>
            </div>
          ) : error ? (
            <div className="flex flex-1 items-center justify-center p-10">
              <div
                role="alert"
                className="animate-sentinel-panel flex max-w-md items-start gap-2.5 rounded-lg border border-[#F07178]/40 bg-[#F07178]/10 p-4 text-xs text-[#EEF1F8]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#F07178]" aria-hidden="true" />
                <span>{error}</span>
              </div>
            </div>
          ) : detail && detail.files.length > 0 ? (
            <>
              {/* File Tree Sidebar */}
              <aside
                aria-label="Sample project files"
                className="w-full shrink-0 border-b border-[#2C3650] bg-[#0B0E17] md:w-64 md:border-b-0 md:border-r overflow-y-auto max-h-44 md:max-h-none"
              >
                <div className="border-b border-[#252E44] px-3.5 py-2.5 font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
                  Project Files ({detail.files.length})
                </div>
                <ul className="p-1.5 space-y-0.5">
                  {detail.files.map((file) => {
                    const active = activeFile?.path === file.path;
                    const isDoc =
                      file.path.toLowerCase().endsWith('.md') ||
                      file.path.toLowerCase().endsWith('.txt');
                    return (
                      <li key={file.path}>
                        <button
                          type="button"
                          onClick={() => setSelectedFilePath(file.path)}
                          className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition-colors cursor-pointer ${
                            active
                              ? 'bg-[#1E2750] text-[#EEF1F8] border border-[#9DB0FF]/45'
                              : 'text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] border border-transparent'
                          }`}
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            {isDoc ? (
                              <FileText className="h-3.5 w-3.5 shrink-0 text-[#83B8E5]" aria-hidden="true" />
                            ) : (
                              <FileCode2
                                className={`h-3.5 w-3.5 shrink-0 ${active ? 'text-[#75DDB1]' : 'text-[#8792AB]'}`}
                                aria-hidden="true"
                              />
                            )}
                            <span className="font-mono text-xs truncate">{file.path}</span>
                          </span>
                          <span className="font-mono text-[11px] text-[#8792AB] shrink-0 tabular-nums">
                            {formatBytes(file.size)}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </aside>

              {/* Read-Only Code Viewer */}
              <div className="flex flex-1 flex-col overflow-hidden bg-[#070A11]">
                {activeFile && (
                  <>
                    <div className="flex items-center justify-between gap-3 border-b border-[#252E44] bg-[#121726] px-4 py-2.5">
                      <span className="inline-flex items-center gap-2 font-mono text-xs text-[#EEF1F8] truncate">
                        <Code2 className="h-3.5 w-3.5 text-[#9DB0FF] shrink-0" aria-hidden="true" />
                        <span className="truncate">{activeFile.path}</span>
                      </span>
                      <span className="font-mono text-[11px] text-[#8792AB] shrink-0 tabular-nums">
                        {codeLines.length} lines · {formatBytes(activeFile.size)}
                      </span>
                    </div>
                    <div className="flex-1 overflow-auto p-3 sm:p-4 font-mono text-xs leading-relaxed">
                      <table className="w-full border-collapse">
                        <tbody>
                          {codeLines.map((line, idx) => (
                            <tr key={idx} className="hover:bg-[#121726]">
                              <td className="select-none pr-4 text-right align-top text-[11px] text-[#64747D] tabular-nums w-10">
                                {idx + 1}
                              </td>
                              <td className="whitespace-pre text-[#EEF1F8]/92">
                                <code>{line.length > 0 ? line : ' '}</code>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </div>
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center p-10 text-xs text-[#B4BDD0]">
              No readable source files were found in this sample project.
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#2C3650] bg-[#0B0E17] px-5 py-3 text-xs text-[#B4BDD0]">
          <span className="truncate">{sample.demonstratesLabel}</span>
          <span className="font-mono text-[11px] text-[#8792AB]">
            Static inspection only · Sample code is never executed
          </span>
        </div>
      </div>
    </div>
  );
};
