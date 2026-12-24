import React from 'react';
import {
  AlertCircle,
  Eye,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { SampleProjectMetadata } from '../../shared/types';

interface SampleProjectLibraryProps {
  samples: SampleProjectMetadata[];
  loading: boolean;
  error: string | null;
  submitError?: string | null;
  isSubmitting: boolean;
  submittingSampleId?: string | null;
  onViewProject: (sample: SampleProjectMetadata) => void;
  onScanSample: (sample: SampleProjectMetadata) => void;
}

function formatApproxSize(bytes: number): string {
  if (bytes < 1024) return `~${bytes} B`;
  return `~${(bytes / 1024).toFixed(1)} KB`;
}

export const SampleProjectLibrary: React.FC<SampleProjectLibraryProps> = ({
  samples,
  loading,
  error,
  submitError,
  isSubmitting,
  submittingSampleId,
  onViewProject,
  onScanSample,
}) => {
  return (
    <section
      id="sample-projects"
      aria-labelledby="sample-library-heading"
      data-testid="sample-project-library"
      className="w-full space-y-6 scroll-mt-20"
    >
      <div className="flex flex-col gap-1.5 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h2
            id="sample-library-heading"
            className="font-display text-2xl font-semibold tracking-[-0.02em] text-[#F1F5F5]"
          >
            Try Sentinel with sample projects
          </h2>
          <p className="text-sm text-[#B3C0C6]">
            Explore what Sentinel detects across intentionally vulnerable and hardened reference APIs before scanning your own repository.
          </p>
        </div>
        <span className="font-mono text-xs text-[#82939C] whitespace-nowrap shrink-0">
          Direct server-side static analysis · No upload required
        </span>
      </div>

      {submitError && (
        <div
          role="alert"
          data-testid="sample-scan-error"
          className="animate-sentinel-panel flex items-start gap-2.5 rounded-xl border border-[#F07178]/45 bg-[#F07178]/10 px-4 py-3 text-xs text-[#F1F5F5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#F07178]" aria-hidden="true" />
          <span>{submitError}</span>
        </div>
      )}

      {loading ? (
        <div className="sentinel-panel flex items-center gap-2.5 rounded-xl px-5 py-7 text-xs text-[#B3C0C6]">
          <Loader2 className="h-4 w-4 animate-spin text-[#75DDB1]" aria-hidden="true" />
          <span>Loading built-in sample projects...</span>
        </div>
      ) : error ? (
        <div
          role="alert"
          className="animate-sentinel-panel flex items-start gap-2.5 rounded-xl border border-[#F07178]/40 bg-[#F07178]/10 px-4 py-3 text-xs text-[#F1F5F5]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#F07178]" aria-hidden="true" />
          <span>{error}</span>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          {samples.map((sample) => {
            const isVulnerable = sample.projectType === 'vulnerable';
            const isThisSampleSubmitting = isSubmitting && submittingSampleId === sample.id;
            return (
              <article
                key={sample.id}
                data-testid={`sample-card-${sample.id}`}
                className="sentinel-panel group flex flex-col justify-between rounded-xl p-5 sm:p-6 transition-colors duration-150 hover:border-[#415665]"
              >
                <div className="space-y-3.5">
                  {/* Top Row: Clean Title + Unboxed Semantic Classification */}
                  <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                    <h3 className="font-display text-lg font-semibold tracking-[-0.015em] text-[#F1F5F5]">
                      {sample.name}
                    </h3>
                    <span
                      className={`inline-flex items-center gap-1.5 text-xs font-medium shrink-0 ${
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

                  {/* Clean Unboxed Metadata Line */}
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-xs text-[#B3C0C6] tabular-nums">
                    <span className="text-[#F1F5F5]">{sample.language}</span>
                    <span aria-hidden="true" className="text-[#30404B]">·</span>
                    <span>{sample.framework}</span>
                    <span aria-hidden="true" className="text-[#30404B]">·</span>
                    <span>
                      {sample.fileCount} files ({formatApproxSize(sample.totalBytes)})
                    </span>
                  </div>

                  {/* Description */}
                  <p className="text-[13px] leading-relaxed text-[#B3C0C6]">
                    {sample.shortDescription}
                  </p>

                  {/* Hairline-Separated Coverage Signal */}
                  <p className="border-t border-[#30404B]/70 pt-3 font-mono text-xs leading-relaxed text-[#B3C0C6]">
                    {sample.demonstratesLabel}
                  </p>
                </div>

                {/* Actions */}
                <div className="mt-5 flex flex-wrap items-center gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => onViewProject(sample)}
                    aria-label={`View project ${sample.name}`}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#30404B] bg-[#192630] px-4 py-2 text-xs font-medium text-[#F1F5F5] transition-colors hover:border-[#415665] hover:bg-[#22323D] whitespace-nowrap cursor-pointer"
                  >
                    <Eye className="h-3.5 w-3.5 text-[#83B8E5] shrink-0" aria-hidden="true" />
                    <span>View project</span>
                  </button>

                  <button
                    type="button"
                    disabled={isSubmitting}
                    onClick={() => onScanSample(sample)}
                    aria-label={`Scan this sample ${sample.name}`}
                    className={`inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-xs font-semibold transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer ${
                      isVulnerable
                        ? 'bg-[#75DDB1] text-[#0B1117] hover:bg-[#97EAC6]'
                        : 'border border-[#75DDB1]/45 bg-[#18382E] text-[#75DDB1] hover:bg-[#1F4A3D] hover:text-[#97EAC6]'
                    }`}
                  >
                    {isThisSampleSubmitting ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" aria-hidden="true" />
                    ) : (
                      <Play className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    )}
                    <span>{isThisSampleSubmitting ? 'Starting scan...' : 'Scan this sample'}</span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
};
