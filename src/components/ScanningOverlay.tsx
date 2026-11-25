import React from 'react';
import { AlertCircle, CheckCircle2, Circle, Loader2, MinusCircle, RotateCcw } from 'lucide-react';
import type { ScanMode, ScanStageState } from '../../shared/types';

interface ScanningOverlayProps {
  projectName: string;
  mode: ScanMode;
  stages: ScanStageState[];
  isTransitioning: boolean;
  error: string | null;
  onRetry: () => void;
}

export const ScanningOverlay: React.FC<ScanningOverlayProps> = ({
  projectName,
  mode,
  stages,
  isTransitioning,
  error,
  onRetry,
}) => {
  const completedCount = stages.filter(
    (s) => s.status === 'completed' || s.status === 'partial' || s.status === 'skipped',
  ).length;

  return (
    <main className="relative z-10 mx-auto flex min-h-[calc(100vh-4rem)] w-full max-w-2xl flex-col items-center justify-center px-4 py-10">
      <div
        className={`sentinel-glass w-full rounded-xl p-6 sm:p-8 transition-opacity duration-500 ${
          isTransitioning ? 'opacity-25' : 'opacity-100'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#F4F7F6]/[0.08] pb-5">
          <div>
            <p className="font-mono text-xs text-[#69DDA5]">
              {isTransitioning
                ? 'Analysis complete · Entering Security Overview'
                : error
                  ? 'Analysis interrupted'
                  : 'Running deterministic static analysis'}
            </p>
            <h1 className="mt-1.5 font-display text-2xl font-semibold text-[#F4F7F6]">
              {projectName}
            </h1>
            <p className="mt-1 font-mono text-xs text-[#AAB6BC]">
              Scope: {mode === 'fullstack' ? 'Full Stack' : mode === 'frontend' ? 'Frontend' : 'Backend'} · Stage {completedCount} of {stages.length}
            </p>
          </div>
          <span className="font-mono text-xs text-[#AAB6BC] tabular-nums">
            Live backend stream
          </span>
        </div>

        <ol className="mt-5 space-y-2.5" aria-label="Security scan stages">
          {stages.map((stage) => {
            let icon = <Circle className="h-4 w-4 text-[#AAB6BC]/40 shrink-0" aria-hidden="true" />;
            let statusLabel = 'Pending';
            let statusColor = 'text-[#AAB6BC]/60';

            if (stage.status === 'running') {
              icon = <Loader2 className="h-4 w-4 animate-spin text-[#69DDA5] shrink-0" aria-hidden="true" />;
              statusLabel = 'Running';
              statusColor = 'text-[#69DDA5]';
            } else if (stage.status === 'completed') {
              icon = <CheckCircle2 className="h-4 w-4 text-[#69DDA5] shrink-0" aria-hidden="true" />;
              statusLabel = 'Completed';
              statusColor = 'text-[#69DDA5]';
            } else if (stage.status === 'partial') {
              icon = <AlertCircle className="h-4 w-4 text-[#E6B96B] shrink-0" aria-hidden="true" />;
              statusLabel = 'Partial';
              statusColor = 'text-[#E6B96B]';
            } else if (stage.status === 'skipped') {
              icon = <MinusCircle className="h-4 w-4 text-[#AAB6BC]/60 shrink-0" aria-hidden="true" />;
              statusLabel = 'Skipped';
              statusColor = 'text-[#AAB6BC]';
            } else if (stage.status === 'failed') {
              icon = <AlertCircle className="h-4 w-4 text-[#EF7777] shrink-0" aria-hidden="true" />;
              statusLabel = 'Failed';
              statusColor = 'text-[#EF7777]';
            }

            return (
              <li
                key={stage.id}
                className="flex items-start justify-between gap-4 rounded-lg border border-[#F4F7F6]/[0.06] bg-[#0B1015]/60 px-3.5 py-2.5"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="mt-0.5">{icon}</div>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#F4F7F6]">{stage.label}</p>
                    <p className="text-xs text-[#AAB6BC] leading-relaxed">{stage.detail}</p>
                  </div>
                </div>
                <span className={`font-mono text-[11px] whitespace-nowrap shrink-0 ${statusColor}`}>
                  {statusLabel}
                </span>
              </li>
            );
          })}
        </ol>

        {error && (
          <div className="mt-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 rounded-lg border border-[#EF7777]/35 bg-[#EF7777]/10 p-4">
            <div className="text-xs text-[#F4F7F6]">
              <p className="font-semibold text-[#EF7777]">Scan failed</p>
              <p className="mt-1 text-[#AAB6BC]">{error}</p>
            </div>
            <button
              type="button"
              onClick={onRetry}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#19242C] border border-[#F4F7F6]/16 px-3.5 py-2 text-xs font-medium text-[#F4F7F6] hover:bg-[#202D35] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Return to Intake
            </button>
          </div>
        )}
      </div>
    </main>
  );
};
