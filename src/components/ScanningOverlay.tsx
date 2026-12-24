import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Ban,
  CheckCircle2,
  Circle,
  Clock,
  Cpu,
  FileCode2,
  Loader2,
  MinusCircle,
  RotateCcw,
  StopCircle,
} from 'lucide-react';
import type {
  LanguageSelectionMode,
  ScanLiveTelemetry,
  ScanMode,
  ScanStageState,
  ScanStatus,
} from '../../shared/types';
import { getScanCompletionPresentation } from '../utils/coverageTerminology';

interface ScanningOverlayProps {
  projectName: string;
  mode: ScanMode;
  languageMode?: LanguageSelectionMode;
  stages: ScanStageState[];
  telemetry?: ScanLiveTelemetry | null;
  status?: ScanStatus;
  startedAtMs?: number;
  isTransitioning: boolean;
  isCoverageIncomplete?: boolean;
  isCancelling?: boolean;
  error: string | null;
  onCancel?: () => void;
  onSkipTransition?: () => void;
  onRetry: () => void;
}

function formatLanguageMode(mode?: LanguageSelectionMode): string {
  if (mode === 'javascript_typescript') return 'JavaScript / TypeScript';
  if (mode === 'python') return 'Python';
  return 'Auto-detect';
}

function formatElapsed(ms: number): string {
  const safe = Math.max(0, ms);
  const totalSec = Math.floor(safe / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  const tenths = Math.floor((safe % 1000) / 100);
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}.${tenths}`;
}

export const ScanningOverlay: React.FC<ScanningOverlayProps> = ({
  projectName,
  mode,
  languageMode = 'auto',
  stages,
  telemetry,
  status = 'running',
  startedAtMs,
  isTransitioning,
  isCoverageIncomplete = false,
  isCancelling = false,
  error,
  onCancel,
  onSkipTransition,
  onRetry,
}) => {
  const effectiveStart = telemetry?.startedAtMs || startedAtMs || Date.now();
  const [elapsedMs, setElapsedMs] = useState(0);

  const isTerminal =
    isTransitioning ||
    Boolean(error) ||
    status === 'cancelled' ||
    status === 'failed' ||
    status === 'interrupted' ||
    status === 'completed' ||
    status === 'partial';

  useEffect(() => {
    setElapsedMs(Math.max(0, Date.now() - effectiveStart));
    if (isTerminal) return;
    const interval = window.setInterval(() => {
      setElapsedMs(Math.max(0, Date.now() - effectiveStart));
    }, 100);
    return () => window.clearInterval(interval);
  }, [effectiveStart, isTerminal]);

  const applicableStages = stages.filter((s) => s.status !== 'skipped');
  const finishedApplicable = applicableStages.filter(
    (s) => s.status === 'completed' || s.status === 'partial',
  ).length;
  const runningStage = stages.find((s) => s.status === 'running');
  const isCancelled = status === 'cancelled';
  const effectiveStatus: ScanStatus = error && !isCancelled ? 'failed' : status;
  const completionPresentation = getScanCompletionPresentation(
    effectiveStatus,
    isCoverageIncomplete,
  );
  const accessibleStatusMessage = isTransitioning
    ? `${completionPresentation.heading}. ${completionPresentation.sublabel} Opening Security Overview.`
    : isCancelled
      ? 'Scan cancelled before completion.'
      : error
        ? `Analysis failed: ${error}`
        : runningStage
          ? `Scanning ${projectName}: ${runningStage.label}`
          : `Running static security analysis on ${projectName}`;

  return (
    <main
      id="sentinel-main"
      className="relative z-10 mx-auto flex min-h-[calc(100vh-4rem)] w-full max-w-4xl flex-col items-center justify-center px-4 py-8 sm:py-10"
    >
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {accessibleStatusMessage}
      </div>

      <div
        data-testid="scanning-overlay-card"
        data-scan-status={effectiveStatus}
        className={`sentinel-panel w-full rounded-2xl p-5 sm:p-7 transition-[border-color,opacity] duration-300 ${
          isTransitioning ? 'opacity-95 border-[#9DB0FF]/45' : 'opacity-100'
        }`}
      >
        {/* Header & Live Status */}
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#2C3650] pb-4">
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2 font-mono text-xs">
              {isTransitioning ? (
                <span
                  className="inline-flex items-center gap-1.5 font-medium"
                  style={{ color: completionPresentation.color }}
                >
                  {completionPresentation.tone === 'success' ? (
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {completionPresentation.heading} · Opening Security Overview
                </span>
              ) : isCancelled ? (
                <span className="inline-flex items-center gap-1.5 text-[#E5C36D] font-medium">
                  <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                  {completionPresentation.heading}
                </span>
              ) : error ? (
                <span className="inline-flex items-center gap-1.5 text-[#F07178] font-medium">
                  <AlertCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  {completionPresentation.heading}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-[#88BCE8]">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  {runningStage ? runningStage.label : 'Running deterministic static analysis'}
                </span>
              )}
            </div>

            <h1 className="sn-display text-2xl sm:text-4xl text-[#EEF1F8] truncate">
              {projectName}
            </h1>

            <p className="font-mono text-xs text-[#C9D1E2]">
              Scope:{' '}
              <span className="text-[#EEF1F8]">
                {mode === 'fullstack' ? 'Full Stack' : mode === 'frontend' ? 'Frontend' : 'Backend'}
              </span>{' '}
              · Language:{' '}
              <span className="text-[#EEF1F8]">{formatLanguageMode(languageMode)}</span> · Stages:{' '}
              <span className="tabular-nums text-[#EEF1F8]">
                {finishedApplicable}/{Math.max(1, applicableStages.length)}
              </span>
            </p>
            {isTransitioning && (
              <p className="text-xs text-[#B4BDD0] pt-0.5">{completionPresentation.sublabel}</p>
            )}
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <div className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3 py-1.5 font-mono text-xs text-[#EEF1F8] tabular-nums">
              <Clock className="h-3.5 w-3.5 text-[#8792AB]" aria-hidden="true" />
              <span>{formatElapsed(elapsedMs)}</span>
            </div>

            {isTransitioning && onSkipTransition && (
              <button
                type="button"
                onClick={onSkipTransition}
                data-testid="open-overview-now-button"
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#9DB0FF] px-3.5 py-1.5 text-xs font-semibold text-[#0B0E17] hover:bg-[#BCC9FF] transition-colors cursor-pointer"
              >
                <span>Open Overview</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}

            {!isTerminal && onCancel && (
              <button
                type="button"
                disabled={isCancelling}
                onClick={onCancel}
                data-testid="cancel-scan-button"
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#F07178]/45 bg-[#F07178]/10 px-3 py-1.5 text-xs font-medium text-[#F07178] hover:bg-[#F07178]/20 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <StopCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{isCancelling ? 'Cancelling...' : 'Cancel Scan'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Honest Non-Fabricated Activity Indicator */}
        <div
          className="mt-4 h-1.5 w-full overflow-hidden rounded-full bg-[#1A2133]"
          aria-hidden="true"
        >
          {isTransitioning ? (
            <div
              className="h-full w-full"
              style={{ backgroundColor: completionPresentation.color }}
            />
          ) : isCancelled ? (
            <div className="h-full w-full bg-[#E5C36D]" />
          ) : error ? (
            <div className="h-full w-full bg-[#F07178]" />
          ) : (
            <div className="sentinel-indeterminate-bar h-full w-1/3 rounded-full bg-[#88BCE8]" />
          )}
        </div>

        {/* Live Telemetry Summary Strip */}
        <div
          aria-label="Live scan telemetry"
          className="mt-4 grid grid-cols-1 sm:grid-cols-3 gap-2.5"
        >
          <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#8792AB]">
              <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Files Processed</span>
            </div>
            <p className="mt-1 font-mono text-sm font-semibold text-[#EEF1F8] tabular-nums">
              {telemetry
                ? `${telemetry.filesAnalyzed} analyzed / ${telemetry.filesDiscovered} seen`
                : 'Discovering files...'}
            </p>
            {telemetry && telemetry.filesSkipped > 0 && (
              <p className="mt-0.5 font-mono text-[11px] text-[#8792AB] tabular-nums">
                {telemetry.filesSkipped} skipped safely
              </p>
            )}
          </div>

          <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#8792AB]">
              <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Detected Languages</span>
            </div>
            <p className="mt-1 text-xs font-medium text-[#EEF1F8] truncate">
              {telemetry && telemetry.detectedLanguages.length > 0
                ? telemetry.detectedLanguages.join(', ')
                : 'Inspecting project manifests...'}
            </p>
          </div>

          <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5">
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#8792AB]">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Active Engines</span>
            </div>
            <p className="mt-1 text-xs font-medium text-[#EEF1F8] truncate">
              {telemetry && telemetry.activeEngines.length > 0
                ? `${telemetry.activeEngines.length} engine(s) active`
                : 'Preparing deterministic engines'}
            </p>
            {telemetry && telemetry.activeEngines.length > 0 && (
              <p className="mt-0.5 font-mono text-[11px] text-[#8792AB] truncate">
                {telemetry.activeEngines.slice(0, 2).join(' · ')}
              </p>
            )}
          </div>
        </div>

        {/* Live Telemetry Warnings (e.g. excluded language files or unsupported files) */}
        {telemetry && telemetry.warnings.length > 0 && (
          <div className="mt-3 rounded-lg border border-[#E5C36D]/35 bg-[#E5C36D]/10 px-3.5 py-2.5 text-xs text-[#EEF1F8] flex items-start gap-2">
            <AlertTriangle className="h-4 w-4 text-[#E5C36D] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="space-y-0.5">
              {telemetry.warnings.map((w, idx) => (
                <p key={idx} className="text-[#EEF1F8]/90 leading-relaxed">
                  {w}
                </p>
              ))}
            </div>
          </div>
        )}

        {/* Stage Checklist */}
        <ol className="mt-4 divide-y divide-[#252E44] overflow-hidden rounded-xl border border-[#2C3650] bg-[#0B0E17]" aria-label="Security scan stages">
          {stages.map((stage) => {
            let icon = <Circle className="h-4 w-4 text-[#64747D] shrink-0" aria-hidden="true" />;
            let statusLabel = 'Pending';
            let statusColor = 'text-[#8792AB]';

            if (stage.status === 'running' && isTerminal) {
              // A dead or finished scan must not keep spinning.
              icon = <MinusCircle className="h-4 w-4 text-[#E5C36D] shrink-0" aria-hidden="true" />;
              statusLabel = 'Not finished';
              statusColor = 'text-[#E5C36D]';
            } else if (stage.status === 'running') {
              icon = (
                <Loader2
                  className="h-4 w-4 animate-spin text-[#88BCE8] shrink-0"
                  aria-hidden="true"
                />
              );
              statusLabel = 'Running';
              statusColor = 'text-[#88BCE8]';
            } else if (stage.status === 'completed') {
              icon = (
                <CheckCircle2 className="h-4 w-4 text-[#75DDB1] shrink-0" aria-hidden="true" />
              );
              statusLabel = 'Completed';
              statusColor = 'text-[#75DDB1]';
            } else if (stage.status === 'partial') {
              icon = (
                <AlertTriangle className="h-4 w-4 text-[#E5C36D] shrink-0" aria-hidden="true" />
              );
              statusLabel = 'Partial';
              statusColor = 'text-[#E5C36D]';
            } else if (stage.status === 'skipped') {
              icon = <MinusCircle className="h-4 w-4 text-[#8792AB] shrink-0" aria-hidden="true" />;
              statusLabel = 'Skipped';
              statusColor = 'text-[#8792AB]';
            } else if (stage.status === 'cancelled') {
              icon = <Ban className="h-4 w-4 text-[#E5C36D] shrink-0" aria-hidden="true" />;
              statusLabel = 'Cancelled';
              statusColor = 'text-[#E5C36D]';
            } else if (stage.status === 'failed') {
              icon = <AlertCircle className="h-4 w-4 text-[#F07178] shrink-0" aria-hidden="true" />;
              statusLabel = 'Failed';
              statusColor = 'text-[#F07178]';
            }

            return (
              <li
                key={stage.id}
                className={`flex items-start justify-between gap-4 border-l-[3px] px-3.5 py-2 transition-colors ${
                  stage.status === 'running' && !isTerminal
                    ? 'border-l-[#88BCE8] bg-[#1A2133]'
                    : 'border-l-transparent'
                }`}
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div key={statusLabel} className="mt-0.5 animate-sentinel-panel">{icon}</div>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-[#EEF1F8]">{stage.label}</p>
                    <p className="text-xs text-[#B4BDD0] leading-relaxed">{stage.detail}</p>
                  </div>
                </div>
                <span className={`font-mono text-[11px] whitespace-nowrap shrink-0 ${statusColor}`}>
                  {statusLabel}
                </span>
              </li>
            );
          })}
        </ol>

        {/* Terminal Cancelled / Error Feedback & Recovery */}
        {(isCancelled || error) && (
          <div
            role="alert"
            className={`animate-sentinel-panel mt-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 rounded-lg border p-4 ${
              isCancelled
                ? 'border-[#E5C36D]/45 bg-[#E5C36D]/10'
                : 'border-[#F07178]/45 bg-[#F07178]/10'
            }`}
          >
            <div className="text-xs text-[#EEF1F8]">
              <p className={`font-semibold ${isCancelled ? 'text-[#E5C36D]' : 'text-[#F07178]'}`}>
                {isCancelled ? 'Scan cancelled before completion' : 'Scan failed'}
              </p>
              <p className="mt-1 text-[#B4BDD0]">
                {error || 'Analysis was stopped before generating a security report.'}
              </p>
            </div>
            <button
              type="button"
              onClick={onRetry}
              autoFocus
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#1A2133] border border-[#2C3650] px-3.5 py-2 text-xs font-medium text-[#EEF1F8] hover:bg-[#252E44] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Return to Project Intake
            </button>
          </div>
        )}
      </div>
    </main>
  );
};
