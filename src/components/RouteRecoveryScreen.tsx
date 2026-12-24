import React from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Clock,
  FileWarning,
  Loader2,
  Lock,
  RotateCcw,
} from 'lucide-react';
import type { ScanStageState } from '../../shared/types';

export type RecoveryKind =
  | 'loading'
  | 'not_found'
  | 'missing_scan'
  | 'access_denied'
  | 'interrupted'
  | 'missing_finding'
  | 'error';

interface RouteRecoveryScreenProps {
  kind: RecoveryKind;
  title: string;
  message: string;
  detail?: string;
  stages?: ScanStageState[];
  canReturnOverview?: boolean;
  onReturnHome: () => void;
  onReturnOverview?: () => void;
  onRetryLoad?: () => void;
}

export const RouteRecoveryScreen: React.FC<RouteRecoveryScreenProps> = ({
  kind,
  title,
  message,
  detail,
  stages,
  canReturnOverview,
  onReturnHome,
  onReturnOverview,
  onRetryLoad,
}) => {
  const icon =
    kind === 'loading' ? (
      <Loader2 className="h-6 w-6 animate-spin text-[#88BCE8]" aria-hidden="true" />
    ) : kind === 'access_denied' ? (
      <Lock className="h-6 w-6 text-[#E5C36D]" aria-hidden="true" />
    ) : kind === 'interrupted' ? (
      <Clock className="h-6 w-6 text-[#E5C36D]" aria-hidden="true" />
    ) : kind === 'missing_finding' || kind === 'missing_scan' ? (
      <FileWarning className="h-6 w-6 text-[#83B8E5]" aria-hidden="true" />
    ) : (
      <AlertTriangle className="h-6 w-6 text-[#F07178]" aria-hidden="true" />
    );

  const badgeText =
    kind === 'loading'
      ? 'Restoring persisted scan'
      : kind === 'not_found'
        ? '404 · Route not found'
        : kind === 'access_denied'
          ? '403 · Workspace isolation'
          : kind === 'interrupted'
            ? 'Interrupted analysis'
            : kind === 'missing_finding'
              ? 'Finding not found'
              : kind === 'missing_scan'
                ? 'Session unavailable'
                : 'Recovery required';

  return (
    <main
      id="sentinel-main"
      data-testid="route-recovery-screen"
      data-recovery-kind={kind}
      className="relative z-10 mx-auto flex min-h-[calc(100vh-4rem)] w-full max-w-2xl flex-col items-center justify-center px-4 py-12"
    >
      <div key={kind} className="sentinel-panel animate-sentinel-panel w-full rounded-xl p-6 sm:p-8 space-y-5">
        <div className="flex items-start gap-4">
          <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#30404B] bg-[#0B1117] shrink-0">
            {icon}
          </div>
          <div className="min-w-0 space-y-1.5">
            <p className="font-mono text-xs uppercase tracking-wider text-[#82939C]">
              {badgeText}
            </p>
            <h1 className="font-display text-xl sm:text-2xl font-semibold text-[#F1F5F5]">
              {title}
            </h1>
            <p className="text-sm leading-relaxed text-[#B3C0C6]">{message}</p>
            {detail && (
              <p className="font-mono text-xs text-[#82939C] break-all pt-1">{detail}</p>
            )}
          </div>
        </div>

        {stages && stages.length > 0 && (
          <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-4 space-y-2">
            <p className="font-mono text-[11px] uppercase tracking-wider text-[#82939C]">
              Last Recorded Pipeline Stages
            </p>
            <ul className="space-y-1.5 text-xs">
              {stages.map((st) => (
                <li key={st.id} className="flex items-center justify-between gap-3">
                  <span className="text-[#F1F5F5] truncate">{st.label}</span>
                  <span
                    className={`font-mono text-[11px] shrink-0 ${
                      st.status === 'completed'
                        ? 'text-[#75DDB1]'
                        : st.status === 'failed'
                          ? 'text-[#F07178]'
                          : st.status === 'partial' || st.status === 'cancelled'
                            ? 'text-[#E5C36D]'
                            : 'text-[#82939C]'
                    }`}
                  >
                    {st.status}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {kind !== 'loading' && (
          <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-[#30404B]">
            {canReturnOverview && onReturnOverview && (
              <button
                type="button"
                onClick={onReturnOverview}
                className="inline-flex items-center gap-2 rounded-lg border border-[#75DDB1]/45 bg-[#18382E] px-4 py-2 text-xs font-semibold text-[#75DDB1] hover:bg-[#1F4A3D] cursor-pointer"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Back to Security Overview
              </button>
            )}
            {onRetryLoad && (
              <button
                type="button"
                onClick={onRetryLoad}
                className="inline-flex items-center gap-2 rounded-lg border border-[#30404B] bg-[#192630] px-4 py-2 text-xs font-medium text-[#F1F5F5] hover:bg-[#22323D] cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Retry
              </button>
            )}
            <button
              type="button"
              onClick={onReturnHome}
              className="inline-flex items-center gap-2 rounded-lg bg-[#75DDB1] px-4 py-2 text-xs font-semibold text-[#0B1117] hover:bg-[#97EAC6] cursor-pointer"
            >
              Start New Analysis
            </button>
          </div>
        )}
      </div>
    </main>
  );
};
