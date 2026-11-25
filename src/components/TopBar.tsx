import React from 'react';
import { ArrowLeft, Download, RotateCcw, Shield } from 'lucide-react';
import { THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type { Finding, ScanResult, ThreatPerspectiveId } from '../../shared/types';

export type ActiveScreen =
  | 'home'
  | 'scanning'
  | 'overview'
  | 'classification'
  | 'finding'
  | 'not_found'
  | 'recovery';

interface TopBarProps {
  screen: ActiveScreen;
  scan: ScanResult | null;
  selectedPerspective: ThreatPerspectiveId | null;
  selectedFinding: Finding | null;
  onNavigateOverview: () => void;
  onNavigateClassification: (id: ThreatPerspectiveId) => void;
  onNewScan: () => void;
  onExportJson: () => void;
  onExportHtml: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  screen,
  scan,
  selectedPerspective,
  selectedFinding,
  onNavigateOverview,
  onNavigateClassification,
  onNewScan,
  onExportJson,
  onExportHtml,
}) => {
  return (
    <header className="relative z-30 w-full border-b border-[#F4F7F6]/[0.07] bg-[#0B1015]/88">
      <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-6 px-4 sm:px-6 lg:px-8">
        {/* Zone 1: Single clean wordmark */}
        <button
          type="button"
          onClick={screen === 'home' ? undefined : onNewScan}
          aria-label="Sentinel Home"
          className="flex items-center gap-2.5 text-left text-[#F4F7F6] transition-opacity hover:opacity-90 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Shield className="h-5 w-5 text-[#69DDA5]" aria-hidden="true" />
          <span className="font-display text-lg font-semibold tracking-[0.12em]">
            SENTINEL
          </span>
        </button>

        {/* Zone 2: Minimal contextual navigation / breadcrumbs */}
        <nav aria-label="Breadcrumb" className="hidden md:flex items-center gap-2 text-sm text-[#AAB6BC] min-w-0">
          {screen === 'home' && (
            <span className="font-mono text-xs text-[#AAB6BC]">
              Application Security Intelligence · Static AST &amp; Data-Flow Engine
            </span>
          )}
          {screen === 'scanning' && (
            <span className="font-mono text-xs text-[#69DDA5]">
              Active Analysis Session
            </span>
          )}
          {scan && (screen === 'overview' || screen === 'classification' || screen === 'finding') && (
            <div className="flex items-center gap-2 truncate">
              <button
                type="button"
                onClick={onNavigateOverview}
                className={`transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  screen === 'overview'
                    ? 'text-[#F4F7F6] font-medium'
                    : 'text-[#AAB6BC] hover:text-[#F4F7F6]'
                }`}
              >
                Overview
              </button>
              <span aria-hidden="true" className="text-[#AAB6BC]/40">/</span>
              <span className="font-mono text-xs text-[#AAB6BC] truncate max-w-[200px]">
                {scan.project.projectName}
              </span>
              <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
              <span className="font-mono text-xs text-[#AAB6BC] capitalize whitespace-nowrap shrink-0">
                {scan.mode === 'fullstack' ? 'Full Stack' : scan.mode}
              </span>

              {selectedPerspective && (screen === 'classification' || screen === 'finding') && (
                <>
                  <span aria-hidden="true" className="text-[#AAB6BC]/40">/</span>
                  <button
                    type="button"
                    onClick={() => onNavigateClassification(selectedPerspective)}
                    className={`transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      screen === 'classification'
                        ? 'text-[#F4F7F6] font-medium'
                        : 'text-[#AAB6BC] hover:text-[#F4F7F6]'
                    }`}
                  >
                    {THREAT_PERSPECTIVES[selectedPerspective].name}
                  </button>
                </>
              )}

              {selectedFinding && screen === 'finding' && (
                <>
                  <span aria-hidden="true" className="text-[#AAB6BC]/40">/</span>
                  <span className="font-mono text-xs text-[#F4F7F6] whitespace-nowrap shrink-0">
                    {selectedFinding.id}
                  </span>
                </>
              )}
            </div>
          )}
        </nav>

        {/* Zone 3: Single focused action cluster */}
        <div className="flex items-center gap-3 shrink-0">
          {scan && (screen === 'overview' || screen === 'classification' || screen === 'finding') ? (
            <>
              {(screen === 'classification' || screen === 'finding') && (
                <button
                  type="button"
                  onClick={
                    screen === 'finding' && selectedPerspective
                      ? () => onNavigateClassification(selectedPerspective)
                      : onNavigateOverview
                  }
                  className="md:hidden inline-flex items-center gap-1.5 rounded-md border border-[#F4F7F6]/12 bg-[#19242C] px-3 py-1.5 text-xs font-medium text-[#F4F7F6] hover:bg-[#202D35] whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Back
                </button>
              )}
              <button
                type="button"
                onClick={onExportJson}
                className="hidden sm:inline-flex items-center gap-1.5 rounded-md border border-[#F4F7F6]/12 bg-[#111920] px-3 py-1.5 text-xs font-medium text-[#AAB6BC] transition-colors hover:border-[#F4F7F6]/25 hover:text-[#F4F7F6] whitespace-nowrap shrink-0 cursor-pointer"
                title="Download structured JSON security report"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                JSON
              </button>
              <button
                type="button"
                onClick={onExportHtml}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#69DDA5]/30 bg-[#69DDA5]/12 px-3.5 py-1.5 text-xs font-medium text-[#69DDA5] transition-colors hover:bg-[#69DDA5]/20 whitespace-nowrap shrink-0 cursor-pointer"
                title="Download readable HTML security report"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Export Report
              </button>
              <button
                type="button"
                onClick={onNewScan}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#F4F7F6]/10 px-3 py-1.5 text-xs font-medium text-[#AAB6BC] transition-colors hover:bg-[#19242C] hover:text-[#F4F7F6] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">New Scan</span>
              </button>
            </>
          ) : (
            <span className="font-mono text-xs text-[#AAB6BC] whitespace-nowrap shrink-0">
              V1 · Evidence-Based Static Engine
            </span>
          )}
        </div>
      </div>
    </header>
  );
};
