import React from 'react';
import { parseVisualQuality, type VisualQuality } from '../three/adaptiveResolution';
import { evaluateReleaseGate } from '../utils/releaseGate';
import { ArrowLeft, Download, HardDrive, ListFilter, RotateCcw, Shield } from 'lucide-react';
import { THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type { Finding, ScanResult, ThreatPerspectiveId } from '../../shared/types';

export type ActiveScreen =
  | 'home'
  | 'scanning'
  | 'overview'
  | 'findings'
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
  onNavigateFindings: () => void;
  onNavigateClassification: (id: ThreatPerspectiveId) => void;
  onNewScan: () => void;
  onExportJson: () => void;
  onExportHtml: () => void;
  onOpenLocalStatus?: () => void;
  visualQuality?: VisualQuality;
  onVisualQualityChange?: (value: VisualQuality) => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  screen,
  scan,
  selectedPerspective,
  selectedFinding,
  onNavigateOverview,
  onNavigateFindings,
  onNavigateClassification,
  onNewScan,
  onExportJson,
  onExportHtml,
  onOpenLocalStatus,
  visualQuality = 'balanced',
  onVisualQualityChange,
}) => {
  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const inScanWorkspace =
    Boolean(scan) &&
    (screen === 'overview' ||
      screen === 'findings' ||
      screen === 'classification' ||
      screen === 'finding');

  const gate = scan ? evaluateReleaseGate(scan) : null;

  return (
    <header className="sentinel-command-bar sticky top-0 z-30 w-full border-b border-[#30404B] bg-[#0B1117]/95 backdrop-blur-sm">
      <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-4 sm:gap-6 px-4 sm:px-6 lg:px-8">
        {/* Zone 1: Brand Wordmark */}
        <button
          type="button"
          onClick={
            screen === 'home' ? () => window.scrollTo({ top: 0, behavior: 'smooth' }) : onNewScan
          }
          aria-label="Sentinel Home"
          className="flex items-center gap-2.5 text-left text-[#F1F5F5] transition-opacity hover:opacity-90 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Shield className="h-5 w-5 text-[#75DDB1]" aria-hidden="true" />
          <span className="font-display text-[17px] font-bold tracking-[0.12em]">
            SENTINEL
          </span>
        </button>

        {/* Zone 2: Navigation & Contextual Breadcrumb */}
        <nav
          aria-label="Primary navigation"
          className="hidden md:flex items-center gap-5 text-sm text-[#B3C0C6] min-w-0"
        >
          {screen === 'home' && (
            <>
              <button
                type="button"
                onClick={() => scrollToSection('intake-section')}
                className="text-[13px] font-medium text-[#B3C0C6] transition-colors hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
              >
                Analyze Project
              </button>
              <button
                type="button"
                onClick={() => scrollToSection('sample-projects')}
                className="text-[13px] font-medium text-[#B3C0C6] transition-colors hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sample Library
              </button>
            </>
          )}

          {screen === 'scanning' && (
            <span className="text-[13px] font-medium text-[#88BCE8] whitespace-nowrap">
              Running static security analysis
            </span>
          )}

          {inScanWorkspace && scan && (
            <div className="flex items-center gap-2 truncate text-[13px] min-w-0">
              <div className="inline-flex items-center rounded-lg bg-[#111B23] border border-[#30404B] p-0.5 mr-1 shrink-0">
                <button
                  type="button"
                  onClick={onNavigateOverview}
                  className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    screen === 'overview'
                      ? 'bg-[#18382E] text-[#75DDB1]'
                      : 'text-[#B3C0C6] hover:text-[#F1F5F5]'
                  }`}
                >
                  Overview
                </button>
                <button
                  type="button"
                  onClick={onNavigateFindings}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    screen === 'findings'
                      ? 'bg-[#18382E] text-[#75DDB1]'
                      : 'text-[#B3C0C6] hover:text-[#F1F5F5]'
                  }`}
                >
                  <ListFilter className="h-3 w-3 shrink-0" aria-hidden="true" />
                  <span>Findings</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-85">
                    ({scan.findings.length})
                  </span>
                </button>
              </div>

              <span aria-hidden="true" className="text-[#30404B]">/</span>
              <span className="font-mono text-xs text-[#F1F5F5] truncate max-w-[220px]">
                {scan.project.projectName}
              </span>
              <span aria-hidden="true" className="text-[#30404B]">·</span>
              <span className="font-mono text-xs text-[#82939C] capitalize whitespace-nowrap shrink-0">
                {scan.mode === 'fullstack' ? 'Full Stack' : scan.mode}
              </span>

              {selectedPerspective && (screen === 'classification' || screen === 'finding') && (
                <>
                  <span aria-hidden="true" className="text-[#30404B]">/</span>
                  <button
                    type="button"
                    onClick={() => onNavigateClassification(selectedPerspective)}
                    className={`transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      screen === 'classification'
                        ? 'text-[#F1F5F5] font-semibold'
                        : 'text-[#B3C0C6] hover:text-[#75DDB1]'
                    }`}
                  >
                    {THREAT_PERSPECTIVES[selectedPerspective].name}
                  </button>
                </>
              )}

              {selectedFinding && screen === 'finding' && (
                <>
                  <span aria-hidden="true" className="text-[#30404B]">/</span>
                  <span className="font-mono text-xs text-[#75DDB1] whitespace-nowrap shrink-0">
                    {selectedFinding.id}
                  </span>
                </>
              )}
            </div>
          )}
        </nav>

        {/* Zone 3: Focused Action Zone */}
        <div className="flex items-center gap-2 shrink-0">
          {inScanWorkspace && scan ? (
            <>
              {(screen === 'classification' || screen === 'finding' || screen === 'findings') && (
                <button
                  type="button"
                  onClick={
                    screen === 'finding' && selectedPerspective
                      ? () => onNavigateClassification(selectedPerspective)
                      : onNavigateOverview
                  }
                  className="md:hidden inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#192630] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F5] hover:bg-[#22323D] whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Back
                </button>
              )}

              {screen === 'overview' && (
                <button
                  type="button"
                  onClick={onNavigateFindings}
                  className="md:hidden inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F5] hover:bg-[#192630] whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ListFilter className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                  <span>Findings ({scan.findings.length})</span>
                </button>
              )}

              <button
                type="button"
                onClick={onExportJson}
                className="hidden sm:inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-3 py-1.5 text-xs font-medium text-[#B3C0C6] transition-colors hover:border-[#415665] hover:bg-[#192630] hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
                title="Download structured JSON security report"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                JSON
              </button>
              <button
                type="button"
                onClick={onExportHtml}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#75DDB1]/45 bg-[#18382E] px-3 py-1.5 text-xs font-semibold text-[#75DDB1] transition-colors hover:bg-[#1F4A3D] hover:text-[#97EAC6] whitespace-nowrap shrink-0 cursor-pointer"
                title="Download readable HTML security report"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden xs:inline">Export Report</span>
                <span className="xs:hidden">Export</span>
              </button>
              <button
                type="button"
                onClick={onNewScan}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-2.5 sm:px-3 py-1.5 text-xs font-medium text-[#B3C0C6] transition-colors hover:bg-[#192630] hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">New Scan</span>
              </button>
            </>
          ) : screen === 'home' ? (
            <>
              {onOpenLocalStatus && (
                <button
                  type="button"
                  onClick={onOpenLocalStatus}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-3 py-1.5 text-xs font-medium text-[#B3C0C6] transition-colors hover:border-[#415665] hover:bg-[#192630] hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
                  title="Inspect local runtime diagnostics, privacy guarantees, and SQLite backups"
                >
                  <HardDrive className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                  <span className="hidden sm:inline">Local & Privacy</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => scrollToSection('sample-projects')}
                className="inline-flex items-center rounded-lg border border-[#30404B] bg-[#192630] px-3.5 py-1.5 text-xs font-medium text-[#F1F5F5] transition-colors hover:border-[#75DDB1]/55 hover:bg-[#22323D] whitespace-nowrap shrink-0 cursor-pointer"
              >
                Try a sample
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onNewScan}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-3.5 py-1.5 text-xs font-medium text-[#B3C0C6] transition-colors hover:bg-[#192630] hover:text-[#F1F5F5] whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              New Scan
            </button>
          )}
        </div>
      </div>
      {onVisualQualityChange && ['home','overview','classification'].includes(screen) && (
        <div className="sentinel-display-controls mx-auto flex max-w-[1440px] items-center justify-end gap-2 px-4 py-1.5 sm:px-6">
          <label htmlFor="sentinel-visual-quality">3D detail</label>
          <select id="sentinel-visual-quality" value={visualQuality} onChange={e => onVisualQualityChange(parseVisualQuality(e.target.value))} aria-describedby="sentinel-quality-note">
            <option value="economy">Economy</option>
            <option value="balanced">Balanced</option>
            <option value="cinematic">Cinematic</option>
          </select>
          <span id="sentinel-quality-note" className="sr-only">Changes render resolution only. Software rendering and reduced motion retain their limits.</span>
        </div>
      )}
      {inScanWorkspace && gate && (screen === 'overview' || screen === 'findings') && (
        <div role="status" className="mx-auto flex max-w-[1440px] flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#30404B] px-4 py-1.5 text-xs text-[#B3C0C6]">
          <span className="font-semibold text-[#F1F5F5]">Release review: {gate.status === 'blocked' ? 'Blocked' : gate.status === 'review-required' ? 'Review required' : 'No gate blockers detected'}</span>
          <span>{gate.blockers} high/critical evidence-backed findings · {gate.unresolved} require review{gate.incomplete ? ' · incomplete coverage' : ''}</span>
          <span className="text-[#82939C]">Static checks only; not a security guarantee.</span>
        </div>
      )}
    </header>
  );
};
