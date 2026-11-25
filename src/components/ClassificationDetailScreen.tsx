import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  RotateCcw,
  RotateCw,
  Search,
  ZoomIn,
  ZoomOut,
  Compass,
} from 'lucide-react';
import {
  ALL_PERSPECTIVES,
  SEVERITY_META,
  SEVERITY_ORDER,
  THREAT_PERSPECTIVES,
  VERIFICATION_STATUS_META,
} from '../../shared/taxonomy';
import type { Finding, ScanResult, Severity, ThreatPerspectiveId } from '../../shared/types';
import type { CameraControlSignal, ShowcaseRect } from '../three/SentinelSceneCanvas';

interface ClassificationDetailScreenProps {
  scan: ScanResult;
  perspectiveId: ThreatPerspectiveId;
  onBackOverview: () => void;
  onSwitchPerspective: (id: ThreatPerspectiveId) => void;
  onSelectFinding: (finding: Finding) => void;
  onShowcaseRectChange: (rect: ShowcaseRect | null) => void;
  onFocusSubcategory: (index: number | null) => void;
  onCameraControl: (type: CameraControlSignal['type']) => void;
}

export const ClassificationDetailScreen: React.FC<ClassificationDetailScreenProps> = ({
  scan,
  perspectiveId,
  onBackOverview,
  onSwitchPerspective,
  onSelectFinding,
  onShowcaseRectChange,
  onFocusSubcategory,
  onCameraControl,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const showcaseRef = useRef<HTMLDivElement>(null);

  const def = THREAT_PERSPECTIVES[perspectiveId];
  const summary = scan.perspectives[perspectiveId];

  // Dynamically measure the dedicated 3D showcase container so SentinelSceneCanvas frames the sculpture accurately on every viewport
  useEffect(() => {
    const el = showcaseRef.current;
    if (!el) return;

    let rafId = 0;
    const reportRect = () => {
      const r = el.getBoundingClientRect();
      if (r.width > 20 && r.height > 20) {
        onShowcaseRectChange({
          left: r.left,
          top: r.top,
          width: r.width,
          height: r.height,
        });
      }
    };

    const scheduleReport = () => {
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(reportRect);
    };

    reportRect();
    const ro = new ResizeObserver(scheduleReport);
    ro.observe(el);
    window.addEventListener('resize', scheduleReport);
    window.addEventListener('scroll', scheduleReport, { passive: true });

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      window.removeEventListener('resize', scheduleReport);
      window.removeEventListener('scroll', scheduleReport);
      onShowcaseRectChange(null);
    };
  }, [onShowcaseRectChange, perspectiveId]);

  const perspectiveFindings = useMemo(
    () => scan.findings.filter((f) => f.perspectives.some((m) => m.perspective === perspectiveId)),
    [scan.findings, perspectiveId],
  );

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return perspectiveFindings.filter((f) => {
      if (selectedCategory !== 'ALL') {
        const matchesCat = f.perspectives.some(
          (m) => m.perspective === perspectiveId && m.categoryCode === selectedCategory,
        );
        if (!matchesCat) return false;
      }
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) {
        return false;
      }
      if (q) {
        const hay = `${f.id} ${f.title} ${f.primaryFile} ${f.vulnerabilityCategory} ${f.cweId || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [perspectiveFindings, perspectiveId, selectedCategory, severityFilter, searchQuery]);

  const handleSwitchPerspective = (nextId: ThreatPerspectiveId) => {
    setSelectedCategory('ALL');
    setSeverityFilter('ALL');
    setSearchQuery('');
    onFocusSubcategory(null);
    onSwitchPerspective(nextId);
  };

  const handleSelectSubcategory = (code: string, index: number) => {
    const nextCode = selectedCategory === code ? 'ALL' : code;
    setSelectedCategory(nextCode);
    onFocusSubcategory(nextCode === 'ALL' ? null : index);
  };

  const handleClearSubcategory = () => {
    setSelectedCategory('ALL');
    onFocusSubcategory(null);
  };

  const coverageColor =
    summary.coverageStatus === 'Evaluated'
      ? '#69DDA5'
      : summary.coverageStatus === 'Partial (V1 Scope)'
        ? '#E6B96B'
        : '#AAB6BC';

  return (
    <main className="relative z-10 mx-auto w-full max-w-[1440px] px-4 py-5 sm:px-6 lg:px-8">
      {/* Top Perspective Switcher Rail */}
      <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
        <button
          type="button"
          onClick={onBackOverview}
          className="inline-flex items-center gap-2 rounded-lg border border-[#F4F7F6]/12 bg-[#111920]/90 px-3.5 py-2 text-xs font-medium text-[#F4F7F6] transition-colors hover:bg-[#19242C] whitespace-nowrap cursor-pointer"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Back to Security Overview
        </button>

        <nav aria-label="Switch threat perspective" className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {ALL_PERSPECTIVES.map((id) => {
            const pDef = THREAT_PERSPECTIVES[id];
            const count = scan.perspectives[id].uniqueFindingCount;
            const active = id === perspectiveId;
            return (
              <button
                key={id}
                type="button"
                onClick={() => handleSwitchPerspective(id)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'border-[#69DDA5]/55 bg-[#69DDA5]/12 text-[#F4F7F6]'
                    : 'border-[#F4F7F6]/10 bg-[#111920]/85 text-[#AAB6BC] hover:text-[#F4F7F6]'
                }`}
              >
                <span>{pDef.shortName}</span>
                <span className="font-mono text-[11px] tabular-nums opacity-80">{count}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Main Split: Left Measured 3D Showcase + Classification Summary | Right Taxonomy & Findings */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <section className="lg:col-span-5 xl:col-span-4 space-y-4">
          {/* Dedicated Measured 3D Threat Showcase Viewport (no fragile spacer!) */}
          <div
            ref={showcaseRef}
            data-testid="classification-3d-showcase"
            className="relative h-[260px] sm:h-[300px] lg:h-[330px] w-full rounded-xl border border-[#F4F7F6]/[0.09] bg-transparent overflow-hidden select-none"
          >
            {/* Subtle corner architectural reticles */}
            <div aria-hidden="true" className="pointer-events-none absolute top-2.5 left-2.5 h-3 w-3 border-t border-l border-[#69DDA5]/45" />
            <div aria-hidden="true" className="pointer-events-none absolute top-2.5 right-2.5 h-3 w-3 border-t border-r border-[#69DDA5]/45" />
            <div aria-hidden="true" className="pointer-events-none absolute bottom-2.5 left-2.5 h-3 w-3 border-b border-l border-[#69DDA5]/45" />
            <div aria-hidden="true" className="pointer-events-none absolute bottom-2.5 right-2.5 h-3 w-3 border-b border-r border-[#69DDA5]/45" />

            {/* Top-left minimal motif label */}
            <div className="pointer-events-none absolute top-3 left-4 right-4 flex items-center justify-between gap-2 font-mono text-[10px] text-[#AAB6BC]">
              <span className="truncate">{def.geometryMotif}</span>
              <span className="shrink-0" style={{ color: coverageColor }}>
                {summary.coverageStatus}
              </span>
            </div>

            {/* Bottom bounded camera controls toolbar */}
            <div className="absolute bottom-3 left-3 right-3 flex items-center justify-between gap-2">
              <span className="pointer-events-none hidden sm:inline-flex items-center gap-1.5 font-mono text-[10px] text-[#AAB6BC]/80">
                <Compass className="h-3 w-3 text-[#69DDA5]/80" aria-hidden="true" />
                Drag to orbit · Scroll to zoom
              </span>
              <div
                role="toolbar"
                aria-label="3D view controls"
                className="ml-auto inline-flex items-center gap-1 rounded-lg border border-[#F4F7F6]/12 bg-[#0B1015]/82 p-1"
              >
                <button
                  type="button"
                  aria-label="Rotate left"
                  onClick={() => onCameraControl('rotate-left')}
                  className="rounded p-1 text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#F4F7F6] cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Rotate right"
                  onClick={() => onCameraControl('rotate-right')}
                  className="rounded p-1 text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#F4F7F6] cursor-pointer"
                >
                  <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom in"
                  onClick={() => onCameraControl('zoom-in')}
                  className="rounded p-1 text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#F4F7F6] cursor-pointer"
                >
                  <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom out"
                  onClick={() => onCameraControl('zoom-out')}
                  className="rounded p-1 text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#F4F7F6] cursor-pointer"
                >
                  <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Reset 3D view"
                  onClick={() => {
                    onCameraControl('reset');
                    handleClearSubcategory();
                  }}
                  className="rounded px-2 py-1 font-mono text-[10px] text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#69DDA5] cursor-pointer"
                >
                  Reset
                </button>
              </div>
            </div>
          </div>

          {/* Classification Identity & Coverage Summary */}
          <div className="sentinel-glass rounded-xl p-5 space-y-4">
            <div className="space-y-1.5">
              <p className="font-mono text-[11px] text-[#AAB6BC]">
                {def.tier === 'primary' ? 'Primary Threat Perspective' : 'Secondary Perspective · V1 Scope'}
              </p>
              <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-[-0.02em] text-[#F4F7F6]">
                {def.name}
              </h1>
              <p className="text-xs leading-relaxed text-[#AAB6BC]">{def.summary}</p>
            </div>

            <div className="grid grid-cols-3 gap-2 border-y border-[#F4F7F6]/[0.08] py-3">
              <div>
                <p className="text-[11px] text-[#AAB6BC]">Associated</p>
                <p className="font-display text-xl font-bold text-[#F4F7F6] tabular-nums">
                  {summary.uniqueFindingCount}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-[#AAB6BC]">Critical / High</p>
                <p className="font-display text-xl font-bold text-[#EF7777] tabular-nums">
                  {summary.severityCounts.Critical + summary.severityCounts.High}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-[#AAB6BC]">Confirmed</p>
                <p className="font-display text-xl font-bold text-[#E6B96B] tabular-nums">
                  {summary.verificationCounts.Confirmed}
                </p>
              </div>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono tabular-nums">
                {SEVERITY_ORDER.map((sev) => (
                  <span
                    key={sev}
                    style={{ color: summary.severityCounts[sev] > 0 ? SEVERITY_META[sev].color : '#AAB6BC' }}
                  >
                    {SEVERITY_META[sev].marker}: {summary.severityCounts[sev]}
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[#AAB6BC] tabular-nums">
                <span>Confirmed: <strong className="text-[#F4F7F6]">{summary.verificationCounts.Confirmed}</strong></span>
                <span>Strong Evidence: <strong className="text-[#F4F7F6]">{summary.verificationCounts['Strong Evidence']}</strong></span>
                <span>Needs Review: <strong className="text-[#F4F7F6]">{summary.verificationCounts['Needs Review']}</strong></span>
              </div>
            </div>

            <div className="border-t border-[#F4F7F6]/[0.08] pt-3 text-xs text-[#AAB6BC] leading-relaxed">
              <p className="font-mono text-[11px] text-[#83B8EC] mb-1">Assessment Coverage</p>
              <p>{summary.coverageDetail}</p>
            </div>
          </div>
        </section>

        {/* Right column: Cohesive Smoked-Glass Taxonomy & Findings Workspace */}
        <section className="lg:col-span-7 xl:col-span-8 sentinel-glass rounded-xl divide-y divide-[#F4F7F6]/[0.08]">
          {/* Compact Interactive Subcategory Navigation (focuses corresponding 3D substructure) */}
          <div className="p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F4F7F6]">
                  {def.tier === 'primary'
                    ? `${def.shortName} Threat Subcategories (${def.subcategories.length})`
                    : `Implemented V1 ${def.shortName} Checks`}
                </h2>
                <p className="text-xs text-[#AAB6BC]">
                  Select a category to filter mapped findings and focus its 3D substructure.
                </p>
              </div>
              {selectedCategory !== 'ALL' && (
                <button
                  type="button"
                  onClick={handleClearSubcategory}
                  className="font-mono text-xs text-[#69DDA5] hover:underline cursor-pointer"
                >
                  Show all categories
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {def.subcategories.map((sub, idx) => {
                const count = summary.subcategoryCounts[sub.code] || 0;
                const active = selectedCategory === sub.code;
                return (
                  <button
                    key={sub.code}
                    type="button"
                    data-taxonomy-code={sub.code}
                    disabled={!sub.v1Implemented}
                    onClick={() => handleSelectSubcategory(sub.code, idx)}
                    className={`rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                      !sub.v1Implemented
                        ? 'border-[#F4F7F6]/[0.05] bg-[#0B1015]/40 opacity-60 cursor-not-allowed'
                        : active
                          ? 'border-[#69DDA5]/60 bg-[#69DDA5]/12 cursor-pointer'
                          : 'border-[#F4F7F6]/[0.08] bg-[#0B1015]/55 hover:border-[#F4F7F6]/24 cursor-pointer'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-[#F4F7F6] truncate">
                        {sub.code} · {sub.name}
                      </span>
                      {!sub.v1Implemented ? (
                        <span className="font-mono text-[10px] text-[#AAB6BC] whitespace-nowrap shrink-0">
                          Not Tested
                        </span>
                      ) : (
                        <span
                          className="font-mono text-xs font-semibold tabular-nums whitespace-nowrap shrink-0"
                          style={{ color: count > 0 ? '#E6B96B' : '#69DDA5' }}
                        >
                          {count}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-[#AAB6BC] line-clamp-2">
                      {sub.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Filtered Findings List (flat divider list, reduced nested boxes) */}
          <div className="p-5 space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <h2 className="font-display text-base font-semibold text-[#F4F7F6]">
                Mapped Findings ({filteredFindings.length})
              </h2>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6BC]"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by file, CWE, title..."
                    aria-label="Filter findings"
                    className="w-48 sm:w-56 rounded-md border border-[#F4F7F6]/12 bg-[#0B1015]/85 pl-8 pr-3 py-1.5 text-xs text-[#F4F7F6] placeholder:text-[#AAB6BC]/55 focus:border-[#69DDA5] focus:outline-none"
                  />
                </div>

                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
                  className="rounded-md border border-[#F4F7F6]/12 bg-[#0B1015]/85 px-2.5 py-1.5 text-xs text-[#F4F7F6] focus:border-[#69DDA5] focus:outline-none"
                >
                  <option value="ALL">All severities</option>
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/50 p-6 text-center space-y-2">
                {perspectiveFindings.length === 0 ? (
                  <>
                    <CheckCircle2 className="mx-auto h-5 w-5 text-[#69DDA5]" aria-hidden="true" />
                    <p className="text-sm font-medium text-[#F4F7F6]">
                      No findings mapped to {def.name} within the tested scope.
                    </p>
                    <p className="text-xs text-[#AAB6BC] max-w-md mx-auto">
                      This does not guarantee complete immunity outside the evaluated V1 static checks and selected scan scope.
                    </p>
                  </>
                ) : (
                  <>
                    <AlertCircle className="mx-auto h-5 w-5 text-[#AAB6BC]" aria-hidden="true" />
                    <p className="text-sm font-medium text-[#F4F7F6]">
                      No findings match your current category or search filter.
                    </p>
                  </>
                )}
              </div>
            ) : (
              <div className="divide-y divide-[#F4F7F6]/[0.07] rounded-lg border border-[#F4F7F6]/[0.08] bg-[#0B1015]/60 overflow-hidden">
                {filteredFindings.map((finding) => {
                  const sevMeta = SEVERITY_META[finding.severity];
                  const verMeta = VERIFICATION_STATUS_META[finding.verificationStatus];
                  const mappedCodes = finding.perspectives
                    .filter((m) => m.perspective === perspectiveId)
                    .map((m) => m.categoryCode);
                  const otherPerspectivesCount = new Set(
                    finding.perspectives
                      .filter((m) => m.perspective !== perspectiveId)
                      .map((m) => m.perspective),
                  ).size;

                  return (
                    <button
                      key={finding.id}
                      type="button"
                      data-finding-card={finding.id}
                      onClick={() => onSelectFinding(finding)}
                      className="block w-full px-4 py-3.5 text-left transition-colors hover:bg-[#19242C]/75 cursor-pointer"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px]">
                            <span className="font-semibold" style={{ color: sevMeta.color }}>
                              [{sevMeta.marker}] {finding.severity}
                            </span>
                            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                            <span className="text-[#AAB6BC]">{finding.id}</span>
                            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                            <span style={{ color: verMeta.color }}>{finding.verificationStatus}</span>
                            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                            <span className="text-[#AAB6BC]">Confidence: {finding.confidence}</span>
                            {finding.cweId && (
                              <>
                                <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                                <span className="text-[#83B8EC]">{finding.cweId}</span>
                              </>
                            )}
                          </div>

                          <h3 className="text-sm sm:text-base font-semibold text-[#F4F7F6]">
                            {finding.title}
                          </h3>

                          <p className="text-xs text-[#AAB6BC] line-clamp-2">
                            {finding.userFriendlyExplanation}
                          </p>

                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 font-mono text-[11px] text-[#AAB6BC]">
                            <span className="text-[#69DDA5]">
                              {finding.primaryFile}:{finding.primaryLine}
                            </span>
                            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                            <span>Categories: {mappedCodes.join(', ')}</span>
                            {otherPerspectivesCount > 0 && (
                              <>
                                <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                                <span>Also affects {otherPerspectivesCount} other perspective(s)</span>
                              </>
                            )}
                          </div>
                        </div>
                        <ArrowUpRight className="mt-1 h-4 w-4 text-[#AAB6BC] shrink-0" aria-hidden="true" />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </div>
    </main>
  );
};
