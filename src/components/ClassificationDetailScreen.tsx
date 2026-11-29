import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  Compass,
  ListFilter,
  RotateCcw,
  RotateCw,
  Search,
  ZoomIn,
  ZoomOut,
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
import { sortFindings, type FindingSortOption } from '../utils/findingFilters';

interface ClassificationDetailScreenProps {
  scan: ScanResult;
  perspectiveId: ThreatPerspectiveId;
  onBackOverview: () => void;
  onOpenFindingsRegistry: () => void;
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
  onOpenFindingsRegistry,
  onSwitchPerspective,
  onSelectFinding,
  onShowcaseRectChange,
  onFocusSubcategory,
  onCameraControl,
}) => {
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [sortBy, setSortBy] = useState<FindingSortOption>('severity_desc');
  const [searchQuery, setSearchQuery] = useState('');
  const [showAllCategories, setShowAllCategories] = useState(false);
  const showcaseRef = useRef<HTMLDivElement>(null);

  const def = THREAT_PERSPECTIVES[perspectiveId];
  const summary = scan.perspectives[perspectiveId];

  const triggeredSubcategories = useMemo(
    () => def.subcategories.filter((sub) => (summary.subcategoryCounts[sub.code] || 0) > 0),
    [def.subcategories, summary.subcategoryCounts],
  );
  const visibleSubcategories =
    showAllCategories || triggeredSubcategories.length === 0
      ? def.subcategories
      : triggeredSubcategories;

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
    const filtered = perspectiveFindings.filter((f) => {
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
        const hay = `${f.id} ${f.ruleId || ''} ${f.title} ${f.primaryFile} ${f.vulnerabilityCategory} ${f.cweId || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return sortFindings(filtered, sortBy);
  }, [perspectiveFindings, perspectiveId, selectedCategory, severityFilter, searchQuery, sortBy]);

  const hasActiveFilters =
    selectedCategory !== 'ALL' || severityFilter !== 'ALL' || searchQuery.trim().length > 0;

  const handleSwitchPerspective = (nextId: ThreatPerspectiveId) => {
    setSelectedCategory('ALL');
    setSeverityFilter('ALL');
    setSearchQuery('');
    setShowAllCategories(false);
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

  const handleClearAllFilters = () => {
    setSelectedCategory('ALL');
    setSeverityFilter('ALL');
    setSearchQuery('');
    onFocusSubcategory(null);
  };

  const coverageColor =
    summary.coverageStatus === 'Evaluated'
      ? '#75DDB1'
      : summary.coverageStatus === 'Partial (V1 Scope)'
        ? '#E5C36D'
        : '#82939C';

  return (
    <main
      id="sentinel-main"
      className="relative z-10 mx-auto w-full max-w-[1440px] px-4 py-5 sm:px-6 lg:px-8"
    >
      {/* Top Perspective Switcher Rail */}
      <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onBackOverview}
            className="inline-flex items-center gap-2 rounded-lg border border-[#30404B] bg-[#111B23] px-3.5 py-2 text-xs font-medium text-[#F1F5F5] transition-colors hover:bg-[#192630] whitespace-nowrap cursor-pointer"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            Security Overview
          </button>
          <button
            type="button"
            onClick={onOpenFindingsRegistry}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#30404B] bg-[#111B23] px-3 py-2 text-xs font-medium text-[#B3C0C6] transition-colors hover:bg-[#192630] hover:text-[#75DDB1] whitespace-nowrap cursor-pointer"
          >
            <ListFilter className="h-3.5 w-3.5" aria-hidden="true" />
            Full Registry
          </button>
        </div>

        <nav
          aria-label="Switch threat perspective"
          className="flex items-center gap-1.5 overflow-x-auto pb-1"
        >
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
                    ? 'border-[#75DDB1]/65 bg-[#18382E] text-[#F1F5F5]'
                    : 'border-[#30404B] bg-[#111B23] text-[#B3C0C6] hover:bg-[#192630] hover:text-[#F1F5F5]'
                }`}
              >
                <span>{pDef.shortName}</span>
                <span className="font-mono text-[11px] tabular-nums opacity-85">{count}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Main Split: Left Measured 3D Showcase + Classification Summary | Right Taxonomy & Findings */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
        <section className="lg:col-span-5 xl:col-span-4 space-y-4">
          {/* Dedicated Measured 3D Threat Showcase Viewport */}
          <div
            ref={showcaseRef}
            data-testid="classification-3d-showcase"
            className="relative h-[250px] sm:h-[290px] lg:h-[315px] w-full rounded-xl border border-[#30404B] bg-transparent overflow-hidden select-none"
          >
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-2.5 left-2.5 h-3 w-3 border-t border-l border-[#75DDB1]/50"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-2.5 right-2.5 h-3 w-3 border-t border-r border-[#75DDB1]/50"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute bottom-2.5 left-2.5 h-3 w-3 border-b border-l border-[#75DDB1]/50"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute bottom-2.5 right-2.5 h-3 w-3 border-b border-r border-[#75DDB1]/50"
            />

            <div className="pointer-events-none absolute top-3 left-4 right-4 flex items-center justify-between gap-2 font-mono text-[11px] text-[#B3C0C6]">
              <span className="truncate">{def.geometryMotif}</span>
              <span className="shrink-0" style={{ color: coverageColor }}>
                {summary.coverageStatus}
              </span>
            </div>

            <div className="absolute bottom-3 left-3 right-3 flex items-center justify-between gap-2">
              <span className="pointer-events-none hidden sm:inline-flex items-center gap-1.5 font-mono text-[11px] text-[#82939C]">
                <Compass className="h-3 w-3 text-[#75DDB1]" aria-hidden="true" />
                Drag to orbit · Scroll to zoom
              </span>
              <div
                role="toolbar"
                aria-label="3D view controls"
                className="ml-auto inline-flex items-center gap-1 rounded-lg border border-[#30404B] bg-[#0B1117]/90 p-1"
              >
                <button
                  type="button"
                  aria-label="Rotate left"
                  onClick={() => onCameraControl('rotate-left')}
                  className="rounded p-1 text-[#B3C0C6] hover:bg-[#192630] hover:text-[#F1F5F5] cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Rotate right"
                  onClick={() => onCameraControl('rotate-right')}
                  className="rounded p-1 text-[#B3C0C6] hover:bg-[#192630] hover:text-[#F1F5F5] cursor-pointer"
                >
                  <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom in"
                  onClick={() => onCameraControl('zoom-in')}
                  className="rounded p-1 text-[#B3C0C6] hover:bg-[#192630] hover:text-[#F1F5F5] cursor-pointer"
                >
                  <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom out"
                  onClick={() => onCameraControl('zoom-out')}
                  className="rounded p-1 text-[#B3C0C6] hover:bg-[#192630] hover:text-[#F1F5F5] cursor-pointer"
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
                  className="rounded px-2 py-1 font-mono text-[11px] text-[#B3C0C6] hover:bg-[#192630] hover:text-[#75DDB1] cursor-pointer"
                >
                  Reset
                </button>
              </div>
            </div>
          </div>

          {/* Classification Identity & Coverage Summary */}
          <div className="sentinel-panel rounded-xl p-5 space-y-4">
            <div className="space-y-1.5">
              <p className="font-mono text-[11px] text-[#82939C]">
                {def.tier === 'primary'
                  ? 'Primary Threat Perspective'
                  : 'Secondary Perspective · V1 Scope'}
              </p>
              <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-[-0.02em] text-[#F1F5F5]">
                {def.name}
              </h1>
              <p className="text-xs leading-relaxed text-[#B3C0C6]">{def.summary}</p>
            </div>

            <div className="grid grid-cols-3 gap-2 border-y border-[#30404B] py-3">
              <div>
                <p className="text-[11px] text-[#82939C]">Associated</p>
                <p className="font-display text-xl font-bold text-[#F1F5F5] tabular-nums">
                  {summary.uniqueFindingCount}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-[#82939C]">Critical / High</p>
                <p className="font-display text-xl font-bold text-[#F07178] tabular-nums">
                  {summary.severityCounts.Critical + summary.severityCounts.High}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-[#82939C]">Confirmed</p>
                <p className="font-display text-xl font-bold text-[#E5C36D] tabular-nums">
                  {summary.verificationCounts.Confirmed}
                </p>
              </div>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono tabular-nums">
                {SEVERITY_ORDER.map((sev) => (
                  <span
                    key={sev}
                    style={{
                      color: summary.severityCounts[sev] > 0 ? SEVERITY_META[sev].color : '#82939C',
                    }}
                  >
                    {SEVERITY_META[sev].marker}: {summary.severityCounts[sev]}
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[#B3C0C6] tabular-nums">
                <span>
                  Confirmed:{' '}
                  <strong className="text-[#F1F5F5]">{summary.verificationCounts.Confirmed}</strong>
                </span>
                <span>
                  Strong Evidence:{' '}
                  <strong className="text-[#F1F5F5]">
                    {summary.verificationCounts['Strong Evidence']}
                  </strong>
                </span>
                <span>
                  Needs Review:{' '}
                  <strong className="text-[#F1F5F5]">
                    {summary.verificationCounts['Needs Review']}
                  </strong>
                </span>
              </div>
            </div>

            <div className="border-t border-[#30404B] pt-3 text-xs text-[#B3C0C6] leading-relaxed">
              <p className="font-mono text-[11px] text-[#83B8E5] mb-1">Assessment Coverage</p>
              <p>{summary.coverageDetail}</p>
            </div>
          </div>
        </section>

        {/* Right column: Taxonomy & Findings Workspace */}
        <section className="lg:col-span-7 xl:col-span-8 sentinel-panel rounded-xl divide-y divide-[#30404B]">
          {/* Interactive Subcategory Navigation */}
          <div className="p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div>
                <h2 className="font-display text-base font-semibold text-[#F1F5F5]">
                  {def.tier === 'primary'
                    ? `${def.shortName} Threat Subcategories`
                    : `Implemented V1 ${def.shortName} Checks`}
                </h2>
                <p className="text-xs text-[#B3C0C6]">
                  Select a category to filter mapped findings and focus its 3D substructure.
                </p>
              </div>
              <div className="flex items-center gap-2">
                {selectedCategory !== 'ALL' && (
                  <button
                    type="button"
                    onClick={handleClearSubcategory}
                    className="font-mono text-xs text-[#75DDB1] hover:underline cursor-pointer"
                  >
                    Clear category
                  </button>
                )}
                {triggeredSubcategories.length > 0 &&
                  triggeredSubcategories.length < def.subcategories.length && (
                    <div
                      role="group"
                      aria-label="Subcategory visibility"
                      className="inline-flex items-center rounded-lg border border-[#30404B] bg-[#0B1117] p-0.5 font-mono text-[11px]"
                    >
                      <button
                        type="button"
                        onClick={() => setShowAllCategories(false)}
                        className={`rounded-md px-2.5 py-1 transition-colors cursor-pointer ${
                          !showAllCategories
                            ? 'bg-[#22323D] text-[#F1F5F5]'
                            : 'text-[#B3C0C6] hover:text-[#F1F5F5]'
                        }`}
                      >
                        Triggered ({triggeredSubcategories.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowAllCategories(true)}
                        className={`rounded-md px-2.5 py-1 transition-colors cursor-pointer ${
                          showAllCategories
                            ? 'bg-[#22323D] text-[#F1F5F5]'
                            : 'text-[#B3C0C6] hover:text-[#F1F5F5]'
                        }`}
                      >
                        All ({def.subcategories.length})
                      </button>
                    </div>
                  )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {visibleSubcategories.map((sub) => {
                const idx = def.subcategories.findIndex((item) => item.code === sub.code);
                const count = summary.subcategoryCounts[sub.code] || 0;
                const active = selectedCategory === sub.code;
                return (
                  <button
                    key={sub.code}
                    type="button"
                    data-taxonomy-code={sub.code}
                    disabled={!sub.v1Implemented}
                    onClick={() => handleSelectSubcategory(sub.code, idx >= 0 ? idx : 0)}
                    className={`rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                      !sub.v1Implemented
                        ? 'border-[#22323D] bg-[#0B1117]/60 opacity-60 cursor-not-allowed'
                        : active
                          ? 'border-[#75DDB1]/65 bg-[#18382E] cursor-pointer'
                          : count > 0
                            ? 'border-[#E99A68]/35 bg-[#0B1117] hover:border-[#E99A68]/65 cursor-pointer'
                            : 'border-[#30404B] bg-[#0B1117] hover:border-[#415665] cursor-pointer'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-[#F1F5F5] truncate">
                        {sub.code} · {sub.name}
                      </span>
                      {!sub.v1Implemented ? (
                        <span className="font-mono text-[11px] text-[#82939C] whitespace-nowrap shrink-0">
                          Not Tested
                        </span>
                      ) : (
                        <span
                          className="font-mono text-xs font-semibold tabular-nums whitespace-nowrap shrink-0"
                          style={{ color: count > 0 ? '#E99A68' : '#75DDB1' }}
                        >
                          {count}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#B3C0C6] line-clamp-2">
                      {sub.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Filtered Findings List */}
          <div className="p-5 space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2.5">
                <h2 className="font-display text-base font-semibold text-[#F1F5F5]">
                  Mapped Findings ({filteredFindings.length})
                </h2>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={handleClearAllFilters}
                    className="font-mono text-[11px] text-[#75DDB1] hover:underline cursor-pointer"
                  >
                    Clear all filters
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#82939C]"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by file, CWE, title..."
                    aria-label="Filter findings"
                    className="w-44 sm:w-52 rounded-lg border border-[#30404B] bg-[#0B1117] pl-8 pr-3 py-1.5 text-xs text-[#F1F5F5] placeholder:text-[#64747D] focus:border-[#75DDB1] focus:outline-none"
                  />
                </div>

                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as Severity | 'ALL')}
                  className="rounded-lg border border-[#30404B] bg-[#0B1117] px-2.5 py-1.5 text-xs text-[#F1F5F5] focus:border-[#75DDB1] focus:outline-none cursor-pointer"
                >
                  <option value="ALL">All severities</option>
                  {SEVERITY_ORDER.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Sort findings"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value as FindingSortOption)}
                  className="rounded-lg border border-[#30404B] bg-[#0B1117] px-2.5 py-1.5 text-xs text-[#F1F5F5] focus:border-[#75DDB1] focus:outline-none cursor-pointer"
                >
                  <option value="severity_desc">Severity (Highest)</option>
                  <option value="confidence_desc">Confidence (Highest)</option>
                  <option value="file_asc">File Path (A–Z)</option>
                  <option value="id_asc">ID (Asc)</option>
                </select>
              </div>
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-6 text-center space-y-2">
                {perspectiveFindings.length === 0 ? (
                  <>
                    <CheckCircle2
                      className="mx-auto h-5 w-5 text-[#75DDB1]"
                      aria-hidden="true"
                    />
                    <p className="text-sm font-medium text-[#F1F5F5]">
                      No findings mapped to {def.name} within the tested scope.
                    </p>
                    <p className="text-xs text-[#B3C0C6] max-w-md mx-auto">
                      This does not guarantee complete immunity outside the evaluated V1 static
                      checks and selected scan scope.
                    </p>
                  </>
                ) : (
                  <>
                    <AlertCircle className="mx-auto h-5 w-5 text-[#82939C]" aria-hidden="true" />
                    <p className="text-sm font-medium text-[#F1F5F5]">
                      No findings match your current category or search filter.
                    </p>
                    <button
                      type="button"
                      onClick={handleClearAllFilters}
                      className="mt-1 rounded-lg border border-[#75DDB1]/45 bg-[#18382E] px-3 py-1.5 text-xs font-medium text-[#75DDB1] hover:bg-[#1F4A3D] cursor-pointer"
                    >
                      Clear all filters
                    </button>
                  </>
                )}
              </div>
            ) : (
              <div className="divide-y divide-[#22323D] rounded-lg border border-[#30404B] bg-[#0B1117] overflow-hidden">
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
                      className="group block w-full px-4 py-3.5 text-left transition-colors hover:bg-[#192630] cursor-pointer"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 space-y-1.5">
                          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px]">
                            <span className="font-semibold" style={{ color: sevMeta.color }}>
                              [{sevMeta.marker}] {finding.severity}
                            </span>
                            <span aria-hidden="true" className="text-[#30404B]">·</span>
                            <span className="text-[#B3C0C6]">{finding.id}</span>
                            <span aria-hidden="true" className="text-[#30404B]">·</span>
                            <span style={{ color: verMeta.color }}>
                              {finding.verificationStatus}
                            </span>
                            <span aria-hidden="true" className="text-[#30404B]">·</span>
                            <span className="text-[#B3C0C6]">
                              Confidence: {finding.confidence}
                            </span>
                            {finding.language && (
                              <>
                                <span aria-hidden="true" className="text-[#30404B]">·</span>
                                <span className="text-[#75DDB1]">
                                  {finding.language === 'python' ? 'Python' : finding.language}
                                  {finding.framework ? ` · ${finding.framework}` : ''}
                                </span>
                              </>
                            )}
                            {finding.cweId && (
                              <>
                                <span aria-hidden="true" className="text-[#30404B]">·</span>
                                <span className="text-[#83B8E5]">{finding.cweId}</span>
                              </>
                            )}
                          </div>

                          <h3 className="font-display text-sm sm:text-[15px] font-semibold text-[#F1F5F5] group-hover:text-[#75DDB1] transition-colors">
                            {finding.title}
                          </h3>

                          <p className="text-xs text-[#B3C0C6] line-clamp-2">
                            {finding.userFriendlyExplanation}
                          </p>

                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 font-mono text-[11px] text-[#82939C]">
                            <span className="text-[#75DDB1]">
                              {finding.primaryFile}:{finding.primaryLine}
                            </span>
                            <span aria-hidden="true" className="text-[#30404B]">·</span>
                            <span>Categories: {mappedCodes.join(', ')}</span>
                            {otherPerspectivesCount > 0 && (
                              <>
                                <span aria-hidden="true" className="text-[#30404B]">·</span>
                                <span>
                                  Also affects {otherPerspectivesCount} other perspective(s)
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                        <ArrowUpRight
                          className="mt-1 h-4 w-4 text-[#82939C] transition-all group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-[#75DDB1] shrink-0"
                          aria-hidden="true"
                        />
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
