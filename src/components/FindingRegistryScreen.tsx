import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  FileCode2,
  Filter,
  GitBranch,
  Info,
  Layers,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  ALL_PERSPECTIVES,
  SEVERITY_META,
  SEVERITY_ORDER,
  THREAT_PERSPECTIVES,
  VERIFICATION_STATUS_META,
} from '../../shared/taxonomy';
import type {
  Confidence,
  Finding,
  ScanResult,
  Severity,
  ThreatPerspectiveId,
  VerificationStatus,
} from '../../shared/types';
import { isScanCoverageIncomplete, paginateItems, summarizeZeroFindingScope } from '../utils/coverageTerminology';
import {
  countActiveFilters,
  DEFAULT_FINDING_FILTERS,
  extractFacetOptions,
  filterFindings,
  groupFindings,
  normalizeFindingLanguage,
  sortFindings,
  type FindingFilterState,
  type FindingGroupOption,
  type FindingSortOption,
} from '../utils/findingFilters';

interface FindingRegistryScreenProps {
  scan: ScanResult;
  filters: FindingFilterState;
  onFiltersChange: (next: FindingFilterState) => void;
  onSelectFinding: (finding: Finding) => void;
  onBackToOverview: () => void;
  onSelectPerspective: (perspectiveId: ThreatPerspectiveId) => void;
  onExportJson: () => void;
  onExportHtml: () => void;
}

const CONFIDENCE_OPTIONS: Confidence[] = ['High', 'Medium', 'Low'];
const VERIFICATION_OPTIONS: VerificationStatus[] = ['Confirmed', 'Strong Evidence', 'Needs Review'];

function SeverityIcon({ severity, color }: { severity: Severity; color: string }) {
  if (severity === 'Critical') return <ShieldAlert className="w-3.5 h-3.5 shrink-0" style={{ color }} />;
  if (severity === 'High') return <AlertTriangle className="w-3.5 h-3.5 shrink-0" style={{ color }} />;
  if (severity === 'Medium') return <AlertCircle className="w-3.5 h-3.5 shrink-0" style={{ color }} />;
  return <Info className="w-3.5 h-3.5 shrink-0" style={{ color }} />;
}

export const FindingRegistryScreen: React.FC<FindingRegistryScreenProps> = ({
  scan,
  filters,
  onFiltersChange,
  onSelectFinding,
  onBackToOverview,
  onSelectPerspective,
  onExportJson,
  onExportHtml,
}) => {
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState<number | 'ALL'>(25);

  const facets = useMemo(() => extractFacetOptions(scan.findings), [scan.findings]);
  const zeroScopeDisclosure = useMemo(
    () => (scan.findings.length === 0 ? summarizeZeroFindingScope(scan) : null),
    [scan],
  );

  const filteredAndSorted = useMemo(() => {
    const filtered = filterFindings(scan.findings, filters);
    return sortFindings(filtered, filters.sortBy);
  }, [scan.findings, filters]);

  useEffect(() => {
    setCurrentPage(1);
  }, [filters, pageSize]);

  const pagination = useMemo(
    () => paginateItems(filteredAndSorted, currentPage, pageSize),
    [filteredAndSorted, currentPage, pageSize],
  );

  const groups = useMemo(
    () => groupFindings(pagination.pageItems, filters.groupBy),
    [pagination.pageItems, filters.groupBy],
  );

  const activeFilterCount = countActiveFilters(filters);

  const updateFilter = <K extends keyof FindingFilterState>(
    key: K,
    value: FindingFilterState[K],
  ) => {
    onFiltersChange({ ...filters, [key]: value });
  };

  const resetAllFilters = () => {
    onFiltersChange({
      ...DEFAULT_FINDING_FILTERS,
      sortBy: filters.sortBy,
      groupBy: filters.groupBy,
    });
  };

  return (
    <main
      id="sentinel-main"
      className="relative z-10 min-h-screen bg-[#0B0E17] text-[#EEF1F8] pt-6 pb-16 px-4 sm:px-6 lg:px-8 sentinel-screen-enter"
    >
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Header Bar */}
        <header className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#2C3650]">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#8792AB]">
              <button
                type="button"
                onClick={onBackToOverview}
                className="inline-flex items-center gap-1.5 text-[#B4BDD0] hover:text-[#9DB0FF] transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                3D Overview
              </button>
              <span aria-hidden="true" className="text-[#2C3650]">/</span>
              <span className="font-mono text-[#75DDB1]">Finding Registry</span>
            </div>
            <div className="flex flex-wrap items-baseline gap-3">
              <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#EEF1F8]">
                Finding Registry
              </h1>
              <span className="text-sm font-mono tabular-nums text-[#B4BDD0]">
                {filteredAndSorted.length} of {scan.findings.length} unique finding
                {scan.findings.length === 1 ? '' : 's'}
              </span>
            </div>
            <p className="text-sm text-[#B4BDD0] max-w-2xl">
              Complete evidence-backed registry for{' '}
              <span className="text-[#EEF1F8] font-medium">{scan.project.projectName}</span>.
              Severity and confidence are tracked independently; filter by language, framework,
              threat perspective, or verification evidence.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onExportJson}
              className="px-3 py-2 rounded-lg text-xs font-medium bg-[#121726] hover:bg-[#1A2133] border border-[#2C3650] text-[#EEF1F8] inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#B4BDD0]" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={onExportHtml}
              className="px-3 py-2 rounded-lg text-xs font-medium bg-[#121726] hover:bg-[#1A2133] border border-[#2C3650] text-[#EEF1F8] inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#B4BDD0]" />
              Export HTML
            </button>
          </div>
        </header>

        {/* Severity Summary Strip (clickable quick-filter toggles) */}
        <section
          aria-label="Severity summary filters"
          className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3"
        >
          <button
            type="button"
            onClick={() => updateFilter('severity', 'ALL')}
            className={`text-left px-4 py-3 rounded-lg border transition-colors cursor-pointer ${
              filters.severity === 'ALL'
                ? 'bg-[#1E2750] border-[#9DB0FF] text-[#EEF1F8]'
                : 'bg-[#121726] border-[#2C3650] hover:border-[#46537A] text-[#C9D1E2]'
            }`}
          >
            <div className="text-xs font-mono uppercase tracking-wider text-[#B4BDD0]">
              All Severities
            </div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span className="text-2xl font-semibold font-mono tabular-nums text-[#EEF1F8]">
                {scan.findings.length}
              </span>
              <span className="text-[11px] font-mono text-[#8792AB]">unique</span>
            </div>
          </button>

          {SEVERITY_ORDER.map((sev) => {
            const count = scan.severityTotals[sev] || 0;
            const pct =
              scan.findings.length > 0 ? Math.round((count / scan.findings.length) * 100) : 0;
            const meta = SEVERITY_META[sev];
            const active = filters.severity === sev;
            return (
              <button
                key={sev}
                type="button"
                onClick={() => updateFilter('severity', active ? 'ALL' : sev)}
                className={`text-left px-4 py-3 rounded-lg border transition-colors cursor-pointer ${
                  active
                    ? 'bg-[#1A2133] text-[#EEF1F8]'
                    : 'bg-[#121726] border-[#2C3650] hover:border-[#46537A] text-[#C9D1E2]'
                }`}
                style={active ? { borderColor: meta.color } : undefined}
              >
                <div className="flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider">
                  <SeverityIcon severity={sev} color={meta.color} />
                  <span style={{ color: count > 0 || active ? meta.color : '#8792AB' }}>{sev}</span>
                </div>
                <div className="mt-1 flex items-baseline justify-between gap-2">
                  <span className="text-2xl font-semibold font-mono tabular-nums text-[#EEF1F8]">
                    {count}
                  </span>
                  <span className="text-[11px] font-mono text-[#8792AB] tabular-nums">{pct}%</span>
                </div>
              </button>
            );
          })}
        </section>

        {/* Filter, Search, Sort & Group Toolbar */}
        <section
          aria-label="Filter and sort findings"
          className="sentinel-panel rounded-xl p-4 sm:p-5 space-y-3.5"
        >
          <div className="flex flex-col lg:flex-row gap-3">
            {/* Search Input */}
            <div className="relative flex-1 min-w-0">
              <Search className="w-4 h-4 text-[#B4BDD0] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={filters.search}
                onChange={(e) => updateFilter('search', e.target.value)}
                placeholder="Search by rule ID, title, file path, CWE, or package..."
                aria-label="Search findings"
                className="w-full pl-10 pr-9 py-2.5 rounded-lg bg-[#0B0E17] border border-[#46537A] focus:border-[#9DB0FF] text-sm text-[#EEF1F8] placeholder:text-[#8792AB] outline-none transition-colors"
              />
              {filters.search && (
                <button
                  type="button"
                  aria-label="Clear search query"
                  onClick={() => updateFilter('search', '')}
                  className="absolute right-3 top-1/2 -translate-y-1/2 rounded p-0.5 text-[#B4BDD0] hover:text-[#EEF1F8] cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>

            {/* Sort & Group Controls */}
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <label className="inline-flex items-center gap-2 text-xs text-[#B4BDD0]">
                <SlidersHorizontal className="w-3.5 h-3.5" />
                <span>Sort</span>
                <select
                  value={filters.sortBy}
                  onChange={(e) => updateFilter('sortBy', e.target.value as FindingSortOption)}
                  aria-label="Sort findings"
                  className="min-h-[38px] px-3 py-2 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-[13px] text-[#EEF1F8] outline-none cursor-pointer"
                >
                  <option value="severity_desc">Severity (Highest)</option>
                  <option value="confidence_desc">Confidence (Highest)</option>
                  <option value="file_asc">File Path (A–Z)</option>
                  <option value="id_asc">Finding ID (Asc)</option>
                </select>
              </label>

              <label className="inline-flex items-center gap-2 text-xs text-[#B4BDD0]">
                <Layers className="w-3.5 h-3.5" />
                <span>Group</span>
                <select
                  value={filters.groupBy}
                  onChange={(e) => updateFilter('groupBy', e.target.value as FindingGroupOption)}
                  aria-label="Group findings"
                  className="min-h-[38px] px-3 py-2 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-[13px] text-[#EEF1F8] outline-none cursor-pointer"
                >
                  <option value="none">No Grouping</option>
                  <option value="severity">By Severity</option>
                  <option value="file">By File</option>
                  <option value="perspective">By Threat Perspective</option>
                  <option value="language">By Language</option>
                </select>
              </label>
            </div>
          </div>

          {/* Multi-Facet Filters Row */}
          <div className="flex flex-wrap items-center gap-2.5 pt-3 border-t border-[#252E44]">
            <span className="inline-flex items-center gap-1 text-[11px] font-mono uppercase tracking-wider text-[#8792AB] mr-1">
              <Filter className="w-3 h-3" />
              Facets
            </span>

            <select
              value={filters.confidence}
              onChange={(e) => updateFilter('confidence', e.target.value as Confidence | 'ALL')}
              aria-label="Filter by confidence"
              className="px-2.5 py-1.5 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-xs text-[#EEF1F8] outline-none cursor-pointer"
            >
              <option value="ALL">Confidence: All</option>
              {CONFIDENCE_OPTIONS.map((c) => (
                <option key={c} value={c}>
                  Confidence: {c}
                </option>
              ))}
            </select>

            <select
              value={filters.language}
              onChange={(e) => updateFilter('language', e.target.value)}
              aria-label="Filter by language"
              className="px-2.5 py-1.5 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-xs text-[#EEF1F8] outline-none cursor-pointer"
            >
              <option value="ALL">Language: All</option>
              {facets.languages.map((lang) => (
                <option key={lang} value={lang}>
                  {lang}
                </option>
              ))}
            </select>

            {facets.frameworks.length > 0 && (
              <select
                value={filters.framework}
                onChange={(e) => updateFilter('framework', e.target.value)}
                aria-label="Filter by framework"
                className="px-2.5 py-1.5 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-xs text-[#EEF1F8] outline-none cursor-pointer"
              >
                <option value="ALL">Framework: All</option>
                {facets.frameworks.map((fw) => (
                  <option key={fw} value={fw}>
                    {fw}
                  </option>
                ))}
              </select>
            )}

            <select
              value={filters.perspective}
              onChange={(e) =>
                updateFilter('perspective', e.target.value as ThreatPerspectiveId | 'ALL')
              }
              aria-label="Filter by threat perspective"
              className="px-2.5 py-1.5 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-xs text-[#EEF1F8] outline-none cursor-pointer"
            >
              <option value="ALL">Perspective: All</option>
              {ALL_PERSPECTIVES.map((pid) => (
                <option key={pid} value={pid}>
                  {THREAT_PERSPECTIVES[pid].name}
                </option>
              ))}
            </select>

            <select
              value={filters.verificationStatus}
              onChange={(e) =>
                updateFilter('verificationStatus', e.target.value as VerificationStatus | 'ALL')
              }
              aria-label="Filter by evidence status"
              className="px-2.5 py-1.5 rounded-lg bg-[#0B0E17] border border-[#2C3650] focus:border-[#9DB0FF] text-xs text-[#EEF1F8] outline-none cursor-pointer"
            >
              <option value="ALL">Evidence: All</option>
              {VERIFICATION_OPTIONS.map((vs) => (
                <option key={vs} value={vs}>
                  {vs}
                </option>
              ))}
            </select>

            {activeFilterCount > 0 && (
              <button
                type="button"
                onClick={resetAllFilters}
                className="ml-auto px-2.5 py-1.5 rounded-lg text-xs font-medium text-[#9DB0FF] hover:text-[#BCC9FF] bg-[#1E2750] border border-[#9DB0FF]/40 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Clear all filters ({activeFilterCount})
              </button>
            )}
          </div>
        </section>

        {/* Results Area */}
        {scan.findings.length === 0 && zeroScopeDisclosure ? (
          <section
            data-testid="registry-zero-finding-disclosure"
            className="sentinel-panel rounded-xl p-6 sm:p-8 space-y-5"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#2C3650] pb-4">
              <div className="flex items-start gap-3">
                {isScanCoverageIncomplete(scan) ? (
                  <AlertTriangle className="w-7 h-7 text-[#E5C36D] shrink-0 mt-0.5" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="w-7 h-7 text-[#75DDB1] shrink-0 mt-0.5" aria-hidden="true" />
                )}
                <div>
                  <h2 className="text-lg font-semibold text-[#EEF1F8]">
                    0 security findings matched evaluated V1 static checks
                  </h2>
                  <p className="text-sm text-[#C9D1E2] mt-1">
                    {zeroScopeDisclosure.filesScannedSummary} · Mode:{' '}
                    <span className="font-mono text-[#EEF1F8]">{scan.mode}</span>
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onBackToOverview}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#9DB0FF] hover:bg-[#BCC9FF] text-[#0B0E17] transition-colors shrink-0 cursor-pointer"
              >
                Return to 3D Security Overview
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-[13px]">
              <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-4 space-y-2">
                <h3 className="font-mono text-xs uppercase tracking-wider text-[#75DDB1]">
                  Engines Executed ({zeroScopeDisclosure.enginesRan.length})
                </h3>
                <ul className="space-y-1.5 text-[#C9D1E2]">
                  {zeroScopeDisclosure.enginesRan.map((eng) => (
                    <li key={eng.id} className="leading-snug">
                      <span className="font-medium text-[#EEF1F8]">{eng.name}</span>
                      <span className="block font-mono text-[11px] text-[#8792AB]">
                        {eng.statusLabel} · {eng.filesAnalyzed} files
                      </span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-4 space-y-2">
                <h3 className="font-mono text-xs uppercase tracking-wider text-[#E5C36D]">
                  Skipped or Unavailable ({zeroScopeDisclosure.enginesSkippedOrUnavailable.length})
                </h3>
                {zeroScopeDisclosure.enginesSkippedOrUnavailable.length === 0 ? (
                  <p className="text-[#B4BDD0]">All configured engines ran for this scan.</p>
                ) : (
                  <ul className="space-y-1.5 text-[#C9D1E2]">
                    {zeroScopeDisclosure.enginesSkippedOrUnavailable.map((eng) => (
                      <li key={eng.id} className="leading-snug">
                        <span className="font-medium text-[#EEF1F8]">{eng.name}</span>
                        <span className="block font-mono text-[11px] text-[#E5C36D]">
                          {eng.statusLabel}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-4 space-y-2">
                <h3 className="font-mono text-xs uppercase tracking-wider text-[#83B8E5]">
                  Outside Static Scope
                </h3>
                {zeroScopeDisclosure.untestedPerspectives.length === 0 ? (
                  <p className="text-[#B4BDD0]">
                    Dynamic runtime behavior, business logic, and deployment infrastructure remain
                    outside static analysis scope.
                  </p>
                ) : (
                  <ul className="space-y-1.5 text-[#C9D1E2]">
                    {zeroScopeDisclosure.untestedPerspectives.map((p) => (
                      <li key={p.perspectiveId} className="leading-snug">
                        <span className="font-medium text-[#EEF1F8]">{p.perspectiveName}</span>
                        <span className="block font-mono text-[11px] text-[#8792AB]">
                          {p.implementedCategories}/{p.totalCategories} V1 categories · {p.statusLabel}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <p className="rounded-lg border border-[#E5C36D]/30 bg-[#E5C36D]/10 px-4 py-3 text-xs text-[#EEF1F8] leading-relaxed">
              {zeroScopeDisclosure.outOfScopeReminder}
            </p>
          </section>
        ) : filteredAndSorted.length === 0 ? (
          <section className="sentinel-panel animate-sentinel-panel rounded-xl p-8 text-center space-y-3">
            <Filter className="w-7 h-7 text-[#8792AB] mx-auto" />
            <h2 className="text-base font-semibold text-[#EEF1F8]">
              No findings match your active filters
            </h2>
            <p className="text-sm text-[#C9D1E2]">
              Adjust your search terms or reset filters to inspect all {scan.findings.length}{' '}
              findings from this scan.
            </p>
            <button
              type="button"
              onClick={resetAllFilters}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#1E2750] hover:bg-[#224C3F] border border-[#9DB0FF]/40 text-[#9DB0FF] transition-colors cursor-pointer"
            >
              Clear all filters
            </button>
          </section>
        ) : (
          <div className="space-y-5">
            {/* Pagination & Page-Size Bar */}
            <div
              data-testid="registry-pagination-bar"
              className="flex flex-wrap items-center justify-between gap-3 px-1 text-xs text-[#C9D1E2]"
            >
              <span className="font-mono tabular-nums">
                Showing <strong className="text-[#EEF1F8]">{pagination.startIndex}–{pagination.endIndex}</strong> of{' '}
                <strong className="text-[#EEF1F8]">{pagination.totalItems}</strong> matching unique finding
                {pagination.totalItems === 1 ? '' : 's'}
              </span>

              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center gap-1.5 text-xs text-[#B4BDD0]">
                  <span>Per page</span>
                  <select
                    aria-label="Findings per page"
                    value={String(pageSize)}
                    onChange={(e) => {
                      const val = e.target.value;
                      setPageSize(val === 'ALL' ? 'ALL' : Number(val));
                    }}
                    className="rounded-md border border-[#2C3650] bg-[#121726] px-2 py-1 font-mono text-xs text-[#EEF1F8] focus:border-[#9DB0FF] outline-none cursor-pointer"
                  >
                    <option value="25">25</option>
                    <option value="50">50</option>
                    <option value="100">100</option>
                    <option value="ALL">All ({filteredAndSorted.length})</option>
                  </select>
                </label>

                {pagination.totalPages > 1 && (
                  <div className="inline-flex items-center gap-1">
                    <button
                      type="button"
                      disabled={pagination.currentPage <= 1}
                      onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                      className="inline-flex items-center gap-1 rounded-md border border-[#2C3650] bg-[#121726] px-2.5 py-1 text-xs text-[#EEF1F8] hover:bg-[#1A2133] disabled:opacity-40 cursor-pointer"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" />
                      Prev
                    </button>
                    <span className="px-2 font-mono text-xs tabular-nums text-[#B4BDD0]">
                      Page {pagination.currentPage} / {pagination.totalPages}
                    </span>
                    <button
                      type="button"
                      disabled={pagination.currentPage >= pagination.totalPages}
                      onClick={() => setCurrentPage((p) => Math.min(pagination.totalPages, p + 1))}
                      className="inline-flex items-center gap-1 rounded-md border border-[#2C3650] bg-[#121726] px-2.5 py-1 text-xs text-[#EEF1F8] hover:bg-[#1A2133] disabled:opacity-40 cursor-pointer"
                    >
                      Next
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            </div>

            {groups.map((group) => (
              <section key={group.key} className="space-y-2.5">
                {filters.groupBy !== 'none' && (
                  <div className="flex items-center justify-between px-1">
                    <h2 className="text-xs font-mono uppercase tracking-wider text-[#C9D1E2]">
                      {group.label}
                    </h2>
                    <span className="text-xs font-mono tabular-nums text-[#8792AB]">
                      {group.findings.length} finding{group.findings.length === 1 ? '' : 's'}
                    </span>
                  </div>
                )}

                <div className="sentinel-panel rounded-xl overflow-hidden divide-y divide-[#252E44]">
                  {group.findings.map((finding) => {
                    const sevMeta = SEVERITY_META[finding.severity];
                    const verMeta = VERIFICATION_STATUS_META[finding.verificationStatus];
                    const langLabel = normalizeFindingLanguage(finding);
                    const isVerifiedFixed =
                      finding.remediationVerification?.status === 'Verified Fixed';

                    return (
                      <article
                        key={finding.id}
                        className="group bg-[#121726] hover:bg-[#1A2133] transition-colors"
                      >
                        <button
                          type="button"
                          onClick={() => onSelectFinding(finding)}
                          className="w-full text-left px-4 sm:px-5 py-4 flex flex-col lg:flex-row lg:items-start gap-3.5 cursor-pointer"
                        >
                          {/* Left: Severity + ID + Title + Summary + File */}
                          <div className="flex-1 min-w-0 space-y-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs font-mono font-semibold uppercase tracking-wide border"
                                style={{
                                  color: sevMeta.color,
                                  backgroundColor: sevMeta.bg,
                                  borderColor: sevMeta.border,
                                }}
                              >
                                <SeverityIcon severity={finding.severity} color={sevMeta.color} />
                                {finding.severity}
                              </span>

                              <span className="text-xs font-mono text-[#B4BDD0]">
                                {finding.id}
                              </span>

                              {finding.ruleId && (
                                <span className="text-xs font-mono text-[#C9D1E2] bg-[#1A2133] border border-[#2C3650] px-2 py-0.5 rounded">
                                  {finding.ruleId}
                                </span>
                              )}

                              {finding.cweId && (
                                <span className="text-xs font-mono text-[#83B8E5]">
                                  {finding.cweId}
                                </span>
                              )}

                              {isVerifiedFixed && (
                                <span className="inline-flex items-center gap-1 text-xs font-mono font-medium text-[#9DB0FF] bg-[#1E2750] border border-[#9DB0FF]/40 px-2 py-0.5 rounded">
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  Verified Fixed
                                </span>
                              )}
                            </div>

                            <h3 className="text-base font-semibold text-[#EEF1F8] group-hover:text-[#9DB0FF] transition-colors leading-snug">
                              {finding.title}
                            </h3>

                            {finding.userFriendlyExplanation && (
                              <p className="text-[13px] text-[#C9D1E2] leading-relaxed line-clamp-2 max-w-3xl">
                                {finding.userFriendlyExplanation}
                              </p>
                            )}

                            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-xs text-[#B4BDD0]">
                              <span className="inline-flex items-center gap-1.5 rounded bg-[#0B0E17] border border-[#2C3650] px-2 py-0.5 font-mono text-[#75DDB1] min-w-0 truncate max-w-full sm:max-w-md">
                                <FileCode2 className="w-3.5 h-3.5 shrink-0 text-[#83B8E5]" />
                                <span className="truncate">
                                  {finding.primaryFile}:{finding.primaryLine}
                                </span>
                              </span>

                              <span>{langLabel}</span>
                              {finding.framework && <span>{finding.framework}</span>}

                              {finding.taintPath && finding.taintPath.length > 1 && (
                                <span className="inline-flex items-center gap-1 text-[#88BCE8] font-mono text-xs">
                                  <GitBranch className="w-3.5 h-3.5" />
                                  {finding.taintPath.length}-step trace
                                </span>
                              )}
                            </div>
                          </div>

                          {/* Right: Confidence + Evidence + Perspectives */}
                          <div className="flex flex-wrap lg:flex-nowrap items-center justify-between lg:justify-end gap-3 shrink-0 lg:pt-1">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <span
                                className="px-2.5 py-1 rounded font-mono text-xs bg-[#0B0E17] border border-[#2C3650] text-[#C9D1E2]"
                                title="Detection confidence (independent of severity)"
                              >
                                Confidence: <strong className="text-[#EEF1F8]">{finding.confidence}</strong>
                              </span>

                              <span
                                className="px-2.5 py-1 rounded font-mono text-xs border"
                                style={{
                                  color: verMeta.color,
                                  borderColor: `${verMeta.color}44`,
                                  backgroundColor: `${verMeta.color}14`,
                                }}
                                title="Verification evidence basis"
                              >
                                Evidence: {finding.verificationStatus}
                              </span>

                              <div className="hidden sm:flex items-center gap-1.5">
                                {finding.perspectives.slice(0, 2).map((p) => (
                                  <span
                                    key={`${p.perspective}-${p.categoryCode}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onSelectPerspective(p.perspective);
                                    }}
                                    className="px-2 py-1 rounded text-xs bg-[#252E44] hover:bg-[#2C3650] text-[#C9D1E2] transition-colors"
                                  >
                                    {THREAT_PERSPECTIVES[p.perspective].shortName}
                                  </span>
                                ))}
                              </div>
                            </div>

                            <ChevronRight className="w-4 h-4 text-[#B4BDD0] group-hover:text-[#9DB0FF] group-hover:translate-x-0.5 transition-all shrink-0" />
                          </div>
                        </button>
                      </article>
                    );
                  })}
                </div>
              </section>
            ))}

            {pagination.totalPages > 1 && (
              <div className="flex items-center justify-between border-t border-[#2C3650] pt-4 text-xs text-[#C9D1E2]">
                <span className="font-mono tabular-nums">
                  Page {pagination.currentPage} of {pagination.totalPages} ({pagination.totalItems}{' '}
                  findings)
                </span>
                <div className="inline-flex items-center gap-2">
                  <button
                    type="button"
                    disabled={pagination.currentPage <= 1}
                    onClick={() => {
                      setCurrentPage((p) => Math.max(1, p - 1));
                      window.scrollTo({ top: 0 });
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-[#2C3650] bg-[#121726] px-3 py-1.5 text-xs font-medium text-[#EEF1F8] hover:bg-[#1A2133] disabled:opacity-40 cursor-pointer"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={pagination.currentPage >= pagination.totalPages}
                    onClick={() => {
                      setCurrentPage((p) => Math.min(pagination.totalPages, p + 1));
                      window.scrollTo({ top: 0 });
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-[#2C3650] bg-[#121726] px-3 py-1.5 text-xs font-medium text-[#EEF1F8] hover:bg-[#1A2133] disabled:opacity-40 cursor-pointer"
                  >
                    Next
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </main>
  );
};
