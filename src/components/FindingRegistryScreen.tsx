import React, { useMemo } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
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
  const facets = useMemo(() => extractFacetOptions(scan.findings), [scan.findings]);

  const filteredAndSorted = useMemo(() => {
    const filtered = filterFindings(scan.findings, filters);
    return sortFindings(filtered, filters.sortBy);
  }, [scan.findings, filters]);

  const groups = useMemo(
    () => groupFindings(filteredAndSorted, filters.groupBy),
    [filteredAndSorted, filters.groupBy],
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
      className="relative z-10 min-h-screen bg-[#0B1117] text-[#F1F5F5] pt-6 pb-16 px-4 sm:px-6 lg:px-8 sentinel-screen-enter"
    >
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Header Bar */}
        <header className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#30404B]">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#82939C]">
              <button
                type="button"
                onClick={onBackToOverview}
                className="inline-flex items-center gap-1.5 text-[#B3C0C6] hover:text-[#75DDB1] transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                3D Overview
              </button>
              <span aria-hidden="true" className="text-[#30404B]">/</span>
              <span className="font-mono text-[#75DDB1]">Finding Registry</span>
            </div>
            <div className="flex flex-wrap items-baseline gap-3">
              <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-[#F1F5F5]">
                Finding Registry
              </h1>
              <span className="text-sm font-mono tabular-nums text-[#B3C0C6]">
                {filteredAndSorted.length} of {scan.findings.length} unique finding
                {scan.findings.length === 1 ? '' : 's'}
              </span>
            </div>
            <p className="text-sm text-[#B3C0C6] max-w-2xl">
              Complete evidence-backed registry for{' '}
              <span className="text-[#F1F5F5] font-medium">{scan.project.projectName}</span>.
              Severity and confidence are tracked independently; filter by language, framework,
              threat perspective, or verification evidence.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onExportJson}
              className="px-3 py-2 rounded-lg text-xs font-medium bg-[#111B23] hover:bg-[#192630] border border-[#30404B] text-[#F1F5F5] inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#B3C0C6]" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={onExportHtml}
              className="px-3 py-2 rounded-lg text-xs font-medium bg-[#111B23] hover:bg-[#192630] border border-[#30404B] text-[#F1F5F5] inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#B3C0C6]" />
              Export HTML
            </button>
          </div>
        </header>

        {/* Severity Summary Strip (clickable quick-filter toggles) */}
        <section
          aria-label="Severity summary filters"
          className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5"
        >
          <button
            type="button"
            onClick={() => updateFilter('severity', 'ALL')}
            className={`text-left px-3.5 py-2.5 rounded-lg border transition-colors cursor-pointer ${
              filters.severity === 'ALL'
                ? 'bg-[#18382E] border-[#75DDB1] text-[#F1F5F5]'
                : 'bg-[#111B23] border-[#30404B] hover:border-[#415665] text-[#B3C0C6]'
            }`}
          >
            <div className="text-[11px] font-mono uppercase tracking-wider text-[#82939C]">
              All Severities
            </div>
            <div className="mt-0.5 text-xl font-semibold font-mono tabular-nums text-[#F1F5F5]">
              {scan.findings.length}
            </div>
          </button>

          {SEVERITY_ORDER.map((sev) => {
            const count = scan.severityTotals[sev] || 0;
            const meta = SEVERITY_META[sev];
            const active = filters.severity === sev;
            return (
              <button
                key={sev}
                type="button"
                onClick={() => updateFilter('severity', active ? 'ALL' : sev)}
                className={`text-left px-3.5 py-2.5 rounded-lg border transition-colors cursor-pointer ${
                  active
                    ? 'bg-[#192630] text-[#F1F5F5]'
                    : 'bg-[#111B23] border-[#30404B] hover:border-[#415665] text-[#B3C0C6]'
                }`}
                style={active ? { borderColor: meta.color } : undefined}
              >
                <div className="flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-wider">
                  <SeverityIcon severity={sev} color={meta.color} />
                  <span style={{ color: count > 0 || active ? meta.color : '#82939C' }}>{sev}</span>
                </div>
                <div className="mt-0.5 text-xl font-semibold font-mono tabular-nums text-[#F1F5F5]">
                  {count}
                </div>
              </button>
            );
          })}
        </section>

        {/* Filter, Search, Sort & Group Toolbar */}
        <section
          aria-label="Filter and sort findings"
          className="sentinel-panel rounded-xl p-4 space-y-3"
        >
          <div className="flex flex-col lg:flex-row gap-3">
            {/* Search Input */}
            <div className="relative flex-1 min-w-0">
              <Search className="w-4 h-4 text-[#82939C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={filters.search}
                onChange={(e) => updateFilter('search', e.target.value)}
                placeholder="Search by rule ID, title, file path, CWE, or package..."
                aria-label="Search findings"
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-sm text-[#F1F5F5] placeholder:text-[#64747D] outline-none transition-colors"
              />
            </div>

            {/* Sort & Group Controls */}
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <label className="inline-flex items-center gap-1.5 text-xs text-[#82939C]">
                <SlidersHorizontal className="w-3.5 h-3.5" />
                <span>Sort</span>
                <select
                  value={filters.sortBy}
                  onChange={(e) => updateFilter('sortBy', e.target.value as FindingSortOption)}
                  aria-label="Sort findings"
                  className="px-2.5 py-2 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
                >
                  <option value="severity_desc">Severity (Highest)</option>
                  <option value="confidence_desc">Confidence (Highest)</option>
                  <option value="file_asc">File Path (A–Z)</option>
                  <option value="id_asc">Finding ID (Asc)</option>
                </select>
              </label>

              <label className="inline-flex items-center gap-1.5 text-xs text-[#82939C]">
                <Layers className="w-3.5 h-3.5" />
                <span>Group</span>
                <select
                  value={filters.groupBy}
                  onChange={(e) => updateFilter('groupBy', e.target.value as FindingGroupOption)}
                  aria-label="Group findings"
                  className="px-2.5 py-2 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#22323D]">
            <span className="inline-flex items-center gap-1 text-[11px] font-mono uppercase tracking-wider text-[#82939C] mr-1">
              <Filter className="w-3 h-3" />
              Facets
            </span>

            <select
              value={filters.confidence}
              onChange={(e) => updateFilter('confidence', e.target.value as Confidence | 'ALL')}
              aria-label="Filter by confidence"
              className="px-2.5 py-1.5 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
              className="px-2.5 py-1.5 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
                className="px-2.5 py-1.5 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
              className="px-2.5 py-1.5 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
              className="px-2.5 py-1.5 rounded-lg bg-[#0B1117] border border-[#30404B] focus:border-[#75DDB1] text-xs text-[#F1F5F5] outline-none cursor-pointer"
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
                className="ml-auto px-2.5 py-1.5 rounded-lg text-xs font-medium text-[#75DDB1] hover:text-[#97EAC6] bg-[#18382E] border border-[#75DDB1]/40 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Clear all filters ({activeFilterCount})
              </button>
            )}
          </div>
        </section>

        {/* Results Area */}
        {scan.findings.length === 0 ? (
          <section className="sentinel-panel rounded-xl p-8 text-center space-y-3">
            <ShieldCheck className="w-8 h-8 text-[#75DDB1] mx-auto" />
            <h2 className="text-lg font-semibold text-[#F1F5F5]">
              No security findings matched evaluated static checks
            </h2>
            <p className="text-sm text-[#B3C0C6] max-w-xl mx-auto">
              Zero vulnerabilities were detected across the{' '}
              <span className="font-mono text-[#F1F5F5]">
                {scan.coverage.fileProcessing.supportedFilesAnalyzed}
              </span>{' '}
              supported source file(s) analyzed in this scan. Static analysis does not substitute
              for dynamic testing or runtime security review.
            </p>
            <div className="pt-2">
              <button
                type="button"
                onClick={onBackToOverview}
                className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#75DDB1] hover:bg-[#97EAC6] text-[#0B1117] transition-colors cursor-pointer"
              >
                Return to 3D Security Overview
              </button>
            </div>
          </section>
        ) : filteredAndSorted.length === 0 ? (
          <section className="sentinel-panel rounded-xl p-8 text-center space-y-3">
            <Filter className="w-7 h-7 text-[#82939C] mx-auto" />
            <h2 className="text-base font-semibold text-[#F1F5F5]">
              No findings match your active filters
            </h2>
            <p className="text-sm text-[#B3C0C6]">
              Adjust your search terms or reset filters to inspect all {scan.findings.length}{' '}
              findings from this scan.
            </p>
            <button
              type="button"
              onClick={resetAllFilters}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#18382E] hover:bg-[#224C3F] border border-[#75DDB1]/40 text-[#75DDB1] transition-colors cursor-pointer"
            >
              Clear all filters
            </button>
          </section>
        ) : (
          <div className="space-y-6">
            {groups.map((group) => (
              <section key={group.key} className="space-y-2.5">
                {filters.groupBy !== 'none' && (
                  <div className="flex items-center justify-between px-1">
                    <h2 className="text-xs font-mono uppercase tracking-wider text-[#B3C0C6]">
                      {group.label}
                    </h2>
                    <span className="text-xs font-mono tabular-nums text-[#82939C]">
                      {group.findings.length} finding{group.findings.length === 1 ? '' : 's'}
                    </span>
                  </div>
                )}

                <div className="sentinel-panel rounded-xl overflow-hidden divide-y divide-[#22323D]">
                  {group.findings.map((finding) => {
                    const sevMeta = SEVERITY_META[finding.severity];
                    const verMeta = VERIFICATION_STATUS_META[finding.verificationStatus];
                    const langLabel = normalizeFindingLanguage(finding);
                    const isVerifiedFixed =
                      finding.remediationVerification?.status === 'Verified Fixed';

                    return (
                      <article
                        key={finding.id}
                        className="group bg-[#111B23] hover:bg-[#192630] transition-colors"
                      >
                        <button
                          type="button"
                          onClick={() => onSelectFinding(finding)}
                          className="w-full text-left px-4 sm:px-5 py-3.5 flex flex-col lg:flex-row lg:items-center gap-3 cursor-pointer"
                        >
                          {/* Left: Severity + ID + Title + File */}
                          <div className="flex-1 min-w-0 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-semibold uppercase tracking-wide border"
                                style={{
                                  color: sevMeta.color,
                                  backgroundColor: sevMeta.bg,
                                  borderColor: sevMeta.border,
                                }}
                              >
                                <SeverityIcon severity={finding.severity} color={sevMeta.color} />
                                {finding.severity}
                              </span>

                              <span className="text-xs font-mono text-[#82939C]">
                                {finding.id}
                              </span>

                              {finding.ruleId && (
                                <span className="text-[11px] font-mono text-[#B3C0C6] bg-[#192630] border border-[#30404B] px-1.5 py-0.5 rounded">
                                  {finding.ruleId}
                                </span>
                              )}

                              {finding.cweId && (
                                <span className="text-[11px] font-mono text-[#82939C]">
                                  {finding.cweId}
                                </span>
                              )}

                              {isVerifiedFixed && (
                                <span className="inline-flex items-center gap-1 text-[11px] font-mono font-medium text-[#75DDB1] bg-[#18382E] border border-[#75DDB1]/40 px-2 py-0.5 rounded">
                                  <CheckCircle2 className="w-3 h-3" />
                                  Verified Fixed
                                </span>
                              )}
                            </div>

                            <h3 className="text-[15px] font-medium text-[#F1F5F5] group-hover:text-[#75DDB1] transition-colors leading-snug">
                              {finding.title}
                            </h3>

                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#82939C]">
                              <span className="inline-flex items-center gap-1.5 font-mono text-[#B3C0C6] min-w-0 truncate max-w-full sm:max-w-md">
                                <FileCode2 className="w-3.5 h-3.5 shrink-0 text-[#82939C]" />
                                <span className="truncate">
                                  {finding.primaryFile}:{finding.primaryLine}
                                </span>
                              </span>

                              <span>{langLabel}</span>
                              {finding.framework && <span>{finding.framework}</span>}

                              {finding.taintPath && finding.taintPath.length > 1 && (
                                <span className="inline-flex items-center gap-1 text-[#88BCE8] font-mono text-[11px]">
                                  <GitBranch className="w-3 h-3" />
                                  {finding.taintPath.length}-step trace
                                </span>
                              )}
                            </div>
                          </div>

                          {/* Right: Confidence + Evidence + Perspectives */}
                          <div className="flex flex-wrap lg:flex-nowrap items-center justify-between lg:justify-end gap-3 shrink-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <span
                                className="px-2 py-0.5 rounded font-mono text-[11px] bg-[#0B1117] border border-[#30404B] text-[#B3C0C6]"
                                title="Detection confidence (independent of severity)"
                              >
                                Confidence: <strong className="text-[#F1F5F5]">{finding.confidence}</strong>
                              </span>

                              <span
                                className="px-2 py-0.5 rounded font-mono text-[11px] border"
                                style={{
                                  color: verMeta.color,
                                  borderColor: `${verMeta.color}44`,
                                  backgroundColor: `${verMeta.color}14`,
                                }}
                              >
                                {finding.verificationStatus}
                              </span>

                              <div className="hidden sm:flex items-center gap-1">
                                {finding.perspectives.slice(0, 2).map((p) => (
                                  <span
                                    key={`${p.perspective}-${p.categoryCode}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onSelectPerspective(p.perspective);
                                    }}
                                    className="px-2 py-0.5 rounded text-[11px] bg-[#22323D] hover:bg-[#30404B] text-[#B3C0C6] transition-colors"
                                  >
                                    {THREAT_PERSPECTIVES[p.perspective].shortName}
                                  </span>
                                ))}
                              </div>
                            </div>

                            <ChevronRight className="w-4 h-4 text-[#82939C] group-hover:text-[#75DDB1] group-hover:translate-x-0.5 transition-all shrink-0" />
                          </div>
                        </button>
                      </article>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        )}
      </div>
    </main>
  );
};
