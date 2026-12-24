import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Download,
  Info,
  Layers,
  ListFilter,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  PRIMARY_PERSPECTIVES,
  SECONDARY_PERSPECTIVES,
  SEVERITY_META,
  SEVERITY_ORDER,
  THREAT_PERSPECTIVES,
} from '../../shared/taxonomy';
import type {
  Finding,
  ScanResult,
  ThreatPerspectiveId,
} from '../../shared/types';
import type { ProjectedThreatAnchor } from '../three/SentinelSceneCanvas';
import { clampContextualPanelPosition } from '../three/sceneLifecycle';
import {
  computeFindingCountConsistency,
  getEngineStatusPresentation,
  getPerspectiveCoveragePresentation,
  isScanCoverageIncomplete,
  summarizeZeroFindingScope,
} from '../utils/coverageTerminology';
import { computeCategoryDistribution } from '../utils/findingFilters';

interface SecurityOverviewScreenProps {
  scan: ScanResult;
  hoveredPerspective: ThreatPerspectiveId | null;
  projectedAnchors: ProjectedThreatAnchor[];
  onHoverPerspective: (id: ThreatPerspectiveId | null) => void;
  onSelectPerspective: (id: ThreatPerspectiveId) => void;
  onSelectFinding: (finding: Finding, perspective?: ThreatPerspectiveId) => void;
  onOpenFindingsRegistry: () => void;
  onExportJson: () => void;
  onExportHtml: () => void;
}

type DockTab = 'analytics' | 'engines' | 'project' | 'quality';
type MetricHelpId = 'total' | 'critical' | 'high' | 'coverage' | null;

function formatLanguageModeLabel(mode?: ScanResult['languageMode']): string {
  if (mode === 'javascript_typescript') return 'JS/TS';
  if (mode === 'python') return 'Python';
  return 'Auto-detect';
}

function compactDetectedLanguageLabel(label: string): string {
  return label.replace('JavaScript / TypeScript', 'JS/TS');
}

export const SecurityOverviewScreen: React.FC<SecurityOverviewScreenProps> = ({
  scan,
  hoveredPerspective,
  projectedAnchors,
  onHoverPerspective,
  onSelectPerspective,
  onSelectFinding,
  onOpenFindingsRegistry,
  onExportJson,
  onExportHtml,
}) => {
  const [dockExpanded, setDockExpanded] = useState(false);
  const [dockTab, setDockTab] = useState<DockTab>('analytics');
  const [hoveredMetric, setHoveredMetric] = useState<MetricHelpId>(null);
  const [pinnedMetric, setPinnedMetric] = useState<MetricHelpId>(null);

  const metricsContainerRef = useRef<HTMLElement>(null);
  const dockContainerRef = useRef<HTMLElement>(null);

  const [safeBounds, setSafeBounds] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1440,
    height: typeof window !== 'undefined' ? window.innerHeight : 900,
    topSafe: 158,
    bottomSafe: typeof window !== 'undefined' ? window.innerHeight - 104 : 796,
  }));

  useEffect(() => {
    const measure = () => {
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const topRect = metricsContainerRef.current?.getBoundingClientRect();
      const dockRect = dockContainerRef.current?.getBoundingClientRect();
      const topSafe = topRect ? Math.ceil(topRect.bottom + 12) : 156;
      const bottomSafe = dockRect ? Math.floor(dockRect.top - 12) : vh - 104;
      setSafeBounds((prev) => {
        if (
          prev.width === vw &&
          prev.height === vh &&
          Math.abs(prev.topSafe - topSafe) < 2 &&
          Math.abs(prev.bottomSafe - bottomSafe) < 2
        ) {
          return prev;
        }
        return { width: vw, height: vh, topSafe, bottomSafe };
      });
    };

    measure();
    const ro = new ResizeObserver(measure);
    if (metricsContainerRef.current) ro.observe(metricsContainerRef.current);
    if (dockContainerRef.current) ro.observe(dockContainerRef.current);
    window.addEventListener('resize', measure);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', measure);
    };
  }, [dockExpanded]);

  const activeMetricHelp = pinnedMetric ?? hoveredMetric;

  useEffect(() => {
    if (!activeMetricHelp) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setPinnedMetric(null);
        setHoveredMetric(null);
      }
    };

    const handlePointerDown = (e: PointerEvent) => {
      if (
        metricsContainerRef.current &&
        e.target instanceof Node &&
        !metricsContainerRef.current.contains(e.target)
      ) {
        setPinnedMetric(null);
        setHoveredMetric(null);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('pointerdown', handlePointerDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('pointerdown', handlePointerDown);
    };
  }, [activeMetricHelp]);

  const uniqueCount = scan.findings.length;
  const criticalCount = scan.severityTotals.Critical;
  const highCount = scan.severityTotals.High;

  const categoryDistribution = useMemo(
    () => computeCategoryDistribution(scan.findings, 5),
    [scan.findings],
  );

  const fp = scan.coverage.fileProcessing;
  const ee = scan.coverage.engineExecution;
  const sc = scan.coverage.securityChecks;
  const langSelection = scan.languageSelection || scan.coverage.languageSelection;

  const isCoverageIncomplete =
    scan.status === 'partial' ||
    ee.unavailableEngines > 0 ||
    ee.partialEngines > 0 ||
    ee.failedEngines > 0 ||
    sc.notTestedChecks > 0;

  const checkCoveragePct =
    sc.applicableChecks > 0 ? Math.round((sc.executedChecks / sc.applicableChecks) * 100) : 0;

  const countConsistency = useMemo(() => computeFindingCountConsistency(scan), [scan]);
  const zeroScopeDisclosure = useMemo(
    () => (scan.findings.length === 0 ? summarizeZeroFindingScope(scan) : null),
    [scan],
  );
  const classCoverageMap = useMemo(() => {
    const map = new Map<
      ThreatPerspectiveId,
      { implementedCategories: number; totalCategories: number }
    >();
    for (const cls of scan.coverage.classificationCoverage) {
      map.set(cls.perspectiveId, {
        implementedCategories: cls.implementedCategories,
        totalCategories: cls.totalCategories,
      });
    }
    return map;
  }, [scan.coverage.classificationCoverage]);

  const totalPerspectiveLinks = countConsistency.totalPerspectiveMappings;

  const hoveredSummary = hoveredPerspective ? scan.perspectives[hoveredPerspective] : null;
  const hoveredDef = hoveredPerspective ? THREAT_PERSPECTIVES[hoveredPerspective] : null;
  const hoveredAnchor = hoveredPerspective
    ? projectedAnchors.find((a) => a.id === hoveredPerspective) || null
    : null;
  const hoveredCoveragePresentation = hoveredSummary
    ? getPerspectiveCoveragePresentation(
        hoveredSummary.coverageStatus,
        hoveredPerspective ? classCoverageMap.get(hoveredPerspective)?.implementedCategories : undefined,
        hoveredPerspective ? classCoverageMap.get(hoveredPerspective)?.totalCategories : undefined,
      )
    : null;

  const contextualPanelBox =
    hoveredAnchor && hoveredAnchor.visible
      ? clampContextualPanelPosition(
          { x: hoveredAnchor.x, y: hoveredAnchor.y },
          { width: 312, height: 224 },
          { width: safeBounds.width, height: safeBounds.height },
          {
            top: Math.max(150, safeBounds.topSafe),
            bottom: Math.max(96, safeBounds.height - safeBounds.bottomSafe + 8),
            horizontal: 20,
          },
        )
      : null;

  const metricExplanations: Record<
    Exclude<MetricHelpId, null>,
    { title: string; value: string; basis: string; breakdown: string; limitation: string }
  > = {
    total: {
      title: 'Unique Findings vs. Perspective Mappings',
      value: `${uniqueCount} unique · ${totalPerspectiveLinks} perspective mappings`,
      basis: `${countConsistency.relationshipSummary} Individual threat perspective cards show mapped associations, so their counts do not add up to the deduplicated total.`,
      breakdown: `Confirmed: ${scan.verificationTotals.Confirmed} · Strong Evidence: ${scan.verificationTotals['Strong Evidence']} · Needs Review: ${scan.verificationTotals['Needs Review']}`,
      limitation:
        'Code quality signals are excluded from vulnerability totals. Zero findings only reflects rules executed within the selected scan scope.',
    },
    critical: {
      title: 'Critical Severity Findings',
      value: `${criticalCount} critical finding(s)`,
      basis: 'Direct high-impact weaknesses such as SQL injection, OS command injection, unverified JWTs, weak password hashing, or exposed live secrets.',
      breakdown: `${criticalCount} of ${uniqueCount} unique findings (${uniqueCount > 0 ? Math.round((criticalCount / uniqueCount) * 100) : 0}% of detected findings)`,
      limitation:
        'Static detection establishes strong code evidence without executing live exploits against your runtime infrastructure.',
    },
    high: {
      title: 'High-Priority Findings',
      value: `${highCount} high-severity finding(s)`,
      basis: 'Serious weaknesses including XSS, SSRF, path traversal, BOLA/IDOR, unrestricted uploads, permissive CORS, and known vulnerable dependencies.',
      breakdown: `Combined Critical + High: ${criticalCount + highCount} of ${uniqueCount} unique findings`,
      limitation:
        'Review authentication middleware and edge WAF/proxy controls when triaging Needs Review items.',
    },
    coverage: {
      title: 'Engine Coverage & Analysis Scope',
      value: isCoverageIncomplete
        ? `Partial coverage · ${ee.executedEngines}/${ee.totalEngines} engines`
        : `Full V1 rules · ${ee.executedEngines}/${ee.totalEngines} engines`,
      basis: `File Processing: ${fp.supportedFilesAnalyzed} supported analyzed of ${fp.totalFilesSeen} seen (${fp.skippedFiles} skipped${fp.unsupportedFiles > 0 ? `, ${fp.unsupportedFiles} unsupported` : ''}). Engines: ${ee.executedEngines} full V1 rules, ${ee.partialEngines} partial coverage, ${ee.unavailableEngines} unavailable${ee.failedEngines > 0 ? `, ${ee.failedEngines} failed` : ''}.`,
      breakdown: `Checks: ${sc.executedChecks}/${sc.applicableChecks} (${checkCoveragePct}%) · ${sc.triggeredChecks} triggered · ${sc.passedChecks} passed · ${sc.notTestedChecks} not tested.`,
      limitation:
        'Unavailable external engines (Semgrep/Gitleaks CLI) and untested V1 categories are disclosed explicitly and never reported as 100% secure.',
    },
  };

  const renderPerspectiveChip = (id: ThreatPerspectiveId, compact = false) => {
    const def = THREAT_PERSPECTIVES[id];
    const summary = scan.perspectives[id];
    const clsRatio = classCoverageMap.get(id);
    const covPres = getPerspectiveCoveragePresentation(
      summary.coverageStatus,
      clsRatio?.implementedCategories,
      clsRatio?.totalCategories,
    );
    const isHovered = hoveredPerspective === id;
    const isPrimary = def.tier === 'primary';
    const hasCrit = summary.severityCounts.Critical > 0;
    const hasHigh = summary.severityCounts.High > 0;
    const hasMed = summary.severityCounts.Medium > 0;
    const accentColor =
      summary.uniqueFindingCount === 0
        ? summary.coverageStatus === 'Evaluated'
          ? '#75DDB1'
          : '#82939C'
        : hasCrit
          ? '#F07178'
          : hasHigh
            ? '#E99A68'
            : hasMed
              ? '#E5C36D'
              : '#83B8E5';

    return (
      <button
        key={id}
        type="button"
        onMouseEnter={() => onHoverPerspective(id)}
        onMouseLeave={() => onHoverPerspective(null)}
        onFocus={() => onHoverPerspective(id)}
        onBlur={() => onHoverPerspective(null)}
        onClick={() => onSelectPerspective(id)}
        title={`${def.name}: ${summary.uniqueFindingCount} mapped findings (of ${uniqueCount} unique in scan) · ${covPres.fullLabel} — ${covPres.tooltip}`}
        aria-label={`Inspect ${def.name}: ${summary.uniqueFindingCount} mapped findings · ${covPres.fullLabel}`}
        className={`group w-full text-left rounded-lg border transition-all cursor-pointer ${
          compact ? 'px-3 py-2' : isPrimary ? 'px-3.5 py-2.5' : 'px-3 py-2'
        } ${
          isHovered
            ? 'sentinel-glass-card border-[#75DDB1]/65 -translate-y-0.5'
            : isPrimary
              ? 'sentinel-glass border-[#30404B] hover:border-[#415665]'
              : 'sentinel-glass-subtle border-[#30404B]/80 hover:border-[#415665]'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className={`font-display font-semibold text-[#F1F5F5] whitespace-nowrap ${
              isPrimary ? 'text-[13px]' : 'text-xs'
            }`}
          >
            {def.name}
          </span>
          <div className="flex items-center gap-1 shrink-0">
            <span
              className="font-mono text-xs font-semibold tabular-nums whitespace-nowrap"
              style={{ color: accentColor }}
            >
              {summary.uniqueFindingCount}
            </span>
            <ArrowUpRight
              className={`h-3.5 w-3.5 transition-all ${
                isHovered
                  ? 'text-[#75DDB1] translate-x-0.5 -translate-y-0.5'
                  : 'text-[#82939C] group-hover:text-[#F1F5F5]'
              }`}
              aria-hidden="true"
            />
          </div>
        </div>
        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-[#B3C0C6]">
          <span className="tabular-nums whitespace-nowrap">
            {summary.uniqueFindingCount === 0
              ? '0 mapped'
              : `${summary.severityCounts.Critical}C·${summary.severityCounts.High}H·${summary.severityCounts.Medium}M mapped`}
          </span>
          <span
            className="shrink-0 whitespace-nowrap"
            style={{ color: covPres.color }}
            title={covPres.tooltip}
          >
            {covPres.shortLabel}
          </span>
        </div>
      </button>
    );
  };

  return (
    <main
      id="sentinel-main"
      className="relative z-10 flex min-h-[calc(100vh-3.75rem)] flex-col justify-between px-4 py-3 sm:px-6 lg:px-8 pointer-events-none"
    >
      {/* TOP CENTRE: Global Security Status & Metric Strip */}
      <section
        ref={metricsContainerRef}
        aria-label="Global security summary"
        data-testid="global-metrics-bar"
        className="mx-auto w-full max-w-[1040px] pointer-events-auto relative z-30"
      >
        <div className="sentinel-glass rounded-xl px-4 py-2.5 sm:px-5">
          <div className="flex flex-col gap-2.5 md:flex-row md:items-center md:justify-between md:gap-5">
            {/* Truthful Global Status Statement + Project Scope */}
            <div className="min-w-0 flex-1">
              {uniqueCount === 0 ? (
                <div className={`flex items-center gap-2 ${isScanCoverageIncomplete(scan) ? 'text-[#E5C36D]' : 'text-[#75DDB1]'}`}>
                  {isScanCoverageIncomplete(scan) ? (
                    <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  )}
                  <h1 className="font-display text-sm sm:text-base font-semibold tracking-[-0.01em]">
                    0 unique findings detected within tested V1 scope
                  </h1>
                </div>
              ) : (
                <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                  <div className="flex items-center gap-2 min-w-0">
                    <ShieldAlert
                      className={`h-4 w-4 shrink-0 ${
                        criticalCount > 0 ? 'text-[#F07178]' : 'text-[#E99A68]'
                      }`}
                      aria-hidden="true"
                    />
                    <h1 className="font-display text-sm sm:text-base font-semibold tracking-[-0.015em] text-[#F1F5F5] truncate">
                      {uniqueCount} unique {uniqueCount === 1 ? 'finding' : 'findings'} ·{' '}
                      {fp.supportedFilesAnalyzed} files analyzed
                    </h1>
                  </div>
                  <span
                    data-testid="perspective-mappings-badge"
                    title={countConsistency.relationshipSummary}
                    className="font-mono text-[11px] text-[#83B8E5] whitespace-nowrap"
                  >
                    ({totalPerspectiveLinks} perspective mappings across 6 lenses)
                  </span>
                </div>
              )}
              <p className="mt-0.5 font-mono text-[11px] text-[#C5D1D7] truncate">
                {scan.project.projectName} · {scan.mode === 'fullstack' ? 'Full Stack' : scan.mode} ·{' '}
                {langSelection && langSelection.detectedLanguages.length > 0
                  ? langSelection.detectedLanguages
                      .map((l) => compactDetectedLanguageLabel(l.label))
                      .join(' + ')
                  : formatLanguageModeLabel(langSelection?.selectedMode ?? scan.languageMode)}{' '}
                ·{' '}
                <span
                  title={
                    isCoverageIncomplete
                      ? 'Partial coverage — some engines or categories were not evaluated in this environment.'
                      : 'All applicable V1 static rules completed for the selected scan scope.'
                  }
                  style={{ color: isCoverageIncomplete ? '#E5C36D' : '#75DDB1' }}
                >
                  {isCoverageIncomplete
                    ? `Partial coverage (${sc.executedChecks}/${sc.applicableChecks} checks)`
                    : 'Full coverage within V1 supported rules'}
                </span>
              </p>
            </div>

            {/* Interactive Global Metrics (Hover Preview + Click Pin) */}
            <div className="grid grid-cols-4 gap-1.5 sm:gap-2 shrink-0 md:border-l md:border-[#30404B] md:pl-4">
              {(
                [
                  { id: 'total', label: 'Unique', val: String(uniqueCount), color: '#F1F5F5' },
                  {
                    id: 'critical',
                    label: 'Critical',
                    val: String(criticalCount),
                    color: criticalCount > 0 ? '#F07178' : '#82939C',
                  },
                  {
                    id: 'high',
                    label: 'High',
                    val: String(highCount),
                    color: highCount > 0 ? '#E99A68' : '#82939C',
                  },
                  {
                    id: 'coverage',
                    label: 'Engines',
                    val: `${ee.executedEngines}/${ee.totalEngines}`,
                    color: isCoverageIncomplete ? '#E5C36D' : '#75DDB1',
                  },
                ] as const
              ).map((m) => {
                const isPinned = pinnedMetric === m.id;
                const isActive = activeMetricHelp === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    data-metric-btn={m.id}
                    data-metric-pinned={isPinned ? 'true' : 'false'}
                    onPointerEnter={(e) => {
                      if (e.pointerType === 'mouse') {
                        setHoveredMetric(m.id);
                      }
                    }}
                    onPointerLeave={(e) => {
                      if (e.pointerType === 'mouse') {
                        setHoveredMetric((prev) => (prev === m.id ? null : prev));
                      }
                    }}
                    onFocus={() => setHoveredMetric(m.id)}
                    onBlur={() => setHoveredMetric((prev) => (prev === m.id ? null : prev))}
                    onClick={() => {
                      setPinnedMetric((prev) => (prev === m.id ? null : m.id));
                      setHoveredMetric(null);
                    }}
                    aria-expanded={isActive}
                    className={`rounded-lg border px-2.5 py-1 text-left transition-colors cursor-pointer ${
                      isPinned
                        ? 'border-[#75DDB1]/65 bg-[#192630]'
                        : isActive
                          ? 'border-[#415665] bg-[#192630]'
                          : 'border-transparent hover:border-[#30404B] hover:bg-[#192630]/80'
                    }`}
                  >
                    <div className="flex items-center gap-1 text-[11px] font-mono uppercase tracking-wide text-[#82939C]">
                      <span>{m.label}</span>
                      <Info className="h-2.5 w-2.5 opacity-75" aria-hidden="true" />
                    </div>
                    <div
                      className="font-display text-lg sm:text-xl font-bold tabular-nums leading-tight"
                      style={{ color: m.color }}
                    >
                      {m.val}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Floating Metric Explanation Card */}
        {activeMetricHelp && (
          <div
            role="region"
            aria-label="Metric explanation"
            data-testid="metric-explanation-card"
            data-active-metric={activeMetricHelp}
            data-pinned={pinnedMetric === activeMetricHelp ? 'true' : 'false'}
            className="mt-2 sentinel-glass-card animate-sentinel-panel rounded-xl p-4 text-xs space-y-1.5 lg:absolute lg:left-1/2 lg:-translate-x-1/2 lg:w-[540px]"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-display text-sm font-semibold text-[#F1F5F5]">
                  {metricExplanations[activeMetricHelp].title}
                </span>
                {pinnedMetric === activeMetricHelp && (
                  <span className="font-mono text-[11px] text-[#83B8E5]">
                    Pinned · Esc to dismiss
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <span
                  className="font-mono text-[11px]"
                  style={{
                    color:
                      activeMetricHelp === 'coverage' && isCoverageIncomplete
                        ? '#E5C36D'
                        : '#75DDB1',
                  }}
                >
                  {metricExplanations[activeMetricHelp].value}
                </span>
                {pinnedMetric !== null && (
                  <button
                    type="button"
                    aria-label="Close metric explanation"
                    onClick={() => {
                      setPinnedMetric(null);
                      setHoveredMetric(null);
                    }}
                    className="rounded p-0.5 text-[#B3C0C6] hover:bg-[#22323D] hover:text-[#F1F5F5] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
            <p className="leading-relaxed text-[#B3C0C6]">
              {metricExplanations[activeMetricHelp].basis}
            </p>
            <p className="font-mono text-[11px] text-[#F1F5F5]">
              {metricExplanations[activeMetricHelp].breakdown}
            </p>
            <p className="text-[11px] text-[#E5C36D] pt-1 border-t border-[#30404B]">
              Scope note: {metricExplanations[activeMetricHelp].limitation}
            </p>
          </div>
        )}
      </section>

      {/* SPATIAL 3D REGIONS (Desktop) + TOUCH GRID (Mobile/Tablet) */}
      <div className="relative my-2 flex-1 min-h-[240px] lg:min-h-[300px]">
        <div className="hidden lg:block absolute inset-0 pointer-events-none">
          {projectedAnchors.map((anchor) => {
            if (!anchor.visible) return null;
            const isPrimary = THREAT_PERSPECTIVES[anchor.id].tier === 'primary';
            const chipWidth = isPrimary ? 236 : 226;
            const halfW = chipWidth / 2 + 12;
            const left = Math.max(halfW, Math.min(safeBounds.width - halfW, anchor.x));
            const maxTop = Math.max(safeBounds.topSafe + 10, safeBounds.bottomSafe - 62);
            const top = Math.max(safeBounds.topSafe + 6, Math.min(maxTop, anchor.y - 10));

            return (
              <div
                key={anchor.id}
                data-perspective-anchor={anchor.id}
                style={{
                  left: `${left}px`,
                  top: `${top}px`,
                  width: `${chipWidth}px`,
                  transform: 'translate(-50%, 0)',
                }}
                className={`fixed z-20 transition-opacity duration-200 ${
                  dockExpanded ? 'opacity-20 pointer-events-none' : 'opacity-100 pointer-events-auto'
                }`}
              >
                {renderPerspectiveChip(anchor.id)}
              </div>
            );
          })}

          {!dockExpanded && hoveredDef && hoveredSummary && hoveredCoveragePresentation && contextualPanelBox && !activeMetricHelp && (
            <aside
              aria-live="polite"
              data-testid="threat-contextual-panel"
              style={{
                left: `${contextualPanelBox.left}px`,
                top: `${contextualPanelBox.top}px`,
              }}
              className="fixed z-30 w-[312px] sentinel-glass-card animate-sentinel-panel rounded-xl p-4 space-y-2.5 pointer-events-none"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display text-sm font-semibold text-[#F1F5F5]">
                    {hoveredDef.name}
                  </span>
                  <span className="font-mono text-[11px] text-[#83B8E5] shrink-0">
                    {hoveredSummary.uniqueFindingCount} of {uniqueCount} unique
                  </span>
                </div>
                <p
                  className="font-mono text-[11px]"
                  style={{ color: hoveredCoveragePresentation.color }}
                >
                  {hoveredCoveragePresentation.fullLabel}
                </p>
              </div>
              <p className="text-xs leading-relaxed text-[#C5D1D7]">{hoveredDef.summary}</p>
              <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[11px] tabular-nums">
                <div className="rounded bg-[#0B1117] border border-[#30404B] px-2 py-1">
                  <span className="text-[#F07178]">CRIT</span>{' '}
                  {hoveredSummary.severityCounts.Critical}
                </div>
                <div className="rounded bg-[#0B1117] border border-[#30404B] px-2 py-1">
                  <span className="text-[#E99A68]">HIGH</span>{' '}
                  {hoveredSummary.severityCounts.High}
                </div>
                <div className="rounded bg-[#0B1117] border border-[#30404B] px-2 py-1">
                  <span className="text-[#83B8E5]">OTHER</span>{' '}
                  {hoveredSummary.severityCounts.Medium +
                    hoveredSummary.severityCounts.Low +
                    hoveredSummary.severityCounts.Informational}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-[#30404B] pt-2 text-[11px]">
                <span className="text-[#B3C0C6] line-clamp-2">{hoveredSummary.coverageDetail}</span>
              </div>
            </aside>
          )}
        </div>

        {/* Tablet & Mobile Touch-Friendly Threat Perspective Selector */}
        <section
          aria-label="Threat perspectives"
          className="lg:hidden pointer-events-auto sentinel-panel rounded-xl p-3.5 space-y-3.5 my-2"
        >
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-wider text-[#82939C]">
              Primary Threat Perspectives
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {PRIMARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id))}
            </div>
          </div>
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-wider text-[#82939C]">
              Secondary Perspectives (V1 Scope)
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {SECONDARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id, true))}
            </div>
          </div>
        </section>
      </div>

      {/* BOTTOM CENTRE: Collapsible Analytical Information Dock */}
      <section
        ref={dockContainerRef}
        aria-label="Global security analytics"
        data-testid="analytics-dock"
        className={
          dockExpanded
            ? 'fixed inset-x-4 bottom-3 z-40 mx-auto w-[calc(100%-2rem)] max-w-[1040px] pointer-events-auto shadow-2xl'
            : 'mx-auto w-full max-w-[1040px] pointer-events-auto relative z-30'
        }
      >
        <div className="flex justify-center">
          <button
            type="button"
            aria-expanded={dockExpanded}
            data-testid="analytics-dock-toggle"
            onClick={() => setDockExpanded((v) => !v)}
            className="inline-flex items-center gap-2 rounded-t-lg border border-b-0 border-[#30404B] bg-[#111B23] px-4 py-1.5 font-mono text-[11px] text-[#C5D1D7] transition-colors hover:bg-[#192630] hover:text-[#F1F5F5] cursor-pointer"
          >
            {dockExpanded ? (
              <>
                <ChevronDown className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                <span>Collapse Analytics</span>
              </>
            ) : (
              <>
                <ChevronUp className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                <span>Expand Analytics · Categories, Coverage, App Intel &amp; Quality</span>
              </>
            )}
          </button>
        </div>

        <div className="sentinel-glass rounded-xl overflow-hidden">
          {/* Dock Navigation Header */}
          <div className="flex flex-wrap lg:flex-nowrap items-center justify-between gap-2 border-b border-[#30404B] px-3 py-1.5">
            <div
              role="tablist"
              aria-label="Analytics views"
              className="flex items-center gap-1 overflow-x-auto rounded-lg bg-[#0B1117] p-1 border border-[#30404B]"
            >
              {(
                [
                  { id: 'analytics', label: 'Severity & Categories' },
                  {
                    id: 'engines',
                    label: `Coverage & Engines (${ee.executedEngines}/${ee.totalEngines})`,
                  },
                  { id: 'project', label: 'Application Intel' },
                  ...(scan.mode !== 'backend'
                    ? [
                        {
                          id: 'quality' as const,
                          label: `Code Quality (${scan.codeQualitySignals.length})`,
                        },
                      ]
                    : []),
                ] as { id: DockTab; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={dockTab === tab.id && dockExpanded}
                  onClick={() => {
                    setDockTab(tab.id);
                    setDockExpanded(true);
                  }}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    dockTab === tab.id && dockExpanded
                      ? 'bg-[#22323D] text-[#F1F5F5] border border-[#30404B]'
                      : 'text-[#C5D1D7] hover:bg-[#192630] hover:text-[#F1F5F5] border border-transparent'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 pr-0.5 font-mono text-[11px] tabular-nums shrink-0">
              <div className="hidden xl:flex items-center gap-2">
                <span className="text-[#F07178]">C:{scan.severityTotals.Critical}</span>
                <span className="text-[#E99A68]">H:{scan.severityTotals.High}</span>
                <span className="text-[#E5C36D]">M:{scan.severityTotals.Medium}</span>
                <span className="text-[#83B8E5]">L:{scan.severityTotals.Low}</span>
                <span aria-hidden="true" className="text-[#30404B]">·</span>
                <span className="text-[#B3C0C6]">{checkCoveragePct}% checks</span>
                <span aria-hidden="true" className="text-[#30404B]">·</span>
                <span className="text-[#82939C]">{scan.durationMs}ms</span>
              </div>
              <button
                type="button"
                onClick={onOpenFindingsRegistry}
                className="inline-flex items-center gap-1 rounded-md border border-[#75DDB1]/45 bg-[#18382E] px-2.5 py-1 text-[11px] font-medium text-[#75DDB1] hover:bg-[#1F4A3D] hover:text-[#97EAC6] whitespace-nowrap cursor-pointer"
              >
                <ListFilter className="h-3 w-3" aria-hidden="true" />
                <span>All Findings ({uniqueCount})</span>
              </button>
            </div>
          </div>

          {/* Expandable Dock Body (responsive max-height so short screens never clip content) */}
          {dockExpanded && (
            <div
              data-testid="analytics-dock-body"
              className="p-4 max-h-[min(340px,calc(100vh-13.5rem))] overflow-y-auto bg-[#111B23]/95"
            >
              {dockTab === 'analytics' && (
                <div className="grid grid-cols-1 gap-5 md:grid-cols-12">
                  {/* Severity & Category Distribution */}
                  <div className="md:col-span-5 space-y-4">
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <h2 className="text-xs font-semibold text-[#F1F5F5]">
                          Severity Distribution (Unique Findings)
                        </h2>
                        <span className="font-mono text-[11px] text-[#82939C] tabular-nums">
                          n = {uniqueCount}
                        </span>
                      </div>
                      <div className="space-y-1.5">
                        {SEVERITY_ORDER.map((sev) => {
                          const count = scan.severityTotals[sev];
                          const pct = uniqueCount > 0 ? Math.round((count / uniqueCount) * 100) : 0;
                          const meta = SEVERITY_META[sev];
                          return (
                            <div key={sev} className="space-y-1">
                              <div className="flex items-center justify-between text-xs">
                                <span className="flex items-center gap-2 text-[#F1F5F5]">
                                  <span
                                    className="font-mono text-[11px] font-semibold"
                                    style={{ color: meta.color }}
                                  >
                                    {meta.marker}
                                  </span>
                                  <span>{sev}</span>
                                </span>
                                <span className="font-mono text-xs text-[#B3C0C6] tabular-nums">
                                  {count} ({pct}%)
                                </span>
                              </div>
                              <div className="h-1.5 w-full rounded-full bg-[#0B1117] overflow-hidden">
                                <div
                                  className="h-full rounded-full transition-all"
                                  style={{ width: `${pct}%`, backgroundColor: meta.color }}
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {categoryDistribution.length > 0 && (
                      <div className="space-y-2 border-t border-[#30404B] pt-3">
                        <h3 className="text-xs font-semibold text-[#F1F5F5]">
                          Top Vulnerability Categories
                        </h3>
                        <div className="space-y-1.5">
                          {categoryDistribution.map((item) => {
                            const pct =
                              uniqueCount > 0 ? Math.round((item.count / uniqueCount) * 100) : 0;
                            const color = SEVERITY_META[item.highestSeverity].color;
                            return (
                              <div key={item.category} className="space-y-1">
                                <div className="flex items-center justify-between gap-2 text-xs">
                                  <span className="text-[#B3C0C6] truncate">{item.category}</span>
                                  <span className="font-mono text-[11px] text-[#F1F5F5] tabular-nums shrink-0">
                                    {item.count}
                                  </span>
                                </div>
                                <div className="h-1 w-full rounded-full bg-[#0B1117] overflow-hidden">
                                  <div
                                    className="h-full rounded-full"
                                    style={{ width: `${Math.max(8, pct)}%`, backgroundColor: color }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Top High-Priority Findings Quick Access */}
                  <div className="md:col-span-7 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h2 className="text-xs font-semibold text-[#F1F5F5]">
                        Priority Findings Preview
                      </h2>
                      <div className="flex items-center gap-2.5">
                        <button
                          type="button"
                          onClick={onOpenFindingsRegistry}
                          className="font-mono text-[11px] text-[#75DDB1] hover:underline cursor-pointer"
                        >
                          Open Full Registry ({uniqueCount})
                        </button>
                        <span aria-hidden="true" className="text-[#30404B]">·</span>
                        <button
                          type="button"
                          onClick={onExportJson}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-[#B3C0C6] hover:text-[#F1F5F5] cursor-pointer"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" /> JSON
                        </button>
                        <button
                          type="button"
                          onClick={onExportHtml}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-[#B3C0C6] hover:text-[#F1F5F5] cursor-pointer"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" /> HTML
                        </button>
                      </div>
                    </div>

                    {scan.findings.length === 0 && zeroScopeDisclosure ? (
                      <div
                        data-testid="overview-zero-finding-disclosure"
                        className="rounded-lg border border-[#30404B] bg-[#0B1117] p-4 text-xs space-y-2.5"
                      >
                        <p className="font-semibold text-[#75DDB1]">
                          0 findings detected within tested V1 static rules
                        </p>
                        <p className="text-[#C5D1D7] leading-relaxed">
                          <strong className="text-[#F1F5F5]">Scanned:</strong>{' '}
                          {zeroScopeDisclosure.filesScannedSummary} ({scan.mode} mode).
                        </p>
                        <p className="text-[#C5D1D7] leading-relaxed">
                          <strong className="text-[#F1F5F5]">Engines ran:</strong>{' '}
                          {zeroScopeDisclosure.enginesRan.map((e) => e.name).join(', ') || 'None'}
                        </p>
                        {zeroScopeDisclosure.enginesSkippedOrUnavailable.length > 0 && (
                          <p className="text-[#E5C36D] leading-relaxed">
                            <strong>Not tested / skipped:</strong>{' '}
                            {zeroScopeDisclosure.enginesSkippedOrUnavailable
                              .map((e) => `${e.name} (${e.statusLabel})`)
                              .join(', ')}
                          </p>
                        )}
                        <p className="text-[11px] text-[#82939C] border-t border-[#22323D] pt-2 leading-relaxed">
                          {zeroScopeDisclosure.outOfScopeReminder}
                        </p>
                      </div>
                    ) : (
                      <div className="divide-y divide-[#22323D] rounded-lg border border-[#30404B] bg-[#0B1117] overflow-hidden">
                        {scan.findings.slice(0, 5).map((finding) => {
                          const sevMeta = SEVERITY_META[finding.severity];
                          return (
                            <button
                              key={finding.id}
                              type="button"
                              onClick={() =>
                                onSelectFinding(finding, finding.perspectives[0]?.perspective)
                              }
                              className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left transition-colors hover:bg-[#192630] cursor-pointer"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span
                                    className="font-mono text-[11px] font-semibold shrink-0"
                                    style={{ color: sevMeta.color }}
                                  >
                                    {sevMeta.marker}
                                  </span>
                                  <span className="truncate text-xs font-medium text-[#F1F5F5]">
                                    {finding.title}
                                  </span>
                                </div>
                                <p className="mt-0.5 font-mono text-[11px] text-[#82939C] truncate">
                                  {finding.id} · {finding.primaryFile}:{finding.primaryLine} ·{' '}
                                  {finding.verificationStatus}
                                </p>
                              </div>
                              <ArrowUpRight
                                className="h-3.5 w-3.5 text-[#82939C] shrink-0"
                                aria-hidden="true"
                              />
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {dockTab === 'engines' && (
                <div className="space-y-4">
                  {/* 4-Dimension Honest Coverage Breakdown */}
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                    <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#82939C] uppercase">
                        File Processing
                      </p>
                      <p className="font-display text-sm font-semibold text-[#F1F5F5] tabular-nums">
                        {fp.supportedFilesAnalyzed} / {fp.totalFilesSeen} analyzed
                      </p>
                      <p className="font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                        {fp.skippedFiles} skipped · {fp.unsupportedFiles} unsupported
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#82939C] uppercase">
                        Engine Execution
                      </p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: isCoverageIncomplete ? '#E5C36D' : '#75DDB1' }}
                      >
                        {ee.executedEngines} / {ee.totalEngines} full
                      </p>
                      <p className="font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                        {ee.partialEngines} partial · {ee.unavailableEngines} unavailable ·{' '}
                        {ee.failedEngines} failed
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#82939C] uppercase">
                        Security Checks
                      </p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: sc.notTestedChecks > 0 ? '#E5C36D' : '#75DDB1' }}
                      >
                        {sc.executedChecks} / {sc.applicableChecks} ({checkCoveragePct}%)
                      </p>
                      <p className="font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                        {sc.triggeredChecks} triggered · {sc.passedChecks} passed ·{' '}
                        {sc.notTestedChecks} not tested
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#30404B] bg-[#0B1117] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#82939C] uppercase">
                        Threat Classifications
                      </p>
                      <div className="space-y-0.5 font-mono text-[11px]">
                        {scan.coverage.classificationCoverage.map((cls) => {
                          const clsPres = getPerspectiveCoveragePresentation(
                            cls.status,
                            cls.implementedCategories,
                            cls.totalCategories,
                          );
                          return (
                            <div
                              key={cls.perspectiveId}
                              title={`${clsPres.fullLabel} — ${clsPres.tooltip}`}
                              className="flex items-center justify-between gap-2"
                            >
                              <span className="text-[#F1F5F5] truncate">
                                {THREAT_PERSPECTIVES[cls.perspectiveId].shortName}
                              </span>
                              <span className="shrink-0" style={{ color: clsPres.color }}>
                                {cls.implementedCategories}/{cls.totalCategories} · {clsPres.shortLabel}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </div>

                  {/* Language Selection & Adapter Scope Summary */}
                  {langSelection && (
                    <div
                      data-testid="language-selection-summary"
                      className="rounded-lg border border-[#30404B] bg-[#0B1117] p-3 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#F1F5F5]">
                          Language Selection &amp; Adapter Routing
                        </span>
                        <span className="font-mono text-[11px] text-[#83B8E5]">
                          Mode: {formatLanguageModeLabel(langSelection.selectedMode)} · Confidence:{' '}
                          {langSelection.confidence}
                        </span>
                      </div>
                      <p className="text-xs text-[#B3C0C6] leading-relaxed">
                        {langSelection.confidenceReason}
                      </p>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                        <span>
                          Active adapters:{' '}
                          <strong className="text-[#75DDB1]">
                            {langSelection.activeAdapters.length > 0
                              ? langSelection.activeAdapters
                                  .map(
                                    (id) =>
                                      `${id} (${langSelection.filesAssignedByAdapter[id] ?? 0} files)`,
                                  )
                                  .join(', ')
                              : 'none'}
                          </strong>
                        </span>
                        {langSelection.skippedAdapters.length > 0 && (
                          <span>Skipped: {langSelection.skippedAdapters.join(', ')}</span>
                        )}
                      </div>
                      {langSelection.excludedByLanguageSelection.count > 0 && (
                        <div className="rounded border border-[#E5C36D]/35 bg-[#E5C36D]/10 px-2.5 py-1.5 text-xs text-[#F1F5F5]">
                          {langSelection.excludedByLanguageSelection.note}
                        </div>
                      )}
                      {langSelection.unsupportedFiles.count > 0 && (
                        <p className="font-mono text-[11px] text-[#E5C36D]">
                          Unsupported language files detected (not statically analyzed):{' '}
                          {langSelection.unsupportedFiles.languages
                            .map((l) => `${l.name} (${l.fileCount})`)
                            .join(', ')}
                        </p>
                      )}
                    </div>
                  )}

                  {/* Per-Language Analysis Completeness */}
                  {scan.coverage.analysisCompleteness?.languageReports &&
                    scan.coverage.analysisCompleteness.languageReports.length > 0 && (
                      <div className="space-y-2">
                        <h2 className="text-xs font-semibold text-[#F1F5F5]">
                          Per-Language Analysis Completeness
                        </h2>
                        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 text-xs">
                          {scan.coverage.analysisCompleteness.languageReports.map((lr) => (
                            <div
                              key={lr.adapterId}
                              data-testid={`lang-completeness-${lr.adapterId}`}
                              className="rounded-lg border border-[#30404B] bg-[#0B1117] p-3 space-y-1.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-[#F1F5F5]">
                                  {lr.language}
                                  {lr.runtimeVersion ? ` · ${lr.runtimeVersion}` : ''}
                                </span>
                                <span
                                  className="font-mono text-[11px] uppercase"
                                  style={{
                                    color:
                                      lr.status === 'executed'
                                        ? '#75DDB1'
                                        : lr.status === 'partial'
                                          ? '#E5C36D'
                                          : '#82939C',
                                  }}
                                >
                                  {lr.status}
                                </span>
                              </div>
                              <p className="font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                                Parsed {lr.filesParsedSuccessfully}/{lr.filesDiscovered} files ·{' '}
                                {lr.modulesResolved} imports resolved ({lr.modulesUnresolved}{' '}
                                unresolved) · {lr.crossFileFlowsFollowed} cross-file flows ·{' '}
                                {lr.routesAnalyzed} routes
                              </p>
                              {lr.detectedFrameworks.length > 0 && (
                                <p className="font-mono text-[11px] text-[#83B8E5]">
                                  Frameworks: {lr.detectedFrameworks.join(', ')}
                                </p>
                              )}
                              <p className="text-[11px] text-[#82939C] leading-relaxed">
                                {lr.completenessStatement}
                              </p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
                    <div className="md:col-span-7 space-y-2">
                      <h2 className="text-xs font-semibold text-[#F1F5F5]">
                        Detection Engines Execution Log
                      </h2>
                      <div className="divide-y divide-[#22323D] rounded-lg border border-[#30404B] bg-[#0B1117]">
                        {scan.engines.map((eng) => {
                          const engPres = getEngineStatusPresentation(eng.status);
                          return (
                            <div key={eng.id} className="px-3 py-2 text-xs">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-[#F1F5F5]">{eng.name}</span>
                                <span
                                  className="font-mono text-[11px]"
                                  style={{ color: engPres.color }}
                                  title={engPres.tooltip}
                                >
                                  {engPres.label}
                                </span>
                              </div>
                              <p className="mt-0.5 font-mono text-[11px] text-[#B3C0C6] tabular-nums">
                                {eng.layer} · {eng.filesAnalyzed} files · {eng.findingsProduced} raw
                                hits · {eng.durationMs}ms
                              </p>
                              <p className="mt-0.5 text-[11px] text-[#82939C]">{eng.notes}</p>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                    <div className="md:col-span-5 space-y-2">
                      <h2 className="text-xs font-semibold text-[#F1F5F5]">
                        Honest Coverage Limitations
                      </h2>
                      <ul className="space-y-1.5 text-xs text-[#B3C0C6] list-disc pl-4">
                        {scan.limitations.map((lim, i) => (
                          <li key={i} className="leading-relaxed">
                            {lim}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              )}

              {dockTab === 'project' && (
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 text-xs">
                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#F1F5F5] font-semibold">
                      <Cpu className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                      <span>Stack &amp; Languages</span>
                    </div>
                    <p className="text-[#82939C]">
                      Frameworks:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.frameworks.length > 0
                          ? scan.project.frameworks.map((f) => f.name).join(', ')
                          : 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#82939C]">
                      Languages:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.languages
                          .map((l) => `${l.name} (${l.fileCount})`)
                          .join(', ') || 'None'}
                      </span>
                    </p>
                    <p className="text-[#82939C]">
                      Auth Indicators:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.authMechanisms.join(', ') || 'None detected'}
                      </span>
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#F1F5F5] font-semibold">
                      <Database className="h-3.5 w-3.5 text-[#83B8E5]" aria-hidden="true" />
                      <span>Data &amp; Dependencies</span>
                    </div>
                    <p className="text-[#82939C]">
                      Databases:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.databases.map((d) => d.name).join(', ') || 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#82939C] tabular-nums">
                      Dependencies:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.dependencyCount} runtime / {scan.project.devDependencyCount}{' '}
                        dev
                      </span>
                    </p>
                    <p className="text-[#82939C]">
                      Lockfiles:{' '}
                      <span className="text-[#F1F5F5]">
                        {scan.project.lockfiles.length > 0
                          ? scan.project.lockfiles.join(', ')
                          : 'Missing'}
                      </span>
                    </p>
                    {scan.project.dependencyInventories &&
                      scan.project.dependencyInventories.map((inv) => (
                        <div
                          key={inv.ecosystem}
                          className="rounded border border-[#30404B] bg-[#0B1117] p-2 text-[11px] text-[#B3C0C6] space-y-0.5"
                        >
                          <p className="font-mono text-[#F1F5F5]">
                            {inv.ecosystem.toUpperCase()} Inventory: {inv.entries.length} pkg(s) (
                            {inv.directCount} direct, {inv.transitiveCount} transitive)
                          </p>
                          <p className="text-[11px] text-[#82939C]">{inv.note}</p>
                        </div>
                      ))}
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#F1F5F5] font-semibold">
                      <Layers className="h-3.5 w-3.5 text-[#E5C36D]" aria-hidden="true" />
                      <span>Discovered Surface</span>
                    </div>
                    <p className="text-[#82939C] tabular-nums">
                      API Routes Mapped:{' '}
                      <span className="text-[#F1F5F5]">{scan.project.routes.length}</span>
                    </p>
                    <p className="text-[#82939C] tabular-nums">
                      File Operations:{' '}
                      <span className="text-[#F1F5F5]">{scan.project.fileOperationCount}</span>
                    </p>
                    {scan.project.unsupportedEcosystemWarnings.length > 0 && (
                      <div className="rounded border border-[#E5C36D]/35 bg-[#E5C36D]/10 p-2 text-[11px] text-[#E5C36D]">
                        <AlertTriangle className="inline h-3 w-3 mr-1" aria-hidden="true" />
                        {scan.project.unsupportedEcosystemWarnings[0]}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {dockTab === 'quality' && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h2 className="text-xs font-semibold text-[#F1F5F5]">
                      Code Quality &amp; Maintainability Signals (Excluded from Security Findings)
                    </h2>
                    <span className="font-mono text-[11px] text-[#82939C]">
                      Heuristic maintainability observations
                    </span>
                  </div>
                  {scan.codeQualitySignals.length === 0 ? (
                    <p className="text-xs text-[#B3C0C6]">
                      No maintainability or generic boilerplate signals were flagged in analyzed
                      frontend files.
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                      {scan.codeQualitySignals.map((sig) => (
                        <div
                          key={sig.id}
                          className="rounded-lg border border-[#30404B] bg-[#0B1117] p-3 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-[#F1F5F5]">{sig.title}</span>
                            <span className="font-mono text-[11px] text-[#83B8E5]">
                              {sig.category}
                            </span>
                          </div>
                          <p className="font-mono text-[11px] text-[#82939C]">
                            {sig.file}:{sig.line}
                          </p>
                          <p className="text-[#B3C0C6]">{sig.explanation}</p>
                          <p className="text-[#75DDB1]">Suggestion: {sig.recommendation}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </main>
  );
};
