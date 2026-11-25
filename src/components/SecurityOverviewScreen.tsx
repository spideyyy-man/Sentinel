import React, { useEffect, useRef, useState } from 'react';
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
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  ALL_PERSPECTIVES,
  PRIMARY_PERSPECTIVES,
  SECONDARY_PERSPECTIVES,
  SEVERITY_META,
  SEVERITY_ORDER,
  THREAT_PERSPECTIVES,
} from '../../shared/taxonomy';
import type {
  Finding,
  PerspectiveSummary,
  ScanResult,
  ThreatPerspectiveId,
} from '../../shared/types';
import type { ProjectedThreatAnchor } from '../three/SentinelSceneCanvas';
import { clampContextualPanelPosition } from '../three/sceneLifecycle';

interface SecurityOverviewScreenProps {
  scan: ScanResult;
  hoveredPerspective: ThreatPerspectiveId | null;
  projectedAnchors: ProjectedThreatAnchor[];
  onHoverPerspective: (id: ThreatPerspectiveId | null) => void;
  onSelectPerspective: (id: ThreatPerspectiveId) => void;
  onSelectFinding: (finding: Finding, perspective?: ThreatPerspectiveId) => void;
  onExportJson: () => void;
  onExportHtml: () => void;
}

type DockTab = 'analytics' | 'engines' | 'project' | 'quality';
type MetricHelpId = 'total' | 'critical' | 'high' | 'coverage' | null;

function coverageStatusColor(status: PerspectiveSummary['coverageStatus']): string {
  if (status === 'Evaluated') return '#69DDA5';
  if (status === 'Partial (V1 Scope)') return '#E6B96B';
  return '#AAB6BC';
}

export const SecurityOverviewScreen: React.FC<SecurityOverviewScreenProps> = ({
  scan,
  hoveredPerspective,
  projectedAnchors,
  onHoverPerspective,
  onSelectPerspective,
  onSelectFinding,
  onExportJson,
  onExportHtml,
}) => {
  const [dockExpanded, setDockExpanded] = useState(false);
  const [dockTab, setDockTab] = useState<DockTab>('analytics');
  const [hoveredMetric, setHoveredMetric] = useState<MetricHelpId>(null);
  const [pinnedMetric, setPinnedMetric] = useState<MetricHelpId>(null);

  const metricsContainerRef = useRef<HTMLElement>(null);
  const dockContainerRef = useRef<HTMLElement>(null);

  // Dynamically measured viewport & safe area bounds (replaces fragile hardcoded pixel offsets)
  const [safeBounds, setSafeBounds] = useState(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1440,
    height: typeof window !== 'undefined' ? window.innerHeight : 900,
    topSafe: 162,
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

  const fp = scan.coverage.fileProcessing;
  const ee = scan.coverage.engineExecution;
  const sc = scan.coverage.securityChecks;

  const isCoverageIncomplete =
    scan.status === 'partial' ||
    ee.unavailableEngines > 0 ||
    ee.partialEngines > 0 ||
    ee.failedEngines > 0 ||
    sc.notTestedChecks > 0;

  const checkCoveragePct =
    sc.applicableChecks > 0 ? Math.round((sc.executedChecks / sc.applicableChecks) * 100) : 0;

  const totalPerspectiveLinks = ALL_PERSPECTIVES.reduce(
    (sum, id) => sum + scan.perspectives[id].uniqueFindingCount,
    0,
  );

  const hoveredSummary = hoveredPerspective ? scan.perspectives[hoveredPerspective] : null;
  const hoveredDef = hoveredPerspective ? THREAT_PERSPECTIVES[hoveredPerspective] : null;
  const hoveredAnchor = hoveredPerspective
    ? projectedAnchors.find((a) => a.id === hoveredPerspective) || null
    : null;

  const contextualPanelBox =
    hoveredAnchor && hoveredAnchor.visible
      ? clampContextualPanelPosition(
          { x: hoveredAnchor.x, y: hoveredAnchor.y },
          { width: 288, height: 196 },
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
      title: 'Unique Global Findings',
      value: `${uniqueCount} unique finding(s)`,
      basis: `Deduplicated across all detection layers. These ${uniqueCount} unique findings map to ${totalPerspectiveLinks} threat-perspective associations across the 6 classifications.`,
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
      limitation: 'Review authentication middleware and edge WAF/proxy controls when triaging Needs Review items.',
    },
    coverage: {
      title: 'Honest Security Coverage & Engine Scope',
      value: `${ee.executedEngines}/${ee.totalEngines} engines · ${sc.executedChecks}/${sc.applicableChecks} checks (${checkCoveragePct}%)`,
      basis: `File Processing: ${fp.supportedFilesAnalyzed} supported analyzed of ${fp.totalFilesSeen} seen (${fp.skippedFiles} skipped${fp.unsupportedFiles > 0 ? `, ${fp.unsupportedFiles} unsupported` : ''}). Engines: ${ee.executedEngines} full, ${ee.partialEngines} partial, ${ee.unavailableEngines} unavailable${ee.failedEngines > 0 ? `, ${ee.failedEngines} failed` : ''}.`,
      breakdown: `Checks: ${sc.denominatorLabel} · ${sc.triggeredChecks} triggered · ${sc.passedChecks} passed · ${sc.notTestedChecks} not tested.`,
      limitation:
        'Unavailable external engines (Semgrep/Gitleaks CLI) and untested V1 categories are disclosed explicitly and never reported as 100% secure.',
    },
  };

  const renderPerspectiveChip = (id: ThreatPerspectiveId, compact = false) => {
    const def = THREAT_PERSPECTIVES[id];
    const summary = scan.perspectives[id];
    const isHovered = hoveredPerspective === id;
    const isPrimary = def.tier === 'primary';
    const hasCrit = summary.severityCounts.Critical > 0;
    const hasHigh = summary.severityCounts.High > 0;
    const accentColor =
      summary.uniqueFindingCount === 0
        ? '#69DDA5'
        : hasCrit
          ? '#EF7777'
          : hasHigh
            ? '#E6B96B'
            : '#83B8EC';

    return (
      <button
        key={id}
        type="button"
        onMouseEnter={() => onHoverPerspective(id)}
        onMouseLeave={() => onHoverPerspective(null)}
        onFocus={() => onHoverPerspective(id)}
        onBlur={() => onHoverPerspective(null)}
        onClick={() => onSelectPerspective(id)}
        aria-label={`Inspect ${def.name}: ${summary.uniqueFindingCount} findings`}
        className={`group w-full text-left rounded-lg border transition-all cursor-pointer ${
          compact ? 'px-3 py-2' : isPrimary ? 'px-3.5 py-2.5' : 'px-3 py-2'
        } ${
          isHovered
            ? 'sentinel-glass-card border-[#69DDA5]/60 -translate-y-0.5'
            : isPrimary
              ? 'sentinel-glass border-[#F4F7F6]/12 hover:border-[#F4F7F6]/28'
              : 'sentinel-glass-subtle border-[#F4F7F6]/10 hover:border-[#F4F7F6]/24'
        }`}
      >
        <div className="flex items-center justify-between gap-2.5">
          <span
            className={`font-display font-semibold text-[#F4F7F6] whitespace-nowrap truncate ${
              isPrimary ? 'text-xs sm:text-[13px]' : 'text-xs'
            }`}
          >
            {def.name}
          </span>
          <span
            className="font-mono text-xs font-semibold tabular-nums whitespace-nowrap shrink-0"
            style={{ color: accentColor }}
          >
            {summary.uniqueFindingCount}
          </span>
        </div>
        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10px] text-[#AAB6BC]">
          <span className="truncate tabular-nums">
            {summary.uniqueFindingCount === 0
              ? 'No findings'
              : `${summary.severityCounts.Critical}C · ${summary.severityCounts.High}H · ${summary.severityCounts.Medium}M`}
          </span>
          <span
            className="shrink-0"
            style={{ color: coverageStatusColor(summary.coverageStatus) }}
          >
            {summary.coverageStatus === 'Evaluated'
              ? 'V1 Full'
              : summary.coverageStatus === 'Partial (V1 Scope)'
                ? 'Partial'
                : 'Scope'}
          </span>
        </div>
      </button>
    );
  };

  return (
    <main className="relative z-10 flex min-h-[calc(100vh-4rem)] flex-col justify-between px-4 py-3.5 sm:px-6 lg:px-8 pointer-events-none">
      {/* ================================================================= */}
      {/* TOP CENTRE: Global Security Status & Glassmorphism Metric Strip   */}
      {/* ================================================================= */}
      <section
        ref={metricsContainerRef}
        aria-label="Global security summary"
        data-testid="global-metrics-bar"
        className="mx-auto w-full max-w-[780px] pointer-events-auto relative z-30"
      >
        <div className="sentinel-glass rounded-xl px-4 py-3 sm:px-5">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            {/* Truthful Global Status Statement + Project Scope */}
            <div className="min-w-0">
              {uniqueCount === 0 ? (
                <div className="flex items-center gap-2 text-[#69DDA5]">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <h1 className="font-display text-sm sm:text-base font-semibold tracking-[-0.01em]">
                    No findings detected within tested scope
                  </h1>
                </div>
              ) : (
                <div className="flex items-center gap-2">
                  <ShieldAlert
                    className={`h-4 w-4 shrink-0 ${criticalCount > 0 ? 'text-[#EF7777]' : 'text-[#E6B96B]'}`}
                    aria-hidden="true"
                  />
                  <h1 className="font-display text-sm sm:text-base font-semibold tracking-[-0.01em] text-[#F4F7F6] truncate">
                    {uniqueCount} unique {uniqueCount === 1 ? 'vulnerability' : 'vulnerabilities'} · {fp.supportedFilesAnalyzed} files analyzed
                  </h1>
                </div>
              )}
              <p className="mt-0.5 font-mono text-[11px] text-[#AAB6BC] truncate">
                {scan.project.projectName} · {scan.mode === 'fullstack' ? 'Full Stack' : scan.mode} ·{' '}
                {isCoverageIncomplete
                  ? `Partial V1 scope (${sc.executedChecks}/${sc.applicableChecks} checks)`
                  : 'Static analysis complete'}
              </p>
            </div>

            {/* Interactive Global Metrics (Hover Preview + Click Pin) */}
            <div className="grid grid-cols-4 gap-1.5 sm:gap-3 shrink-0">
              {(
                [
                  { id: 'total', label: 'Unique', val: String(uniqueCount), color: '#F4F7F6' },
                  {
                    id: 'critical',
                    label: 'Critical',
                    val: String(criticalCount),
                    color: criticalCount > 0 ? '#EF7777' : '#AAB6BC',
                  },
                  {
                    id: 'high',
                    label: 'High',
                    val: String(highCount),
                    color: highCount > 0 ? '#E6B96B' : '#AAB6BC',
                  },
                  {
                    id: 'coverage',
                    label: 'Engines',
                    val: `${ee.executedEngines}/${ee.totalEngines}`,
                    color: isCoverageIncomplete ? '#E6B96B' : '#69DDA5',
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
                        ? 'border-[#69DDA5]/55 bg-[#19242C]/95'
                        : isActive
                          ? 'border-[#F4F7F6]/22 bg-[#19242C]/80'
                          : 'border-transparent hover:border-[#F4F7F6]/16 hover:bg-[#19242C]/70'
                    }`}
                  >
                    <div className="flex items-center gap-1 text-[10px] font-mono uppercase tracking-[0.04em] text-[#AAB6BC]">
                      <span>{m.label}</span>
                      <Info className="h-2.5 w-2.5 opacity-65" aria-hidden="true" />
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

        {/* Floating Glassmorphism Metric Explanation Card (positioned cleanly in central corridor) */}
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
                <span className="font-display text-sm font-semibold text-[#F4F7F6]">
                  {metricExplanations[activeMetricHelp].title}
                </span>
                {pinnedMetric === activeMetricHelp && (
                  <span className="font-mono text-[10px] text-[#83B8EC]">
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
                        ? '#E6B96B'
                        : '#69DDA5',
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
                    className="rounded p-0.5 text-[#AAB6BC] hover:bg-[#19242C] hover:text-[#F4F7F6] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
            <p className="leading-relaxed text-[#AAB6BC]">{metricExplanations[activeMetricHelp].basis}</p>
            <p className="font-mono text-[11px] text-[#F4F7F6]/90">
              {metricExplanations[activeMetricHelp].breakdown}
            </p>
            <p className="text-[11px] text-[#E6B96B]/90 pt-0.5 border-t border-[#F4F7F6]/[0.07]">
              Scope note: {metricExplanations[activeMetricHelp].limitation}
            </p>
          </div>
        )}
      </section>

      {/* ================================================================= */}
      {/* LEFT & RIGHT SPATIAL 3D REGIONS (Desktop) + TOUCH GRID (Mobile)   */}
      {/* ================================================================= */}
      <div className="relative my-2 flex-1 min-h-[280px] lg:min-h-[380px]">
        {/* Desktop: Dynamic spatial anchors aligned cleanly to the 6 live 3D threat sculptures */}
        <div className="hidden lg:block absolute inset-0 pointer-events-none">
          {projectedAnchors.map((anchor) => {
            if (!anchor.visible) return null;
            const isPrimary = THREAT_PERSPECTIVES[anchor.id].tier === 'primary';
            const chipWidth = isPrimary ? 210 : 192;
            const halfW = chipWidth / 2 + 14;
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
                className="fixed z-20 pointer-events-auto"
              >
                {renderPerspectiveChip(anchor.id)}
              </div>
            );
          })}

          {/* Spatial Contextual Hover Panel — dynamically positioned near active 3D threat environment */}
          {hoveredDef && hoveredSummary && contextualPanelBox && !activeMetricHelp && (
            <aside
              aria-live="polite"
              data-testid="threat-contextual-panel"
              style={{
                left: `${contextualPanelBox.left}px`,
                top: `${contextualPanelBox.top}px`,
              }}
              className="fixed z-30 w-72 sentinel-glass-card animate-sentinel-panel rounded-xl p-4 space-y-2.5 pointer-events-none"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-display text-sm font-semibold text-[#F4F7F6]">
                  {hoveredDef.name}
                </span>
                <span
                  className="font-mono text-[10px]"
                  style={{ color: coverageStatusColor(hoveredSummary.coverageStatus) }}
                >
                  {hoveredSummary.coverageStatus}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-[#AAB6BC]">{hoveredDef.summary}</p>
              <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[11px] tabular-nums">
                <div className="rounded bg-[#0B1015]/85 px-2 py-1">
                  <span className="text-[#EF7777]">CRIT</span> {hoveredSummary.severityCounts.Critical}
                </div>
                <div className="rounded bg-[#0B1015]/85 px-2 py-1">
                  <span className="text-[#E6B96B]">HIGH</span> {hoveredSummary.severityCounts.High}
                </div>
                <div className="rounded bg-[#0B1015]/85 px-2 py-1">
                  <span className="text-[#83B8EC]">OTHER</span>{' '}
                  {hoveredSummary.severityCounts.Medium +
                    hoveredSummary.severityCounts.Low +
                    hoveredSummary.severityCounts.Informational}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-[#F4F7F6]/[0.08] pt-2 text-[11px]">
                <span className="text-[#AAB6BC]/90 truncate">{hoveredSummary.coverageDetail}</span>
              </div>
            </aside>
          )}
        </div>

        {/* Tablet & Mobile Touch-Friendly Threat Perspective Selector */}
        <section
          aria-label="Threat perspectives"
          className="lg:hidden pointer-events-auto rounded-xl border border-[#F4F7F6]/[0.08] bg-[#0B1015]/88 p-3.5 space-y-3.5 my-2"
        >
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-[0.06em] text-[#AAB6BC]">
              Primary Threat Perspectives
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {PRIMARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id))}
            </div>
          </div>
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-[0.06em] text-[#AAB6BC]">
              Secondary Perspectives (V1 Scope)
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {SECONDARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id, true))}
            </div>
          </div>
        </section>
      </div>

      {/* ================================================================= */}
      {/* BOTTOM CENTRE: Collapsible Analytical Information Dock            */}
      {/* ================================================================= */}
      <section
        ref={dockContainerRef}
        aria-label="Global security analytics"
        data-testid="analytics-dock"
        className="mx-auto w-full max-w-[860px] pointer-events-auto relative z-30"
      >
        <div className="flex justify-center mb-1">
          <button
            type="button"
            onClick={() => setDockExpanded((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-t-lg border border-b-0 border-[#F4F7F6]/14 bg-[#111920]/96 px-3.5 py-1 font-mono text-[11px] text-[#AAB6BC] hover:text-[#F4F7F6] cursor-pointer"
          >
            {dockExpanded ? (
              <>
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Collapse Analytics</span>
              </>
            ) : (
              <>
                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Expand Global Analytics</span>
              </>
            )}
          </button>
        </div>

        <div className="sentinel-glass rounded-xl overflow-hidden">
          {/* Dock Navigation Header + Compact Severity & Scan Timing Strip */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#F4F7F6]/[0.07] px-4 py-2">
            <div role="tablist" aria-label="Analytics views" className="flex items-center gap-1 overflow-x-auto">
              {(
                [
                  { id: 'analytics', label: 'Severity & Priority' },
                  { id: 'engines', label: `Coverage & Engines (${ee.executedEngines}/${ee.totalEngines})` },
                  { id: 'project', label: 'Application Intel' },
                  ...(scan.mode !== 'backend'
                    ? [{ id: 'quality' as const, label: `Code Quality (${scan.codeQualitySignals.length})` }]
                    : []),
                ] as { id: DockTab; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={dockTab === tab.id}
                  onClick={() => {
                    setDockTab(tab.id);
                    setDockExpanded(true);
                  }}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    dockTab === tab.id && dockExpanded
                      ? 'bg-[#19242C] text-[#F4F7F6]'
                      : 'text-[#AAB6BC] hover:text-[#F4F7F6]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="hidden md:flex items-center gap-3 font-mono text-[11px] tabular-nums">
              <span className="text-[#EF7777]">C:{scan.severityTotals.Critical}</span>
              <span className="text-[#E6B96B]">H:{scan.severityTotals.High}</span>
              <span className="text-[#83B8EC]">M:{scan.severityTotals.Medium}</span>
              <span className="text-[#AAB6BC]">L:{scan.severityTotals.Low}</span>
              <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
              <span className="text-[#AAB6BC]">{checkCoveragePct}% checks</span>
              <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
              <span className="text-[#AAB6BC]">{scan.durationMs}ms</span>
            </div>
          </div>

          {/* Expandable Dock Body */}
          {dockExpanded && (
            <div className="p-4 max-h-[220px] overflow-y-auto">
              {dockTab === 'analytics' && (
                <div className="grid grid-cols-1 gap-5 md:grid-cols-12">
                  {/* Severity Distribution Chart */}
                  <div className="md:col-span-5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h2 className="text-xs font-semibold text-[#F4F7F6]">
                        Severity Distribution (Unique Findings)
                      </h2>
                      <span className="font-mono text-[11px] text-[#AAB6BC] tabular-nums">
                        n = {uniqueCount}
                      </span>
                    </div>
                    <div className="space-y-2">
                      {SEVERITY_ORDER.map((sev) => {
                        const count = scan.severityTotals[sev];
                        const pct = uniqueCount > 0 ? Math.round((count / uniqueCount) * 100) : 0;
                        const meta = SEVERITY_META[sev];
                        return (
                          <div key={sev} className="space-y-1">
                            <div className="flex items-center justify-between text-xs">
                              <span className="flex items-center gap-2 text-[#F4F7F6]">
                                <span
                                  className="font-mono text-[10px] font-semibold"
                                  style={{ color: meta.color }}
                                >
                                  {meta.marker}
                                </span>
                                <span>{sev}</span>
                              </span>
                              <span className="font-mono text-xs text-[#AAB6BC] tabular-nums">
                                {count} ({pct}%)
                              </span>
                            </div>
                            <div className="h-1.5 w-full rounded-full bg-[#0B1015] overflow-hidden">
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

                  {/* Top High-Priority Findings Quick Access */}
                  <div className="md:col-span-7 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <h2 className="text-xs font-semibold text-[#F4F7F6]">
                        Priority Findings Registry
                      </h2>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={onExportJson}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-[#AAB6BC] hover:text-[#F4F7F6] cursor-pointer"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" /> JSON
                        </button>
                        <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                        <button
                          type="button"
                          onClick={onExportHtml}
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-[#69DDA5] hover:underline cursor-pointer"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" /> HTML Report
                        </button>
                      </div>
                    </div>

                    {scan.findings.length === 0 ? (
                      <div className="rounded-lg border border-[#69DDA5]/25 bg-[#69DDA5]/8 p-4 text-xs text-[#AAB6BC]">
                        <p className="font-medium text-[#69DDA5]">
                          No findings detected within the tested scope.
                        </p>
                        <p className="mt-1">
                          Static checks passed for analyzed files in {scan.mode} mode. Review Coverage &amp; Engines for areas outside static scan scope.
                        </p>
                      </div>
                    ) : (
                      <div className="divide-y divide-[#F4F7F6]/[0.07] rounded-lg border border-[#F4F7F6]/[0.08] bg-[#0B1015]/65 overflow-hidden">
                        {scan.findings.slice(0, 5).map((finding) => {
                          const sevMeta = SEVERITY_META[finding.severity];
                          return (
                            <button
                              key={finding.id}
                              type="button"
                              onClick={() =>
                                onSelectFinding(finding, finding.perspectives[0]?.perspective)
                              }
                              className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left transition-colors hover:bg-[#19242C]/80 cursor-pointer"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span
                                    className="font-mono text-[10px] font-semibold shrink-0"
                                    style={{ color: sevMeta.color }}
                                  >
                                    {sevMeta.marker}
                                  </span>
                                  <span className="truncate text-xs font-medium text-[#F4F7F6]">
                                    {finding.title}
                                  </span>
                                </div>
                                <p className="mt-0.5 font-mono text-[11px] text-[#AAB6BC] truncate">
                                  {finding.id} · {finding.primaryFile}:{finding.primaryLine} · {finding.verificationStatus}
                                </p>
                              </div>
                              <ArrowUpRight className="h-3.5 w-3.5 text-[#AAB6BC] shrink-0" aria-hidden="true" />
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
                    <div className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/70 p-2.5 space-y-1">
                      <p className="font-mono text-[10px] text-[#AAB6BC] uppercase">File Processing</p>
                      <p className="font-display text-sm font-semibold text-[#F4F7F6] tabular-nums">
                        {fp.supportedFilesAnalyzed} / {fp.totalFilesSeen} analyzed
                      </p>
                      <p className="font-mono text-[11px] text-[#AAB6BC] tabular-nums">
                        {fp.skippedFiles} skipped · {fp.unsupportedFiles} unsupported
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/70 p-2.5 space-y-1">
                      <p className="font-mono text-[10px] text-[#AAB6BC] uppercase">Engine Execution</p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: isCoverageIncomplete ? '#E6B96B' : '#69DDA5' }}
                      >
                        {ee.executedEngines} / {ee.totalEngines} full
                      </p>
                      <p className="font-mono text-[11px] text-[#AAB6BC] tabular-nums">
                        {ee.partialEngines} partial · {ee.unavailableEngines} unavailable · {ee.failedEngines} failed
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/70 p-2.5 space-y-1">
                      <p className="font-mono text-[10px] text-[#AAB6BC] uppercase">Security Checks</p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: sc.notTestedChecks > 0 ? '#E6B96B' : '#69DDA5' }}
                      >
                        {sc.executedChecks} / {sc.applicableChecks} ({checkCoveragePct}%)
                      </p>
                      <p className="font-mono text-[11px] text-[#AAB6BC] tabular-nums">
                        {sc.triggeredChecks} triggered · {sc.passedChecks} passed · {sc.notTestedChecks} not tested
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/70 p-2.5 space-y-1">
                      <p className="font-mono text-[10px] text-[#AAB6BC] uppercase">Threat Classifications</p>
                      <div className="space-y-0.5 font-mono text-[10px]">
                        {scan.coverage.classificationCoverage.map((cls) => (
                          <div key={cls.perspectiveId} className="flex items-center justify-between gap-2">
                            <span className="text-[#F4F7F6] truncate">
                              {THREAT_PERSPECTIVES[cls.perspectiveId].shortName}
                            </span>
                            <span
                              className="shrink-0"
                              style={{ color: coverageStatusColor(cls.status) }}
                            >
                              {cls.implementedCategories}/{cls.totalCategories}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
                    <div className="md:col-span-7 space-y-2">
                      <h2 className="text-xs font-semibold text-[#F4F7F6]">Detection Engines Execution Log</h2>
                      <div className="divide-y divide-[#F4F7F6]/[0.07] rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/65">
                        {scan.engines.map((eng) => {
                          const statusColor =
                            eng.status === 'executed'
                              ? '#69DDA5'
                              : eng.status === 'partial'
                                ? '#E6B96B'
                                : eng.status === 'failed'
                                  ? '#EF7777'
                                  : '#AAB6BC';
                          return (
                            <div key={eng.id} className="px-3 py-2 text-xs">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-[#F4F7F6]">{eng.name}</span>
                                <span
                                  className="font-mono text-[11px] uppercase"
                                  style={{ color: statusColor }}
                                >
                                  {eng.status}
                                </span>
                              </div>
                              <p className="mt-0.5 font-mono text-[11px] text-[#AAB6BC] tabular-nums">
                                {eng.layer} · {eng.filesAnalyzed} files · {eng.findingsProduced} raw hits · {eng.durationMs}ms
                              </p>
                              <p className="mt-0.5 text-[11px] text-[#AAB6BC]/90">{eng.notes}</p>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                    <div className="md:col-span-5 space-y-2">
                      <h2 className="text-xs font-semibold text-[#F4F7F6]">Honest Coverage Limitations</h2>
                      <ul className="space-y-1.5 text-xs text-[#AAB6BC] list-disc pl-4">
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
                    <div className="flex items-center gap-1.5 text-[#F4F7F6] font-semibold">
                      <Cpu className="h-3.5 w-3.5 text-[#69DDA5]" aria-hidden="true" />
                      <span>Stack &amp; Languages</span>
                    </div>
                    <p className="text-[#AAB6BC]">
                      Frameworks:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.frameworks.length > 0
                          ? scan.project.frameworks.map((f) => f.name).join(', ')
                          : 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#AAB6BC]">
                      Languages:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.languages
                          .map((l) => `${l.name} (${l.fileCount})`)
                          .join(', ') || 'None'}
                      </span>
                    </p>
                    <p className="text-[#AAB6BC]">
                      Auth Indicators:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.authMechanisms.join(', ') || 'None detected'}
                      </span>
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#F4F7F6] font-semibold">
                      <Database className="h-3.5 w-3.5 text-[#83B8EC]" aria-hidden="true" />
                      <span>Data &amp; Dependencies</span>
                    </div>
                    <p className="text-[#AAB6BC]">
                      Databases:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.databases.map((d) => d.name).join(', ') || 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#AAB6BC] tabular-nums">
                      Dependencies:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.dependencyCount} runtime / {scan.project.devDependencyCount} dev
                      </span>
                    </p>
                    <p className="text-[#AAB6BC]">
                      Lockfiles:{' '}
                      <span className="text-[#F4F7F6]">
                        {scan.project.lockfiles.length > 0 ? scan.project.lockfiles.join(', ') : 'Missing'}
                      </span>
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#F4F7F6] font-semibold">
                      <Layers className="h-3.5 w-3.5 text-[#E6B96B]" aria-hidden="true" />
                      <span>Discovered Surface</span>
                    </div>
                    <p className="text-[#AAB6BC] tabular-nums">
                      API Routes Mapped: <span className="text-[#F4F7F6]">{scan.project.routes.length}</span>
                    </p>
                    <p className="text-[#AAB6BC] tabular-nums">
                      File Operations: <span className="text-[#F4F7F6]">{scan.project.fileOperationCount}</span>
                    </p>
                    {scan.project.unsupportedEcosystemWarnings.length > 0 && (
                      <div className="rounded border border-[#E6B96B]/30 bg-[#E6B96B]/10 p-2 text-[11px] text-[#E6B96B]">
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
                    <h2 className="text-xs font-semibold text-[#F4F7F6]">
                      Code Quality &amp; Maintainability Signals (Excluded from Security Findings)
                    </h2>
                    <span className="font-mono text-[11px] text-[#AAB6BC]">
                      Heuristic maintainability observations · Does not claim AI authorship detection
                    </span>
                  </div>
                  {scan.codeQualitySignals.length === 0 ? (
                    <p className="text-xs text-[#AAB6BC]">
                      No maintainability or generic boilerplate signals were flagged in analyzed frontend files.
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                      {scan.codeQualitySignals.map((sig) => (
                        <div
                          key={sig.id}
                          className="rounded-lg border border-[#F4F7F6]/[0.07] bg-[#0B1015]/65 p-3 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-[#F4F7F6]">{sig.title}</span>
                            <span className="font-mono text-[10px] text-[#83B8EC]">{sig.category}</span>
                          </div>
                          <p className="font-mono text-[11px] text-[#AAB6BC]">
                            {sig.file}:{sig.line}
                          </p>
                          <p className="text-[#AAB6BC]">{sig.explanation}</p>
                          <p className="text-[#69DDA5]/90">Suggestion: {sig.recommendation}</p>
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
