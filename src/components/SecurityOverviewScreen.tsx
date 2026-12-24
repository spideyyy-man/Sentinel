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
  summarizeZeroFindingScope,
} from '../utils/coverageTerminology';
import { evaluateReleaseGate } from '../utils/releaseGate';
import { VerificationBadge } from './VerificationBadge';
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
  const panelRef = useRef<HTMLDivElement>(null);
  const [panelSize, setPanelSize] = useState({ width: 0, height: 0 });

  useEffect(() => {
    const panel = panelRef.current;
    if (!panel) return;
    const ro = new ResizeObserver(() => setPanelSize({ width: panel.clientWidth, height: panel.clientHeight }));
    ro.observe(panel);
    return () => ro.disconnect();
  }, []);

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
    sc.notTestedChecks > 0 ||
    sc.unsupportedChecks > 0;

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
          { width: panelSize.width, height: panelSize.height },
          { top: 12, bottom: 12, horizontal: 12 },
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
          : '#8792AB'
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
            ? 'sentinel-glass-card border-[#9DB0FF]/65 -translate-y-0.5'
            : isPrimary
              ? 'sentinel-glass border-[#2C3650] hover:border-[#46537A]'
              : 'sentinel-glass-subtle border-[#2C3650]/80 hover:border-[#46537A]'
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <span
            className={`font-display font-semibold text-[#EEF1F8] whitespace-nowrap ${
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
                  : 'text-[#8792AB] group-hover:text-[#EEF1F8]'
              }`}
              aria-hidden="true"
            />
          </div>
        </div>
        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-[#B4BDD0]">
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

  const gate = evaluateReleaseGate(scan);
  const incomplete = gate.incomplete || isCoverageIncomplete;
  const gateColor = gate.status === 'blocked' ? '#F07178' : gate.status === 'review-required' ? '#E5C36D' : '#EEF1F8';
  const GateIcon = gate.status === 'blocked' ? ShieldAlert : gate.status === 'review-required' ? AlertTriangle : Info;

  const evidenceRank = (f: Finding) =>
    f.verificationStatus === 'Confirmed' ? 0 : f.verificationStatus === 'Strong Evidence' ? 1 : 2;
  const topRisks = [...scan.findings]
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || evidenceRank(a) - evidenceRank(b))
    .slice(0, 5);

  const gaps: string[] = [
    ...(scan.status !== 'completed' ? [`Scan finished with status "${scan.status}".`] : []),
    ...scan.engines
      .filter((e) => e.status !== 'executed')
      .map((e) => `${e.name}: ${getEngineStatusPresentation(e.status).label}`),
    ...(sc.notTestedChecks > 0 ? [`${sc.notTestedChecks} security checks not tested`] : []),
    ...(sc.unsupportedChecks > 0 ? [`${sc.unsupportedChecks} security checks unsupported`] : []),
    ...(fp.skippedFiles > 0 ? [`${fp.skippedFiles} files skipped`] : []),
    ...(fp.unsupportedFiles > 0 ? [`${fp.unsupportedFiles} unsupported files`] : []),
  ];

  return (
    <main id="sentinel-main" className="relative z-10 mx-auto w-full max-w-[1280px] space-y-4 px-4 py-5 sm:px-6 lg:px-8">
      {/* One verdict: release gate, verification state and coverage together */}
      <section
        ref={metricsContainerRef}
        aria-label="Global security summary"
        data-testid="global-metrics-bar"
        className="relative z-30"
      >
        <div className="sentinel-panel rounded-2xl border-l-4 p-5 sm:p-6" style={{ borderLeftColor: gateColor }}>
          <div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
            <div className="min-w-0 space-y-2">
              <h1 className="sn-display flex items-start gap-3 text-2xl sm:text-4xl" style={{ color: gateColor }}>
                <GateIcon className="mt-1 h-6 w-6 shrink-0 sm:h-8 sm:w-8" aria-hidden="true" />
                <span>Release review: {gate.status === 'blocked' ? 'Blocked' : gate.status === 'review-required' ? 'Review required' : 'No gate blockers detected'}</span>
              </h1>
              <p className="text-sm text-[#EEF1F8]">
                {gate.blockers} high/critical evidence-backed findings · {gate.unresolved} require review
                {gate.incomplete ? ' · incomplete coverage' : ''}
              </p>
              <p className="text-sm text-[#B4BDD0]">
                {uniqueCount === 0
                  ? '0 unique findings detected within tested V1 scope'
                  : `${uniqueCount} unique ${uniqueCount === 1 ? 'finding' : 'findings'} · ${fp.supportedFilesAnalyzed} files analyzed`}{' '}
                <span data-testid="perspective-mappings-badge" title={countConsistency.relationshipSummary} className="text-[#8792AB]">
                  ({totalPerspectiveLinks} perspective mappings across 6 lenses)
                </span>
              </p>
              <p className="break-words font-mono text-[11px] text-[#C9D1E2]">
                {scan.project.projectName} · {scan.mode === 'fullstack' ? 'Full Stack' : scan.mode} ·{' '}
                {langSelection && langSelection.detectedLanguages.length > 0
                  ? langSelection.detectedLanguages.map((l) => compactDetectedLanguageLabel(l.label)).join(' + ')
                  : formatLanguageModeLabel(langSelection?.selectedMode ?? scan.languageMode)}{' '}
                ·{' '}
                <span style={{ color: incomplete ? '#E5C36D' : '#75DDB1' }}>
                  {incomplete
                    ? `Partial coverage (${sc.executedChecks}/${sc.applicableChecks} checks)`
                    : 'Full coverage within V1 supported rules'}
                </span>
              </p>
              <VerificationBadge scan={scan} />
              <p className="text-xs text-[#8792AB]">Static checks only; not a security guarantee.</p>
            </div>

            {/* Interactive Global Metrics (Hover Preview + Click Pin) */}
            <div className="grid grid-cols-4 gap-1.5 sm:gap-2 shrink-0 lg:border-l lg:border-[#2C3650] lg:pl-4">
              {(
                [
                  { id: 'total', label: 'Unique', val: String(uniqueCount), color: '#EEF1F8' },
                  {
                    id: 'critical',
                    label: 'Critical',
                    val: String(criticalCount),
                    color: criticalCount > 0 ? '#F07178' : '#8792AB',
                  },
                  {
                    id: 'high',
                    label: 'High',
                    val: String(highCount),
                    color: highCount > 0 ? '#E99A68' : '#8792AB',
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
                        ? 'border-[#9DB0FF]/65 bg-[#1A2133]'
                        : isActive
                          ? 'border-[#46537A] bg-[#1A2133]'
                          : 'border-transparent hover:border-[#2C3650] hover:bg-[#1A2133]/80'
                    }`}
                  >
                    <div className="flex items-center gap-1 text-[11px] font-mono uppercase tracking-wide text-[#8792AB]">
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
                <span className="font-display text-sm font-semibold text-[#EEF1F8]">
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
                    className="rounded p-0.5 text-[#B4BDD0] hover:bg-[#252E44] hover:text-[#EEF1F8] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
            <p className="leading-relaxed text-[#B4BDD0]">
              {metricExplanations[activeMetricHelp].basis}
            </p>
            <p className="font-mono text-[11px] text-[#EEF1F8]">
              {metricExplanations[activeMetricHelp].breakdown}
            </p>
            <p className="text-[11px] text-[#E5C36D] pt-1 border-t border-[#2C3650]">
              Scope note: {metricExplanations[activeMetricHelp].limitation}
            </p>
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section aria-label="Severity distribution" className="sentinel-panel space-y-3 rounded-2xl p-5 lg:col-span-4">
          <h2 className="sn-title">Severity</h2>
          <div className="space-y-3">
            {SEVERITY_ORDER.map((sev) => {
              const count = scan.severityTotals[sev];
              const pct = uniqueCount > 0 ? Math.round((count / uniqueCount) * 100) : 0;
              const meta = SEVERITY_META[sev];
              return (
                <div key={sev} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-[#EEF1F8]">
                      <span className="font-mono text-[11px] font-semibold" style={{ color: meta.color }}>{meta.marker}</span>
                      {sev}
                    </span>
                    <span className="tabular-nums text-[#B4BDD0]">{count} ({pct}%)</span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-[#0B0E17]">
                    <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: meta.color }} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section aria-label="Top risks to fix first" className="sentinel-panel min-w-0 space-y-3 rounded-2xl p-5 lg:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="sn-title">Fix these first</h2>
            <button type="button" onClick={onOpenFindingsRegistry} className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#9DB0FF] hover:underline cursor-pointer">
              <ListFilter className="h-3.5 w-3.5" aria-hidden="true" />
              All findings ({uniqueCount})
            </button>
          </div>
          {uniqueCount === 0 && zeroScopeDisclosure ? (
                      <div
                        data-testid="overview-zero-finding-disclosure"
                        className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-4 text-xs space-y-2.5"
                      >
                        <p className="font-semibold text-[#EEF1F8]">
                          0 findings detected within tested V1 static rules
                        </p>
                        <p className="text-[#C9D1E2] leading-relaxed">
                          <strong className="text-[#EEF1F8]">Scanned:</strong>{' '}
                          {zeroScopeDisclosure.filesScannedSummary} ({scan.mode} mode).
                        </p>
                        <p className="text-[#C9D1E2] leading-relaxed">
                          <strong className="text-[#EEF1F8]">Engines ran:</strong>{' '}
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
                        <p className="text-[11px] text-[#8792AB] border-t border-[#252E44] pt-2 leading-relaxed">
                          {zeroScopeDisclosure.outOfScopeReminder}
                        </p>
                      </div>
                              ) : (
            <ol className="divide-y divide-[#252E44] overflow-hidden rounded-xl border border-[#2C3650] bg-[#0B0E17]">
              {topRisks.map((finding) => {
                const meta = SEVERITY_META[finding.severity];
                return (
                  <li key={finding.id}>
                    <button
                      type="button"
                      onClick={() => onSelectFinding(finding, finding.perspectives[0]?.perspective)}
                      className="flex w-full items-center gap-3 border-l-[3px] px-3 py-2.5 text-left hover:bg-[#1A2133] cursor-pointer"
                      style={{ borderLeftColor: meta.color }}
                    >
                      <span className="w-16 shrink-0 text-xs font-semibold" style={{ color: meta.color }}>{finding.severity}</span>
                      <span className="min-w-0 flex-1">
                        <span className="block sm:truncate text-sm font-medium text-[#EEF1F8] break-words">{finding.title}</span>
                        <span className="block truncate font-mono text-[11px] text-[#8792AB]">
                          {finding.primaryFile}:{finding.primaryLine} · {finding.verificationStatus}
                        </span>
                      </span>
                      <ArrowUpRight className="h-4 w-4 shrink-0 text-[#8792AB]" aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ol>
          )}
        </section>
      </div>

      <section aria-label="Coverage gaps" className="sentinel-panel space-y-2 rounded-2xl p-5">
        <h2 className="sn-title">Coverage gaps</h2>
        {gaps.length === 0 ? (
          <p className="text-sm text-[#B4BDD0]">
            {incomplete ? 'Coverage is incomplete. Open scan details for the engine log.' : "No gaps in this scan's coverage record. Untested V1 categories still apply."}
          </p>
        ) : (
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {gaps.map((gap) => (
              <li key={gap} className="flex items-start gap-2 rounded-lg border border-[#E5C36D]/30 bg-[#E5C36D]/5 px-3 py-2 text-xs text-[#EEF1F8]">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#E5C36D]" aria-hidden="true" />
                <span className="min-w-0 break-words">{gap}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Contained 3D threat view: the shared canvas is positioned over data-scene-frame */}
      <section aria-label="3D threat view" className="space-y-2">
        <h2 className="sn-title">Threat perspectives</h2>
        <div ref={panelRef} data-scene-frame className="relative h-[300px] rounded-2xl border border-[#2C3650] lg:h-[580px]">
        <div className="hidden lg:block absolute inset-0 pointer-events-none">
          {projectedAnchors.map((anchor) => {
            if (!anchor.visible) return null;
            const isPrimary = THREAT_PERSPECTIVES[anchor.id].tier === 'primary';
            const chipWidth = isPrimary ? 236 : 226;
            const halfW = chipWidth / 2 + 12;
            const left = Math.max(halfW, Math.min(panelSize.width - halfW, anchor.x));
            const top = Math.max(8, Math.min(panelSize.height - 64, anchor.y - 10));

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
                className={`absolute z-20 transition-opacity duration-200 ${
                  'pointer-events-auto'
                }`}
              >
                {renderPerspectiveChip(anchor.id)}
              </div>
            );
          })}

          {hoveredDef && hoveredSummary && hoveredCoveragePresentation && contextualPanelBox && !activeMetricHelp && (
            <aside
              aria-live="polite"
              data-testid="threat-contextual-panel"
              style={{
                left: `${contextualPanelBox.left}px`,
                top: `${contextualPanelBox.top}px`,
              }}
              className="absolute z-30 w-[312px] sentinel-glass-card animate-sentinel-panel rounded-xl p-4 space-y-2.5 pointer-events-none"
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display text-sm font-semibold text-[#EEF1F8]">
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
              <p className="text-xs leading-relaxed text-[#C9D1E2]">{hoveredDef.summary}</p>
              <div className="grid grid-cols-3 gap-1.5 pt-1 font-mono text-[11px] tabular-nums">
                <div className="rounded bg-[#0B0E17] border border-[#2C3650] px-2 py-1">
                  <span className="text-[#F07178]">CRIT</span>{' '}
                  {hoveredSummary.severityCounts.Critical}
                </div>
                <div className="rounded bg-[#0B0E17] border border-[#2C3650] px-2 py-1">
                  <span className="text-[#E99A68]">HIGH</span>{' '}
                  {hoveredSummary.severityCounts.High}
                </div>
                <div className="rounded bg-[#0B0E17] border border-[#2C3650] px-2 py-1">
                  <span className="text-[#83B8E5]">OTHER</span>{' '}
                  {hoveredSummary.severityCounts.Medium +
                    hoveredSummary.severityCounts.Low +
                    hoveredSummary.severityCounts.Informational}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-[#2C3650] pt-2 text-[11px]">
                <span className="text-[#B4BDD0] line-clamp-2">{hoveredSummary.coverageDetail}</span>
              </div>
            </aside>
          )}
        </div>

        </div>
        {/* Tablet & Mobile Touch-Friendly Threat Perspective Selector */}
        <section
          aria-label="Threat perspectives"
          className="lg:hidden sentinel-panel rounded-xl p-3.5 space-y-3.5"
        >
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Primary Threat Perspectives
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {PRIMARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id))}
            </div>
          </div>
          <div className="space-y-2">
            <h2 className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Secondary Perspectives (V1 Scope)
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {SECONDARY_PERSPECTIVES.map((id) => renderPerspectiveChip(id, true))}
            </div>
          </div>
        </section>
      </section>

      {/* BOTTOM CENTRE: Collapsible Analytical Information Dock */}
      <section
        ref={dockContainerRef}
        aria-label="Global security analytics"
        data-testid="analytics-dock"
        className="w-full"
      >
        <div className="flex">
          <button
            type="button"
            aria-expanded={dockExpanded}
            data-testid="analytics-dock-toggle"
            onClick={() => setDockExpanded((v) => !v)}
            className="inline-flex items-center gap-2 rounded-t-lg border border-b-0 border-[#2C3650] bg-[#121726] px-4 py-1.5 font-mono text-[11px] text-[#C9D1E2] transition-colors hover:bg-[#1A2133] hover:text-[#EEF1F8] cursor-pointer"
          >
            {dockExpanded ? (
              <>
                <ChevronDown className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                <span>Collapse scan details</span>
              </>
            ) : (
              <>
                <ChevronUp className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                <span>Expand scan details: categories, coverage, project and quality</span>
              </>
            )}
          </button>
        </div>

        <div className="sentinel-glass rounded-xl overflow-hidden">
          {/* Dock Navigation Header */}
          <div className="flex flex-wrap lg:flex-nowrap items-center justify-between gap-2 border-b border-[#2C3650] px-3 py-1.5">
            <div
              role="tablist"
              aria-label="Analytics views"
              className="flex items-center gap-1 overflow-x-auto rounded-lg bg-[#0B0E17] p-1 border border-[#2C3650]"
            >
              {(
                [
                  { id: 'analytics', label: 'Categories & export' },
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
                      ? 'bg-[#252E44] text-[#EEF1F8] border border-[#2C3650]'
                      : 'text-[#C9D1E2] hover:bg-[#1A2133] hover:text-[#EEF1F8] border border-transparent'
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
                <span aria-hidden="true" className="text-[#2C3650]">·</span>
                <span className="text-[#B4BDD0]">{checkCoveragePct}% checks</span>
                <span aria-hidden="true" className="text-[#2C3650]">·</span>
                <span className="text-[#8792AB]">{scan.durationMs}ms</span>
              </div>
              <button
                type="button"
                onClick={onOpenFindingsRegistry}
                className="inline-flex items-center gap-1 rounded-md border border-[#9DB0FF]/45 bg-[#1E2750] px-2.5 py-1 text-[11px] font-medium text-[#9DB0FF] hover:bg-[#2A3670] hover:text-[#BCC9FF] whitespace-nowrap cursor-pointer"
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
              className="p-4 bg-[#121726]/95"
            >
              {dockTab === 'analytics' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-3 text-xs">
                    <button type="button" onClick={onExportJson} className="inline-flex items-center gap-1 text-[#B4BDD0] hover:text-[#EEF1F8] cursor-pointer">
                      <Download className="h-3 w-3" aria-hidden="true" /> JSON
                    </button>
                    <button type="button" onClick={onExportHtml} className="inline-flex items-center gap-1 text-[#B4BDD0] hover:text-[#EEF1F8] cursor-pointer">
                      <Download className="h-3 w-3" aria-hidden="true" /> HTML
                    </button>
                  </div>
                    {categoryDistribution.length > 0 && (
                      <div className="space-y-2 border-t border-[#2C3650] pt-3">
                        <h3 className="text-xs font-semibold text-[#EEF1F8]">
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
                                  <span className="text-[#B4BDD0] truncate">{item.category}</span>
                                  <span className="font-mono text-[11px] text-[#EEF1F8] tabular-nums shrink-0">
                                    {item.count}
                                  </span>
                                </div>
                                <div className="h-1 w-full rounded-full bg-[#0B0E17] overflow-hidden">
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
              )}

              {dockTab === 'engines' && (
                <div className="space-y-4">
                  {/* 4-Dimension Honest Coverage Breakdown */}
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                    <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#8792AB] uppercase">
                        File Processing
                      </p>
                      <p className="font-display text-sm font-semibold text-[#EEF1F8] tabular-nums">
                        {fp.supportedFilesAnalyzed} / {fp.totalFilesSeen} analyzed
                      </p>
                      <p className="font-mono text-[11px] text-[#B4BDD0] tabular-nums">
                        {fp.skippedFiles} skipped · {fp.unsupportedFiles} unsupported
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#8792AB] uppercase">
                        Engine Execution
                      </p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: isCoverageIncomplete ? '#E5C36D' : '#75DDB1' }}
                      >
                        {ee.executedEngines} / {ee.totalEngines} full
                      </p>
                      <p className="font-mono text-[11px] text-[#B4BDD0] tabular-nums">
                        {ee.partialEngines} partial · {ee.unavailableEngines} unavailable ·{' '}
                        {ee.failedEngines} failed
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#8792AB] uppercase">
                        Security Checks
                      </p>
                      <p
                        className="font-display text-sm font-semibold tabular-nums"
                        style={{ color: sc.notTestedChecks > 0 ? '#E5C36D' : '#75DDB1' }}
                      >
                        {sc.executedChecks} / {sc.applicableChecks} ({checkCoveragePct}%)
                      </p>
                      <p className="font-mono text-[11px] text-[#B4BDD0] tabular-nums">
                        {sc.triggeredChecks} triggered · {sc.passedChecks} passed ·{' '}
                        {sc.notTestedChecks} not tested
                      </p>
                    </div>

                    <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-2.5 space-y-1">
                      <p className="font-mono text-[11px] text-[#8792AB] uppercase">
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
                              <span className="text-[#EEF1F8] truncate">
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
                      className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-3 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#EEF1F8]">
                          Language Selection &amp; Adapter Routing
                        </span>
                        <span className="font-mono text-[11px] text-[#83B8E5]">
                          Mode: {formatLanguageModeLabel(langSelection.selectedMode)} · Confidence:{' '}
                          {langSelection.confidence}
                        </span>
                      </div>
                      <p className="text-xs text-[#B4BDD0] leading-relaxed">
                        {langSelection.confidenceReason}
                      </p>
                      <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-[#B4BDD0] tabular-nums">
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
                        <div className="rounded border border-[#E5C36D]/35 bg-[#E5C36D]/10 px-2.5 py-1.5 text-xs text-[#EEF1F8]">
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
                        <h2 className="text-xs font-semibold text-[#EEF1F8]">
                          Per-Language Analysis Completeness
                        </h2>
                        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 text-xs">
                          {scan.coverage.analysisCompleteness.languageReports.map((lr) => (
                            <div
                              key={lr.adapterId}
                              data-testid={`lang-completeness-${lr.adapterId}`}
                              className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-3 space-y-1.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-[#EEF1F8]">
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
                                          : '#8792AB',
                                  }}
                                >
                                  {lr.status}
                                </span>
                              </div>
                              <p className="font-mono text-[11px] text-[#B4BDD0] tabular-nums">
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
                              <p className="text-[11px] text-[#8792AB] leading-relaxed">
                                {lr.completenessStatement}
                              </p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                  <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
                    <div className="md:col-span-7 space-y-2">
                      <h2 className="text-xs font-semibold text-[#EEF1F8]">
                        Detection Engines Execution Log
                      </h2>
                      <div className="divide-y divide-[#252E44] rounded-lg border border-[#2C3650] bg-[#0B0E17]">
                        {scan.engines.map((eng) => {
                          const engPres = getEngineStatusPresentation(eng.status);
                          return (
                            <div key={eng.id} className="px-3 py-2 text-xs">
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-medium text-[#EEF1F8]">{eng.name}</span>
                                <span
                                  className="font-mono text-[11px]"
                                  style={{ color: engPres.color }}
                                  title={engPres.tooltip}
                                >
                                  {engPres.label}
                                </span>
                              </div>
                              <p className="mt-0.5 font-mono text-[11px] text-[#B4BDD0] tabular-nums">
                                {eng.layer} · {eng.filesAnalyzed} files · {eng.findingsProduced} raw
                                hits · {eng.durationMs}ms
                              </p>
                              <p className="mt-0.5 text-[11px] text-[#8792AB]">{eng.notes}</p>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                    <div className="md:col-span-5 space-y-2">
                      <h2 className="text-xs font-semibold text-[#EEF1F8]">
                        Honest Coverage Limitations
                      </h2>
                      <ul className="space-y-1.5 text-xs text-[#B4BDD0] list-disc pl-4">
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
                    <div className="flex items-center gap-1.5 text-[#EEF1F8] font-semibold">
                      <Cpu className="h-3.5 w-3.5 text-[#75DDB1]" aria-hidden="true" />
                      <span>Stack &amp; Languages</span>
                    </div>
                    <p className="text-[#8792AB]">
                      Frameworks:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.frameworks.length > 0
                          ? scan.project.frameworks.map((f) => f.name).join(', ')
                          : 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#8792AB]">
                      Languages:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.languages
                          .map((l) => `${l.name} (${l.fileCount})`)
                          .join(', ') || 'None'}
                      </span>
                    </p>
                    <p className="text-[#8792AB]">
                      Auth Indicators:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.authMechanisms.join(', ') || 'None detected'}
                      </span>
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#EEF1F8] font-semibold">
                      <Database className="h-3.5 w-3.5 text-[#83B8E5]" aria-hidden="true" />
                      <span>Data &amp; Dependencies</span>
                    </div>
                    <p className="text-[#8792AB]">
                      Databases:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.databases.map((d) => d.name).join(', ') || 'None detected'}
                      </span>
                    </p>
                    <p className="text-[#8792AB] tabular-nums">
                      Dependencies:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.dependencyCount} runtime / {scan.project.devDependencyCount}{' '}
                        dev
                      </span>
                    </p>
                    <p className="text-[#8792AB]">
                      Lockfiles:{' '}
                      <span className="text-[#EEF1F8]">
                        {scan.project.lockfiles.length > 0
                          ? scan.project.lockfiles.join(', ')
                          : 'Missing'}
                      </span>
                    </p>
                    {scan.project.dependencyInventories &&
                      scan.project.dependencyInventories.map((inv) => (
                        <div
                          key={inv.ecosystem}
                          className="rounded border border-[#2C3650] bg-[#0B0E17] p-2 text-[11px] text-[#B4BDD0] space-y-0.5"
                        >
                          <p className="font-mono text-[#EEF1F8]">
                            {inv.ecosystem.toUpperCase()} Inventory: {inv.entries.length} pkg(s) (
                            {inv.directCount} direct, {inv.transitiveCount} transitive)
                          </p>
                          <p className="text-[11px] text-[#8792AB]">{inv.note}</p>
                        </div>
                      ))}
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5 text-[#EEF1F8] font-semibold">
                      <Layers className="h-3.5 w-3.5 text-[#E5C36D]" aria-hidden="true" />
                      <span>Discovered Surface</span>
                    </div>
                    <p className="text-[#8792AB] tabular-nums">
                      API Routes Mapped:{' '}
                      <span className="text-[#EEF1F8]">{scan.project.routes.length}</span>
                    </p>
                    <p className="text-[#8792AB] tabular-nums">
                      File Operations:{' '}
                      <span className="text-[#EEF1F8]">{scan.project.fileOperationCount}</span>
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
                    <h2 className="text-xs font-semibold text-[#EEF1F8]">
                      Code Quality &amp; Maintainability Signals (Excluded from Security Findings)
                    </h2>
                    <span className="font-mono text-[11px] text-[#8792AB]">
                      Heuristic maintainability observations
                    </span>
                  </div>
                  {scan.codeQualitySignals.length === 0 ? (
                    <p className="text-xs text-[#B4BDD0]">
                      No maintainability or generic boilerplate signals were flagged in analyzed
                      frontend files.
                    </p>
                  ) : (
                    <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                      {scan.codeQualitySignals.map((sig) => (
                        <div
                          key={sig.id}
                          className="rounded-lg border border-[#2C3650] bg-[#0B0E17] p-3 text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-[#EEF1F8]">{sig.title}</span>
                            <span className="font-mono text-[11px] text-[#83B8E5]">
                              {sig.category}
                            </span>
                          </div>
                          <p className="font-mono text-[11px] text-[#8792AB]">
                            {sig.file}:{sig.line}
                          </p>
                          <p className="text-[#B4BDD0]">{sig.explanation}</p>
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
