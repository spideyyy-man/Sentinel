import { ALL_PERSPECTIVES, SEVERITY_ORDER, THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type {
  EngineExecutionRecord,
  PerspectiveSummary,
  ScanResult,
  ScanStatus,
  ThreatPerspectiveId,
} from '../../shared/types';

export interface CoveragePresentation {
  shortLabel: string;
  fullLabel: string;
  tooltip: string;
  color: string;
  tone: 'supported' | 'partial' | 'untested' | 'error';
}

export interface EngineStatusPresentation {
  label: string;
  color: string;
  tooltip: string;
}

export interface ScanCompletionPresentation {
  heading: string;
  sublabel: string;
  color: string;
  tone: 'success' | 'warning' | 'error' | 'running';
}

export interface FindingCountConsistency {
  uniqueFindingCount: number;
  totalPerspectiveMappings: number;
  multiPerspectiveFindingCount: number;
  perPerspectiveCounts: Record<ThreatPerspectiveId, number>;
  severityTotalSum: number;
  summaryMatchesFindings: boolean;
  discrepancies: string[];
  relationshipSummary: string;
}

export interface ZeroFindingScopeDisclosure {
  filesScannedSummary: string;
  enginesRan: { id: string; name: string; statusLabel: string; filesAnalyzed: number }[];
  enginesSkippedOrUnavailable: { id: string; name: string; statusLabel: string; reason: string }[];
  untestedPerspectives: {
    perspectiveId: ThreatPerspectiveId;
    perspectiveName: string;
    implementedCategories: number;
    totalCategories: number;
    statusLabel: string;
  }[];
  outOfScopeReminder: string;
}

export interface PaginationResult<T> {
  pageItems: T[];
  currentPage: number;
  totalPages: number;
  startIndex: number;
  endIndex: number;
  totalItems: number;
}

export function getPerspectiveCoveragePresentation(
  status: PerspectiveSummary['coverageStatus'],
  implementedCategories?: number,
  totalCategories?: number,
): CoveragePresentation {
  const ratioNote =
    typeof implementedCategories === 'number' && typeof totalCategories === 'number'
      ? ` (${implementedCategories}/${totalCategories} categories)`
      : '';

  if (status === 'Evaluated') {
    return {
      shortLabel: 'V1 rules',
      fullLabel: 'Full coverage within current V1 supported rules',
      tooltip: `All currently implemented V1 static checks for this perspective ran${ratioNote}. Dynamic runtime behavior and out-of-scope categories are not tested.`,
      color: '#75DDB1',
      tone: 'supported',
    };
  }

  if (status === 'Partial (V1 Scope)') {
    return {
      shortLabel: 'Partial scope',
      fullLabel: 'Partial coverage — some categories not evaluated',
      tooltip: `Partial coverage${ratioNote}: only a subset of categories in this taxonomy have V1 static checks implemented. Untested categories must not be treated as secure.`,
      color: '#E5C36D',
      tone: 'partial',
    };
  }

  if (status === 'Skipped for Mode') {
    return {
      shortLabel: 'Outside scope',
      fullLabel: 'Not tested — outside selected scan scope',
      tooltip:
        'Not tested because the selected scan scope (Frontend or Backend) excluded this application layer.',
      color: '#82939C',
      tone: 'untested',
    };
  }

  return {
    shortLabel: 'Not tested',
    fullLabel: 'Not tested',
    tooltip: 'No static checks ran for this perspective in the current scan.',
    color: '#82939C',
    tone: 'untested',
  };
}

export function getEngineStatusPresentation(
  status: EngineExecutionRecord['status'],
): EngineStatusPresentation {
  switch (status) {
    case 'executed':
      return {
        label: 'Full coverage (V1 rules)',
        color: '#75DDB1',
        tooltip: 'Engine completed all applicable V1 static rules for assigned files.',
      };
    case 'partial':
      return {
        label: 'Partial coverage',
        color: '#E5C36D',
        tooltip:
          'Engine completed with partial coverage — some files, rules, or parsers were not evaluated.',
      };
    case 'unavailable':
      return {
        label: 'Not tested (unavailable)',
        color: '#E5C36D',
        tooltip:
          'Optional external analysis engine was unavailable in this environment; its checks were not executed.',
      };
    case 'skipped':
      return {
        label: 'Not tested (outside scope)',
        color: '#82939C',
        tooltip:
          'Skipped because the selected scan scope or project language mode did not apply to this engine.',
      };
    case 'failed':
      return {
        label: 'Analysis incomplete (failed)',
        color: '#F07178',
        tooltip:
          'Engine failed before completing; results from this layer are incomplete and must be reviewed.',
      };
  }
}

/** True when anything was skipped over, failed, partial or not tested, so no surface may read as a clean pass. */
export function isScanCoverageIncomplete(scan: ScanResult): boolean {
  const { engineExecution: engines, securityChecks } = scan.coverage;
  return (
    scan.status !== 'completed' ||
    engines.unavailableEngines > 0 ||
    engines.partialEngines > 0 ||
    engines.failedEngines > 0 ||
    securityChecks.notTestedChecks > 0 ||
    (scan.coverage.analysisCompleteness?.flowsSkippedDueToBudgets ?? 0) > 0
  );
}

export function getScanCompletionPresentation(
  status: ScanStatus,
  isCoverageIncomplete = false,
): ScanCompletionPresentation {
  if (status === 'cancelled') {
    return {
      heading: 'Scan cancelled',
      sublabel: 'Analysis stopped before completion; no completed report was saved.',
      color: '#E5C36D',
      tone: 'warning',
    };
  }
  if (status === 'failed') {
    return {
      heading: 'Analysis failed',
      sublabel: 'Security analysis terminated before completing.',
      color: '#F07178',
      tone: 'error',
    };
  }
  if (status === 'interrupted') {
    return {
      heading: 'Analysis incomplete',
      sublabel: 'Scan was interrupted before finishing cleanly.',
      color: '#E5C36D',
      tone: 'warning',
    };
  }
  if (status === 'partial' || (status === 'completed' && isCoverageIncomplete)) {
    return {
      heading: 'Completed with partial coverage',
      sublabel: 'Some engines or threat categories were not evaluated — inspect coverage details.',
      color: '#E5C36D',
      tone: 'warning',
    };
  }
  if (status === 'completed') {
    return {
      heading: 'Analysis complete',
      sublabel: 'Full coverage within current V1 supported rules for the selected scope.',
      color: '#75DDB1',
      tone: 'success',
    };
  }
  return {
    heading: 'Running deterministic static analysis',
    sublabel: 'Inspecting source code statically without executing uploaded project code.',
    color: '#88BCE8',
    tone: 'running',
  };
}

export function computeFindingCountConsistency(scan: ScanResult): FindingCountConsistency {
  const uniqueFindingCount = scan.findings.length;
  const perPerspectiveCounts = {} as Record<ThreatPerspectiveId, number>;
  for (const id of ALL_PERSPECTIVES) {
    perPerspectiveCounts[id] = 0;
  }

  let multiPerspectiveFindingCount = 0;
  for (const finding of scan.findings) {
    const distinctPerspectives = new Set<ThreatPerspectiveId>();
    for (const mapping of finding.perspectives) {
      distinctPerspectives.add(mapping.perspective);
    }
    if (distinctPerspectives.size > 1) {
      multiPerspectiveFindingCount += 1;
    }
    for (const pid of distinctPerspectives) {
      if (pid in perPerspectiveCounts) {
        perPerspectiveCounts[pid] += 1;
      }
    }
  }

  const totalPerspectiveMappings = ALL_PERSPECTIVES.reduce(
    (sum, id) => sum + perPerspectiveCounts[id],
    0,
  );

  const severityTotalSum = SEVERITY_ORDER.reduce(
    (sum, sev) => sum + (scan.severityTotals[sev] || 0),
    0,
  );

  const discrepancies: string[] = [];
  if (severityTotalSum !== uniqueFindingCount) {
    discrepancies.push(
      `severityTotals sum (${severityTotalSum}) differs from unique findings (${uniqueFindingCount})`,
    );
  }
  for (const id of ALL_PERSPECTIVES) {
    const reported = scan.perspectives[id]?.uniqueFindingCount ?? 0;
    if (reported !== perPerspectiveCounts[id]) {
      discrepancies.push(
        `perspective ${id} reported ${reported} findings but ${perPerspectiveCounts[id]} findings map to it`,
      );
    }
  }

  let relationshipSummary: string;
  if (uniqueFindingCount === 0) {
    relationshipSummary = '0 unique findings and 0 perspective mappings across evaluated rules.';
  } else if (multiPerspectiveFindingCount > 0) {
    relationshipSummary = `${uniqueFindingCount} unique finding${uniqueFindingCount === 1 ? '' : 's'} mapped across ${totalPerspectiveMappings} perspective associations (${multiPerspectiveFindingCount} finding${multiPerspectiveFindingCount === 1 ? '' : 's'} span multiple threat perspectives).`;
  } else {
    relationshipSummary = `${uniqueFindingCount} unique finding${uniqueFindingCount === 1 ? '' : 's'} mapped to ${totalPerspectiveMappings} threat perspective association${totalPerspectiveMappings === 1 ? '' : 's'}.`;
  }

  return {
    uniqueFindingCount,
    totalPerspectiveMappings,
    multiPerspectiveFindingCount,
    perPerspectiveCounts,
    severityTotalSum,
    summaryMatchesFindings: discrepancies.length === 0,
    discrepancies,
    relationshipSummary,
  };
}

export function summarizeZeroFindingScope(scan: ScanResult): ZeroFindingScopeDisclosure {
  const fp = scan.coverage.fileProcessing;
  const skippedPart =
    fp.skippedFiles > 0 || fp.unsupportedFiles > 0
      ? ` (${fp.skippedFiles} skipped, ${fp.unsupportedFiles} unsupported)`
      : '';
  const filesScannedSummary = `${fp.supportedFilesAnalyzed} supported source file${fp.supportedFilesAnalyzed === 1 ? '' : 's'} analyzed out of ${fp.totalFilesSeen} seen${skippedPart}`;

  const enginesRan = scan.engines
    .filter((eng) => eng.status === 'executed' || eng.status === 'partial')
    .map((eng) => ({
      id: eng.id,
      name: eng.name,
      statusLabel: getEngineStatusPresentation(eng.status).label,
      filesAnalyzed: eng.filesAnalyzed,
    }));

  const enginesSkippedOrUnavailable = scan.engines
    .filter(
      (eng) =>
        eng.status === 'skipped' || eng.status === 'unavailable' || eng.status === 'failed',
    )
    .map((eng) => ({
      id: eng.id,
      name: eng.name,
      statusLabel: getEngineStatusPresentation(eng.status).label,
      reason: eng.notes || getEngineStatusPresentation(eng.status).tooltip,
    }));

  const untestedPerspectives = scan.coverage.classificationCoverage
    .filter(
      (cls) =>
        cls.status !== 'Evaluated' || cls.implementedCategories < cls.totalCategories,
    )
    .map((cls) => ({
      perspectiveId: cls.perspectiveId,
      perspectiveName: THREAT_PERSPECTIVES[cls.perspectiveId].name,
      implementedCategories: cls.implementedCategories,
      totalCategories: cls.totalCategories,
      statusLabel: getPerspectiveCoveragePresentation(
        cls.status,
        cls.implementedCategories,
        cls.totalCategories,
      ).fullLabel,
    }));

  return {
    filesScannedSummary,
    enginesRan,
    enginesSkippedOrUnavailable,
    untestedPerspectives,
    outOfScopeReminder:
      'Zero findings means no implemented V1 static rule triggered on analyzed files — it does not guarantee complete security against runtime flaws, business-logic bugs, unavailable engines, or untested categories.',
  };
}

export function paginateItems<T>(
  items: T[],
  page: number,
  pageSize: number | 'ALL',
): PaginationResult<T> {
  const totalItems = items.length;
  if (totalItems === 0) {
    return {
      pageItems: [],
      currentPage: 1,
      totalPages: 1,
      startIndex: 0,
      endIndex: 0,
      totalItems: 0,
    };
  }

  if (pageSize === 'ALL' || pageSize <= 0) {
    return {
      pageItems: items,
      currentPage: 1,
      totalPages: 1,
      startIndex: 1,
      endIndex: totalItems,
      totalItems,
    };
  }

  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const currentPage = Math.max(1, Math.min(page, totalPages));
  const sliceStart = (currentPage - 1) * pageSize;
  const pageItems = items.slice(sliceStart, sliceStart + pageSize);

  return {
    pageItems,
    currentPage,
    totalPages,
    startIndex: sliceStart + 1,
    endIndex: sliceStart + pageItems.length,
    totalItems,
  };
}
