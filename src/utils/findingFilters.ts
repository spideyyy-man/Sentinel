import { SEVERITY_ORDER, THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type {
  Confidence,
  Finding,
  Severity,
  ThreatPerspectiveId,
  VerificationStatus,
} from '../../shared/types';

export type FindingSortOption = 'severity_desc' | 'confidence_desc' | 'file_asc' | 'id_asc';

export type FindingGroupOption = 'none' | 'severity' | 'file' | 'perspective' | 'language';

export interface FindingFilterState {
  search: string;
  severity: Severity | 'ALL';
  confidence: Confidence | 'ALL';
  language: string | 'ALL';
  framework: string | 'ALL';
  perspective: ThreatPerspectiveId | 'ALL';
  verificationStatus: VerificationStatus | 'ALL';
  sortBy: FindingSortOption;
  groupBy: FindingGroupOption;
}

export const DEFAULT_FINDING_FILTERS: FindingFilterState = {
  search: '',
  severity: 'ALL',
  confidence: 'ALL',
  language: 'ALL',
  framework: 'ALL',
  perspective: 'ALL',
  verificationStatus: 'ALL',
  sortBy: 'severity_desc',
  groupBy: 'none',
};

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

const CONFIDENCE_RANK: Record<Confidence, number> = {
  High: 3,
  Medium: 2,
  Low: 1,
};

export function normalizeFindingLanguage(finding: Finding): string {
  const raw = (finding.language || '').trim().toLowerCase();
  if (raw === 'javascript' || raw === 'typescript' || raw === 'js' || raw === 'ts' || raw === 'jsx' || raw === 'tsx') {
    return 'JavaScript / TypeScript';
  }
  if (raw === 'python' || raw === 'py') {
    return 'Python';
  }
  if (raw === 'config' || raw === 'json' || raw === 'yaml' || raw === 'dockerfile' || raw === 'env') {
    return 'Configuration';
  }
  if (raw === 'html' || raw === 'jinja2' || raw === 'django-template') {
    return 'Template';
  }
  // Infer from primaryFile extension if language field was omitted
  const file = finding.primaryFile.toLowerCase();
  if (/\.(tsx?|jsx?|mjs|cjs)$/.test(file)) return 'JavaScript / TypeScript';
  if (/\.py$/.test(file)) return 'Python';
  if (/\.(html?|ejs|jinja2?|j2)$/.test(file)) return 'Template';
  if (/(dockerfile|\.env|package\.json|requirements\.txt|pyproject\.toml|\.(ya?ml|json|toml|ini|conf))$/.test(file)) {
    return 'Configuration';
  }
  return finding.language ? finding.language : 'General';
}

export function countActiveFilters(state: FindingFilterState): number {
  let count = 0;
  if (state.search.trim().length > 0) count += 1;
  if (state.severity !== 'ALL') count += 1;
  if (state.confidence !== 'ALL') count += 1;
  if (state.language !== 'ALL') count += 1;
  if (state.framework !== 'ALL') count += 1;
  if (state.perspective !== 'ALL') count += 1;
  if (state.verificationStatus !== 'ALL') count += 1;
  return count;
}

export function filterFindings(findings: readonly Finding[], filters: FindingFilterState): Finding[] {
  const q = filters.search.trim().toLowerCase();

  return findings.filter((finding) => {
    if (filters.severity !== 'ALL' && finding.severity !== filters.severity) {
      return false;
    }
    if (filters.confidence !== 'ALL' && finding.confidence !== filters.confidence) {
      return false;
    }
    if (filters.verificationStatus !== 'ALL' && finding.verificationStatus !== filters.verificationStatus) {
      return false;
    }
    if (filters.language !== 'ALL' && normalizeFindingLanguage(finding) !== filters.language) {
      return false;
    }
    if (filters.framework !== 'ALL' && (finding.framework || 'Unspecified') !== filters.framework) {
      return false;
    }
    if (
      filters.perspective !== 'ALL' &&
      !finding.perspectives.some((p) => p.perspective === filters.perspective)
    ) {
      return false;
    }
    if (q.length > 0) {
      const haystack = [
        finding.id,
        finding.ruleId || '',
        finding.title,
        finding.vulnerabilityCategory,
        finding.primaryFile,
        finding.cweId || '',
        finding.owaspCategory || '',
        finding.framework || '',
        finding.advisory?.packageName || '',
        ...finding.perspectives.map((p) => `${p.categoryCode} ${p.categoryName}`),
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) {
        return false;
      }
    }
    return true;
  });
}

export function sortFindings(findings: readonly Finding[], sortBy: FindingSortOption): Finding[] {
  return [...findings].sort((a, b) => {
    if (sortBy === 'severity_desc') {
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      const confDiff = CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence];
      if (confDiff !== 0) return confDiff;
      return a.id.localeCompare(b.id);
    }
    if (sortBy === 'confidence_desc') {
      const confDiff = CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence];
      if (confDiff !== 0) return confDiff;
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return a.id.localeCompare(b.id);
    }
    if (sortBy === 'file_asc') {
      const fileDiff = a.primaryFile.localeCompare(b.primaryFile);
      if (fileDiff !== 0) return fileDiff;
      return a.primaryLine - b.primaryLine;
    }
    return a.id.localeCompare(b.id);
  });
}

export interface FindingGroup {
  key: string;
  label: string;
  findings: Finding[];
}

export function groupFindings(
  findings: readonly Finding[],
  groupBy: FindingGroupOption,
): FindingGroup[] {
  if (groupBy === 'none') {
    return [{ key: 'all', label: 'All Findings', findings: [...findings] }];
  }

  const map = new Map<string, FindingGroup>();

  for (const finding of findings) {
    let key: string;
    let label: string;

    if (groupBy === 'severity') {
      key = finding.severity;
      label = `${finding.severity} Severity`;
    } else if (groupBy === 'file') {
      key = finding.primaryFile;
      label = finding.primaryFile;
    } else if (groupBy === 'language') {
      key = normalizeFindingLanguage(finding);
      label = key;
    } else {
      const primaryPersp = finding.perspectives[0]?.perspective;
      key = primaryPersp || 'unclassified';
      label = primaryPersp ? THREAT_PERSPECTIVES[primaryPersp].name : 'General';
    }

    const existing = map.get(key);
    if (existing) {
      existing.findings.push(finding);
    } else {
      map.set(key, { key, label, findings: [finding] });
    }
  }

  const groups = Array.from(map.values());
  if (groupBy === 'severity') {
    const orderIdx = new Map(SEVERITY_ORDER.map((s, idx) => [s, idx]));
    groups.sort((a, b) => (orderIdx.get(a.key as Severity) ?? 99) - (orderIdx.get(b.key as Severity) ?? 99));
  } else {
    groups.sort((a, b) => b.findings.length - a.findings.length || a.label.localeCompare(b.label));
  }
  return groups;
}

export interface FindingFacetOptions {
  languages: string[];
  frameworks: string[];
  perspectives: ThreatPerspectiveId[];
}

export function extractFacetOptions(findings: readonly Finding[]): FindingFacetOptions {
  const languages = new Set<string>();
  const frameworks = new Set<string>();
  const perspectives = new Set<ThreatPerspectiveId>();

  for (const f of findings) {
    languages.add(normalizeFindingLanguage(f));
    if (f.framework) {
      frameworks.add(f.framework);
    }
    for (const p of f.perspectives) {
      perspectives.add(p.perspective);
    }
  }

  return {
    languages: Array.from(languages).sort((a, b) => a.localeCompare(b)),
    frameworks: Array.from(frameworks).sort((a, b) => a.localeCompare(b)),
    perspectives: Array.from(perspectives),
  };
}

export interface CategoryDistributionItem {
  category: string;
  count: number;
  highestSeverity: Severity;
}

export function computeCategoryDistribution(
  findings: readonly Finding[],
  limit = 6,
): CategoryDistributionItem[] {
  const map = new Map<string, CategoryDistributionItem>();
  for (const f of findings) {
    const category = f.vulnerabilityCategory || 'Other';
    const existing = map.get(category);
    if (!existing) {
      map.set(category, { category, count: 1, highestSeverity: f.severity });
    } else {
      existing.count += 1;
      if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.highestSeverity]) {
        existing.highestSeverity = f.severity;
      }
    }
  }
  return Array.from(map.values())
    .sort(
      (a, b) =>
        b.count - a.count ||
        SEVERITY_RANK[b.highestSeverity] - SEVERITY_RANK[a.highestSeverity] ||
        a.category.localeCompare(b.category),
    )
    .slice(0, limit);
}
