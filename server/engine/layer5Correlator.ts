import { ALL_PERSPECTIVES, SEVERITY_META, THREAT_PERSPECTIVES } from '../../shared/taxonomy';
import type {
  Finding,
  PerspectiveSummary,
  ScanMode,
  Severity,
  ThreatMapping,
  ThreatPerspectiveId,
  VerificationStatus,
} from '../../shared/types';
import type { RawDetection } from './layer1ConfigSecrets';

const STATUS_PRIORITY: Record<VerificationStatus, number> = {
  Confirmed: 4,
  'Strong Evidence': 3,
  'Needs Review': 2,
  'Not Tested': 1,
};

const CONFIDENCE_PRIORITY = { High: 3, Medium: 2, Low: 1 } as const;

function normalizeFilePath(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^\.\//, '').trim();
}

function makeFingerprint(d: RawDetection): string {
  // Deterministic semantic identity: normalized file + vulnerability family + semantic sinkKey (or exact line).
  // Eliminates the Math.floor(line / 2) parity bug that collapsed distinct adjacent-line vulnerabilities.
  const normFile = normalizeFilePath(d.file);
  const semanticKey = d.sinkKey && d.sinkKey.trim().length > 0 ? d.sinkKey.trim() : `line:${d.line}`;
  return `${normFile}::${d.vulnFamily}::${semanticKey}`;
}

function mergePerspectives(a: ThreatMapping[], b: ThreatMapping[]): ThreatMapping[] {
  const seen = new Set<string>();
  const out: ThreatMapping[] = [];
  for (const item of [...a, ...b]) {
    const key = `${item.perspective}:${item.categoryCode}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(item);
    }
  }
  return out;
}

export function correlateFindings(rawDetections: RawDetection[]): Finding[] {
  const grouped = new Map<string, Finding>();

  for (const det of rawDetections) {
    const fp = makeFingerprint(det);
    const existing = grouped.get(fp);

    if (!existing) {
      const initialEvidence = [det.evidence];
      if (det.additionalEvidence && det.additionalEvidence.length > 0) {
        for (const extra of det.additionalEvidence) {
          const dup = initialEvidence.some(
            (e) =>
              normalizeFilePath(e.file) === normalizeFilePath(extra.file) &&
              e.line === extra.line &&
              e.engine === extra.engine &&
              (e.note || '') === (extra.note || ''),
          );
          if (!dup) initialEvidence.push(extra);
        }
      }
      grouped.set(fp, {
        id: '', // Assigned cleanly after deterministic sort
        fingerprint: fp,
        title: det.title,
        description: det.description,
        vulnerabilityCategory: det.vulnerabilityCategory,
        cweId: det.cweId,
        owaspCategory: det.owaspCategory,
        perspectives: mergePerspectives(det.perspectives, []),
        severity: det.severity,
        confidence: det.confidence,
        verificationStatus: det.verificationStatus,
        verificationRationale: det.verificationRationale,
        detectionMethods: [det.engine],
        primaryFile: normalizeFilePath(det.file),
        primaryLine: det.line,
        evidence: initialEvidence,
        taintPath: det.taintPath,
        advisory: det.advisory,
        userFriendlyExplanation: det.userFriendlyExplanation,
        technicalExplanation: det.technicalExplanation,
        attackScenario: det.attackScenario,
        potentialImpact: det.potentialImpact,
        recommendedRemediation: det.recommendedRemediation,
        remediationExample: det.remediationExample,
        verificationMethod: det.verificationMethod,
        references: [...det.references],
        affectedComponents: [...det.affectedComponents],
        relatedFindingIds: [],
        ...(det.ruleId ? { ruleId: det.ruleId } : {}),
        ...(det.language ? { language: det.language } : {}),
        ...(det.framework ? { framework: det.framework } : {}),
        ...(det.templateMetadata ? { templateMetadata: det.templateMetadata } : {}),
        ...(det.xmlMetadata ? { xmlMetadata: det.xmlMetadata } : {}),
        ...(det.configContext ? { configContext: det.configContext } : {}),
        ...(det.analysisLimitations && det.analysisLimitations.length > 0
          ? { analysisLimitations: [...det.analysisLimitations] }
          : {}),
      });
    } else {
      // Merge genuine duplicate detection for the same semantic sink into one unique global finding
      existing.perspectives = mergePerspectives(existing.perspectives, det.perspectives);
      if (det.ruleId && !existing.ruleId) {
        existing.ruleId = det.ruleId;
      }
      if (det.language && !existing.language) {
        existing.language = det.language;
      }
      if (det.framework && !existing.framework) {
        existing.framework = det.framework;
      }
      if (det.templateMetadata && !existing.templateMetadata) {
        existing.templateMetadata = det.templateMetadata;
      }
      if (det.xmlMetadata && !existing.xmlMetadata) {
        existing.xmlMetadata = det.xmlMetadata;
      }
      if (det.configContext && !existing.configContext) {
        existing.configContext = det.configContext;
      }
      if (det.analysisLimitations && det.analysisLimitations.length > 0) {
        const mergedLim = new Set([...(existing.analysisLimitations || []), ...det.analysisLimitations]);
        existing.analysisLimitations = Array.from(mergedLim);
      }

      if (!existing.detectionMethods.includes(det.engine)) {
        existing.detectionMethods.push(det.engine);
      }

      const incomingEvs = [det.evidence, ...(det.additionalEvidence || [])];
      for (const incomingEv of incomingEvs) {
        const dupLoc = existing.evidence.some(
          (e) =>
            normalizeFilePath(e.file) === normalizeFilePath(incomingEv.file) &&
            e.line === incomingEv.line &&
            e.engine === incomingEv.engine &&
            (e.note || '') === (incomingEv.note || ''),
        );
        if (!dupLoc) {
          existing.evidence.push(incomingEv);
        }
      }

      // Prefer richer taint path (prefer more detailed cross-step flow)
      if (det.taintPath && (!existing.taintPath || det.taintPath.length > existing.taintPath.length)) {
        existing.taintPath = det.taintPath;
      }
      if (det.advisory && !existing.advisory) {
        existing.advisory = det.advisory;
      }

      // Upgrade title/description when a higher-verification taint finding merges with a generic AST finding
      const detBeatsStatus = STATUS_PRIORITY[det.verificationStatus] > STATUS_PRIORITY[existing.verificationStatus];
      const detBeatsSeverity = SEVERITY_META[det.severity].weight > SEVERITY_META[existing.severity].weight;
      if (detBeatsSeverity) {
        existing.severity = det.severity;
      }
      if (CONFIDENCE_PRIORITY[det.confidence] > CONFIDENCE_PRIORITY[existing.confidence]) {
        existing.confidence = det.confidence;
      }
      if (detBeatsStatus) {
        existing.verificationStatus = det.verificationStatus;
        existing.verificationRationale = det.verificationRationale;
        if (det.taintPath && det.taintPath.length >= 2) {
          existing.title = det.title;
          existing.description = det.description;
          existing.technicalExplanation = det.technicalExplanation;
        }
      }

      // Merge references without duplicates
      for (const ref of det.references) {
        if (!existing.references.some((r) => r.standard === ref.standard && r.id === ref.id)) {
          existing.references.push(ref);
        }
      }

      for (const comp of det.affectedComponents) {
        if (!existing.affectedComponents.includes(comp)) {
          existing.affectedComponents.push(comp);
        }
      }
    }
  }

  // Deterministic severity -> file -> line -> fingerprint ordering for 100% stable IDs
  const sorted = Array.from(grouped.values()).sort((a, b) => {
    const sevDiff = SEVERITY_META[b.severity].weight - SEVERITY_META[a.severity].weight;
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.primaryFile.localeCompare(b.primaryFile);
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = a.primaryLine - b.primaryLine;
    if (lineDiff !== 0) return lineDiff;
    return a.fingerprint.localeCompare(b.fingerprint);
  });

  // Assign stable sequential unique IDs
  sorted.forEach((f, idx) => {
    f.id = `SNT-${String(idx + 1).padStart(4, '0')}`;
  });

  // Link genuinely related findings (same file OR shared CWE) without duplicating entries
  for (const f of sorted) {
    const related = sorted
      .filter(
        (other) =>
          other.id !== f.id &&
          (other.primaryFile === f.primaryFile || (f.cweId && other.cweId === f.cweId)),
      )
      .slice(0, 4)
      .map((r) => r.id);
    f.relatedFindingIds = related;
  }

  return sorted;
}

export function computeSeverityTotals(findings: Finding[]): Record<Severity, number> {
  const totals: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const f of findings) {
    totals[f.severity]++;
  }
  return totals;
}

export function computeVerificationTotals(findings: Finding[]): Record<VerificationStatus, number> {
  const totals: Record<VerificationStatus, number> = {
    Confirmed: 0,
    'Strong Evidence': 0,
    'Needs Review': 0,
    'Not Tested': 0,
  };
  for (const f of findings) {
    totals[f.verificationStatus]++;
  }
  return totals;
}

export function computePerspectiveSummaries(
  findings: Finding[],
  mode: ScanMode,
): Record<ThreatPerspectiveId, PerspectiveSummary> {
  const summaries = {} as Record<ThreatPerspectiveId, PerspectiveSummary>;

  for (const pId of ALL_PERSPECTIVES) {
    const def = THREAT_PERSPECTIVES[pId];
    const mappedFindings = findings.filter((f) => f.perspectives.some((m) => m.perspective === pId));

    const subcategoryCounts: Record<string, number> = {};
    for (const sub of def.subcategories) {
      subcategoryCounts[sub.code] = 0;
    }

    for (const f of mappedFindings) {
      const seenCodesForFinding = new Set<string>();
      for (const m of f.perspectives) {
        if (m.perspective === pId && !seenCodesForFinding.has(m.categoryCode)) {
          seenCodesForFinding.add(m.categoryCode);
          subcategoryCounts[m.categoryCode] = (subcategoryCounts[m.categoryCode] || 0) + 1;
        }
      }
    }

    let coverageStatus: PerspectiveSummary['coverageStatus'] =
      def.tier === 'primary' ? 'Evaluated' : 'Partial (V1 Scope)';
    let coverageDetail = def.v1CoverageNote;

    if (mode === 'frontend' && pId === 'infrastructure') {
      coverageStatus = 'Partial (V1 Scope)';
      coverageDetail =
        'Frontend scan mode skips Dockerfile and backend server middleware checks; only client transport and committed environment exposure were evaluated.';
    }

    summaries[pId] = {
      id: pId,
      uniqueFindingCount: mappedFindings.length,
      severityCounts: computeSeverityTotals(mappedFindings),
      verificationCounts: computeVerificationTotals(mappedFindings),
      coverageStatus,
      coverageDetail,
      subcategoryCounts,
    };
  }

  return summaries;
}
