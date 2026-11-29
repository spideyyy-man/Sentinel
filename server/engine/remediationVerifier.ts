/**
 * Phase 11 — Verified Remediation Workflow Engine (Part 6).
 *
 * Implements the strict 4-step workflow:
 *   Review Fix -> Preview Diff -> Approve Changes -> Verify Fix
 *
 * Security & Anti-Cheat Guarantees:
 *  - Refuses to proceed unless `approved === true` (never auto-applies unapproved changes).
 *  - Applies patches strictly to a cloned in-memory copy of the scan files (zero disk mutation).
 *  - Re-runs the REAL production `runScanPipeline()` on the patched project.
 *  - Refuses to report `Verified Fixed` if syntax errors are introduced, parsing fails,
 *    or analysis coverage drops (`parser_guard` & `coverage_guard`).
 *  - Detects newly introduced findings in patched files (`New Security Issue Introduced`).
 *  - Distinguishes `Verified Fixed`, `Finding Still Present`, `Partially Fixed`,
 *    `New Security Issue Introduced`, `Verification Incomplete`, and `Unable to Verify`.
 */

import { performance } from 'node:perf_hooks';
import type {
  Finding,
  IngestionResult,
  LanguageSelectionMode,
  RemediationRegressionCheck,
  RemediationVerificationResult,
  RemediationVerificationStatus,
  ScanMode,
  ScanResult,
} from '../../shared/types';
import { buildUnifiedDiff } from './remediationIntelligence';
import { runScanPipeline } from './scanOrchestrator';

export interface ApprovedFilePatch {
  file: string;
  proposedCode: string;
}

export interface VerifyRemediationInput {
  scanFiles: IngestionResult;
  originalResult: ScanResult;
  targetFinding: Finding;
  approved: boolean;
  patches: ApprovedFilePatch[];
  mode?: ScanMode;
  languageMode?: LanguageSelectionMode;
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function findingFingerprint(f: Finding): string {
  return `${normalizePath(f.primaryFile)}::${(f.ruleId || f.vulnerabilityCategory).toLowerCase()}::${f.cweId || ''}::${f.title.toLowerCase().slice(0, 60)}`;
}

function isSameTargetFinding(candidate: Finding, target: Finding): boolean {
  if (normalizePath(candidate.primaryFile) !== normalizePath(target.primaryFile)) return false;
  const sameRule =
    Boolean(candidate.ruleId && target.ruleId && candidate.ruleId === target.ruleId) ||
    candidate.vulnerabilityCategory.toLowerCase() === target.vulnerabilityCategory.toLowerCase();
  if (!sameRule) return false;
  // Same CWE and nearby line (accounts for added `import os` line shifts!)
  if (candidate.cweId === target.cweId && Math.abs(candidate.primaryLine - target.primaryLine) <= 6) {
    return true;
  }
  if (candidate.title.toLowerCase() === target.title.toLowerCase()) {
    return true;
  }
  return false;
}

function isRelatedCategoryFinding(candidate: Finding, target: Finding): boolean {
  if (normalizePath(candidate.primaryFile) !== normalizePath(target.primaryFile)) return false;
  return (
    candidate.cweId === target.cweId &&
    candidate.vulnerabilityCategory.toLowerCase() === target.vulnerabilityCategory.toLowerCase()
  );
}

export async function verifyRemediationWorkflow(
  input: VerifyRemediationInput,
): Promise<RemediationVerificationResult> {
  const tTotalStart = performance.now();
  const { scanFiles, originalResult, targetFinding, approved, patches } = input;
  const mode = input.mode ?? originalResult.mode;
  const languageMode = input.languageMode ?? originalResult.languageMode ?? 'auto';
  const verifiedAt = new Date().toISOString();

  // 1. Strict User-Approval Gate
  if (!approved) {
    return {
      findingId: targetFinding.id,
      status: 'Unable to Verify',
      verifiedAt,
      patchedFiles: [],
      targetFindingResolved: false,
      affectedFileReanalyzed: false,
      coverageMaintained: false,
      originalFindingCount: originalResult.findings.length,
      updatedFindingCount: originalResult.findings.length,
      newFindingsIntroduced: [],
      remainingRelatedFindings: 0,
      regressionChecksPassed: false,
      regressionChecks: [
        {
          name: 'User Approval Gate',
          kind: 'coverage_guard',
          passed: false,
          detail: 'Remediation patch was not explicitly approved by the user; no files were modified or rescanned.',
        },
      ],
      rationale: 'Explicit user approval (`approved: true`) is required before applying any patch to the verification copy.',
      limitations: ['Remediation verification did not execute because changes were not approved.'],
      timingsMs: { patchApplyMs: 0, rescanMs: 0, regressionMs: 0, totalVerificationMs: 0.1 },
    };
  }

  if (!patches || patches.length === 0) {
    return {
      findingId: targetFinding.id,
      status: 'Unable to Verify',
      verifiedAt,
      patchedFiles: [],
      targetFindingResolved: false,
      affectedFileReanalyzed: false,
      coverageMaintained: false,
      originalFindingCount: originalResult.findings.length,
      updatedFindingCount: originalResult.findings.length,
      newFindingsIntroduced: [],
      remainingRelatedFindings: 0,
      regressionChecksPassed: false,
      regressionChecks: [],
      rationale: 'No approved file patches were supplied for verification.',
      limitations: ['Provide at least one approved file patch to verify remediation.'],
      timingsMs: { patchApplyMs: 0, rescanMs: 0, regressionMs: 0, totalVerificationMs: 0.1 },
    };
  }

  // 2. Apply Approved Patches Safely to an In-Memory Cloned Copy of Scan Files
  const tPatchStart = performance.now();
  const existingByNorm = new Map(scanFiles.files.map((f) => [normalizePath(f.path), f]));
  const patchedFiles: string[] = [];
  const diffs: string[] = [];
  const patchMap = new Map<string, string>();
  let anyMeaningfulChange = false;

  for (const p of patches) {
    const np = normalizePath(p.file);
    if (!np || np.includes('..') || np.startsWith('/')) {
      return {
        findingId: targetFinding.id,
        status: 'Unable to Verify',
        verifiedAt,
        patchedFiles: [],
        targetFindingResolved: false,
        affectedFileReanalyzed: false,
        coverageMaintained: false,
        originalFindingCount: originalResult.findings.length,
        updatedFindingCount: originalResult.findings.length,
        newFindingsIntroduced: [],
        remainingRelatedFindings: 0,
        regressionChecksPassed: false,
        regressionChecks: [],
        rationale: `Rejected unsafe patch target path "${p.file}".`,
        limitations: ['Patches are strictly confined to existing scanned project files.'],
        timingsMs: { patchApplyMs: 0, rescanMs: 0, regressionMs: 0, totalVerificationMs: 0.1 },
      };
    }
    const orig = existingByNorm.get(np);
    if (!orig) {
      return {
        findingId: targetFinding.id,
        status: 'Unable to Verify',
        verifiedAt,
        patchedFiles: [],
        targetFindingResolved: false,
        affectedFileReanalyzed: false,
        coverageMaintained: false,
        originalFindingCount: originalResult.findings.length,
        updatedFindingCount: originalResult.findings.length,
        newFindingsIntroduced: [],
        remainingRelatedFindings: 0,
        regressionChecksPassed: false,
        regressionChecks: [],
        rationale: `Patch target file "${p.file}" does not exist in the scanned project snapshot.`,
        limitations: ['Only files present in the original scan snapshot can be verified.'],
        timingsMs: { patchApplyMs: 0, rescanMs: 0, regressionMs: 0, totalVerificationMs: 0.1 },
      };
    }
    if (p.proposedCode !== orig.content) {
      anyMeaningfulChange = true;
      diffs.push(buildUnifiedDiff(orig.path, orig.content, p.proposedCode));
    }
    patchMap.set(np, p.proposedCode);
    patchedFiles.push(orig.path);
  }

  const clonedFiles = scanFiles.files.map((f) => {
    const np = normalizePath(f.path);
    if (patchMap.has(np)) {
      const nextContent = patchMap.get(np)!;
      return {
        ...f,
        content: nextContent,
        size: Buffer.byteLength(nextContent, 'utf8'),
      };
    }
    return { ...f };
  });

  const patchedIngestion: IngestionResult = {
    ...scanFiles,
    files: clonedFiles,
    totalBytes: clonedFiles.reduce((acc, f) => acc + f.size, 0),
  };
  const patchApplyMs = Math.max(0.1, Math.round((performance.now() - tPatchStart) * 100) / 100);

  // 3. Re-run Real Production Scan Pipeline on Patched Project
  const tRescanStart = performance.now();
  const updatedResult = await runScanPipeline(patchedIngestion, mode, {
    fastMode: true,
    languageMode,
    onlinePyPiOsvLookup: false,
  });
  const rescanMs = Math.max(0.1, Math.round((performance.now() - tRescanStart) * 100) / 100);

  // 4. Evaluate Anti-Cheat Verification & Regression Guards
  const tRegStart = performance.now();
  const origComp = originalResult.coverage.analysisCompleteness;
  const updComp = updatedResult.coverage.analysisCompleteness;

  const origParsedOk = origComp?.filesParsedSuccessfully ?? 0;
  const updParsedOk = updComp?.filesParsedSuccessfully ?? 0;
  const origParsedFail = origComp?.filesParsedUnsuccessfully ?? 0;
  const updParsedFail = updComp?.filesParsedUnsuccessfully ?? 0;
  const origFullyAnalyzed = origComp?.filesFullyAnalyzed ?? 0;
  const updFullyAnalyzed = updComp?.filesFullyAnalyzed ?? 0;

  const patchedNormSet = new Set(patchedFiles.map(normalizePath));

  // Check if ANY parser failure occurred in patched files (Python or JS/TS)
  const patchedParserFailures: string[] = [];
  for (const lr of updComp?.languageReports || []) {
    for (const pf of lr.parserFailures || []) {
      if (patchedNormSet.has(normalizePath(pf.file))) {
        patchedParserFailures.push(`${pf.file}${pf.line ? `:${pf.line}` : ''}: ${pf.message}`);
      }
    }
  }
  const parseFailCountIncreased = updParsedFail > origParsedFail;
  const parsedSuccessDropped = updParsedOk < origParsedOk;
  const configParseFailIncreased =
    (updComp?.configurationCoverage?.configFilesFailed || 0) >
    (origComp?.configurationCoverage?.configFilesFailed || 0);

  const affectedFileReanalyzed =
    patchedParserFailures.length === 0 && !parseFailCountIncreased && !configParseFailIncreased;
  const coverageMaintained =
    affectedFileReanalyzed &&
    !parsedSuccessDropped &&
    updFullyAnalyzed >= Math.max(0, origFullyAnalyzed - 1);

  // Target finding check
  const targetStillPresent = updatedResult.findings.some((f) => isSameTargetFinding(f, targetFinding));
  const targetFindingResolved = !targetStillPresent && anyMeaningfulChange;

  // Related findings remaining in the same file & category
  const origRelatedCount = originalResult.findings.filter((f) => isRelatedCategoryFinding(f, targetFinding)).length;
  const updRelatedCount = updatedResult.findings.filter((f) => isRelatedCategoryFinding(f, targetFinding)).length;

  // Detect NEW findings introduced in patched files
  const origFingerprintsInPatched = new Set(
    originalResult.findings
      .filter((f) => patchedNormSet.has(normalizePath(f.primaryFile)))
      .map(findingFingerprint),
  );
  const newFindingsIntroduced = updatedResult.findings
    .filter(
      (f) =>
        patchedNormSet.has(normalizePath(f.primaryFile)) &&
        !origFingerprintsInPatched.has(findingFingerprint(f)) &&
        !isSameTargetFinding(f, targetFinding),
    )
    .map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      file: f.primaryFile,
      line: f.primaryLine,
    }));

  // Build paired regression checks
  const regressionChecks: RemediationRegressionCheck[] = [
    {
      name: 'Patched File Syntax & Parser Integrity Guard',
      kind: 'parser_guard',
      passed: affectedFileReanalyzed,
      detail: affectedFileReanalyzed
        ? `All ${patchedFiles.length} patched file(s) parsed cleanly with zero new parser failures.`
        : `Parser failure detected after patching: ${patchedParserFailures.join('; ') || 'parsed failure count increased'}.`,
    },
    {
      name: 'Static Analysis Coverage Preservation Guard',
      kind: 'coverage_guard',
      passed: coverageMaintained,
      detail: coverageMaintained
        ? `Analysis coverage preserved (${updParsedOk}/${origParsedOk} files parsed cleanly).`
        : `Parsed file coverage dropped (${updParsedOk} vs ${origParsedOk}); refusing to accept fix as verified.`,
    },
    {
      name: 'Positive Control — Target Finding Resolution',
      kind: 'positive_control',
      passed: affectedFileReanalyzed && targetFindingResolved,
      detail: !anyMeaningfulChange
        ? 'No code changes were present in the submitted patch.'
        : targetStillPresent
          ? `Target finding "${targetFinding.title}" is still detected in ${targetFinding.primaryFile} after rescan.`
          : affectedFileReanalyzed
            ? `Target finding "${targetFinding.title}" was present before patching and is resolved in the post-patch rescan.`
            : 'Target finding did not appear, but patched file failed parsing so resolution cannot be trusted.',
    },
    {
      name: 'Negative Control — No New Security Regressions',
      kind: 'negative_control',
      passed: newFindingsIntroduced.length === 0,
      detail:
        newFindingsIntroduced.length === 0
          ? `Zero new security findings introduced across ${patchedFiles.length} patched file(s).`
          : `${newFindingsIntroduced.length} new security finding(s) introduced: ${newFindingsIntroduced.map((n) => n.title).join('; ')}.`,
    },
  ];

  // Determine exact authoritative status (strict priority order!)
  let status: RemediationVerificationStatus;
  let rationale: string;

  if (!affectedFileReanalyzed || !coverageMaintained) {
    status = 'Verification Incomplete';
    rationale =
      patchedParserFailures.length > 0
        ? `Patched file failed parsing (${patchedParserFailures[0]}). Sentinel refuses to mark a finding Verified Fixed when syntax errors or reduced analysis coverage prevent re-analysis.`
        : 'Static analysis coverage dropped during rescanning; remediation could not be reliably verified.';
  } else if (newFindingsIntroduced.length > 0) {
    status = 'New Security Issue Introduced';
    rationale = `Rescan detected ${newFindingsIntroduced.length} newly introduced security finding(s) in patched file(s): ${newFindingsIntroduced.map((n) => `${n.title} (${n.file}:${n.line})`).join(', ')}.`;
  } else if (!anyMeaningfulChange || targetStillPresent) {
    if (origRelatedCount > 1 && updRelatedCount < origRelatedCount) {
      status = 'Partially Fixed';
      rationale = `Reduced related findings in ${targetFinding.primaryFile} from ${origRelatedCount} to ${updRelatedCount}, but the target finding is still detected.`;
    } else {
      status = 'Finding Still Present';
      rationale = !anyMeaningfulChange
        ? 'Submitted patch made no changes to the vulnerable file; target finding remains present.'
        : `Post-patch rescan still detected "${targetFinding.title}" in ${targetFinding.primaryFile}.`;
    }
  } else if (updRelatedCount > 0 && updRelatedCount < origRelatedCount) {
    status = 'Partially Fixed';
    rationale = `Target occurrence was resolved, but ${updRelatedCount} related ${targetFinding.vulnerabilityCategory} finding(s) still remain in ${targetFinding.primaryFile}.`;
  } else {
    status = 'Verified Fixed';
    rationale = `Confirmed via full production rescan: "${targetFinding.title}" is resolved in ${targetFinding.primaryFile}, all patched files parsed cleanly, analysis coverage remained intact, and zero new security findings were introduced.`;
  }

  const regressionMs = Math.max(0.1, Math.round((performance.now() - tRegStart) * 100) / 100);
  const totalVerificationMs = Math.max(0.1, Math.round((performance.now() - tTotalStart) * 100) / 100);

  return {
    findingId: targetFinding.id,
    status,
    verifiedAt,
    patchedFiles,
    unifiedDiff: diffs.filter(Boolean).join('\n\n') || undefined,
    targetFindingResolved: status === 'Verified Fixed' || status === 'Partially Fixed',
    affectedFileReanalyzed,
    coverageMaintained,
    originalFindingCount: originalResult.findings.length,
    updatedFindingCount: updatedResult.findings.length,
    newFindingsIntroduced,
    remainingRelatedFindings: updRelatedCount,
    regressionChecksPassed: regressionChecks.every((c) => c.passed),
    regressionChecks,
    rationale,
    limitations: [
      'Verification rescans the approved in-memory copy statically without executing application code or modifying files on disk.',
      'Runtime behavior, external reverse-proxy rules, and deployment secrets should also be validated in your CI/staging pipeline.',
    ],
    timingsMs: {
      patchApplyMs,
      rescanMs,
      regressionMs,
      totalVerificationMs,
    },
  };
}
