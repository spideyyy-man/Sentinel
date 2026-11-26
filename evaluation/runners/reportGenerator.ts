import fs from 'fs';
import path from 'path';
import type {
  AcquisitionManifest,
  EvaluationRunReport,
  RegressionComparisonReport,
} from '../types';

function csvEscape(val: unknown): string {
  const s = String(val ?? '');
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildFindingsCsv(report: EvaluationRunReport): string {
  const headers = [
    'dataset',
    'repository',
    'commit_sha',
    'ground_truth_status',
    'finding_id',
    'severity',
    'confidence',
    'verification_status',
    'category',
    'cwe_id',
    'file',
    'line',
    'title',
    'evidence_snippet',
    'fingerprint',
  ];
  const rows: string[] = [headers.join(',')];

  for (const repo of report.repositories) {
    for (const f of repo.findings) {
      const snippet = (f.evidence[0]?.snippet || '').replace(/\r?\n/g, ' ').slice(0, 200);
      rows.push(
        [
          repo.dataset,
          repo.repository,
          repo.commitSha,
          repo.groundTruthStatus,
          f.id,
          f.severity,
          f.confidence,
          f.verificationStatus,
          f.vulnerabilityCategory,
          f.cweId || '',
          f.primaryFile,
          f.primaryLine,
          f.title,
          snippet,
          f.fingerprint,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
  }
  return rows.join('\n') + '\n';
}

function buildBenchmarkCsv(report: EvaluationRunReport): string {
  const headers = [
    'source',
    'id',
    'repository_or_category',
    'title',
    'kind_or_complexity',
    'support_status',
    'classification',
    'matched_locations',
    'notes',
  ];
  const rows: string[] = [headers.join(',')];

  for (const c of report.syntheticMetrics.cases) {
    const locs =
      c.matchedFindings.length > 0
        ? c.matchedFindings.map((m) => `${m.file}:${m.line}`).join('; ')
        : c.unexpectedFindings.map((m) => `unexpected:${m.file}:${m.line}`).join('; ');
    rows.push(
      [
        'synthetic_fixture',
        c.fixtureId,
        `${c.category} / ${c.subcategory}`,
        c.title,
        c.complexity,
        c.supportStatus,
        c.classification,
        locs,
        c.notes,
      ]
        .map(csvEscape)
        .join(','),
    );
  }

  for (const b of report.benchmarkMetrics.outcomes) {
    rows.push(
      [
        'official_benchmark',
        b.caseId,
        b.repository,
        b.title,
        b.kind,
        b.supportStatus,
        b.classification,
        b.matchedLocations.join('; '),
        b.notes,
      ]
        .map(csvEscape)
        .join(','),
    );
  }

  return rows.join('\n') + '\n';
}

function buildLimitationsMd(report: EvaluationRunReport): string {
  const lines: string[] = [
    `# Sentinel Evaluation Lab — Limitations & Methodological Boundaries`,
    ``,
    `- **Run ID**: \`${report.runId}\``,
    `- **Profile**: \`${report.profile}\``,
    `- **Random Seed**: \`${report.randomSeed}\``,
    `- **Generated At**: ${report.completedAt}`,
    ``,
    `## 1. Execution & Safety Boundaries`,
    `- **Static Analysis Only**: Sentinel never executes downloaded repositories, \`npm install\`, lifecycle hooks, build scripts, or repository test suites.`,
    `- **Dynamic Analysis Status**: ${report.dynamicAnalysisStatus.executed ? 'Executed in isolated container' : `Not executed — ${report.dynamicAnalysisStatus.reason}`}`,
    ``,
    `## 2. Independent External Tool Availability`,
  ];

  for (const t of report.externalToolAvailability) {
    lines.push(
      `- **${t.name}** (\`${t.id}\`): **${t.available ? `Available (${t.version})` : 'UNAVAILABLE'}** — ${
        t.available ? `Path: \`${t.binaryPath}\`` : `Install: \`${t.installHint}\` (${t.windowsNotes})`
      }`,
    );
  }

  lines.push(
    ``,
    `## 3. Ground-Truth Methodology Honesty`,
    `- **Synthetic Corpus**: Controlled positive/negative fixtures have verified ground truth; Precision, Recall, F1, Specificity, FPR, and FNR are calculated strictly on **supported** fixtures, with unsupported categories (e.g., LDAP injection, SSTI) excluded and reported separately.`,
    `- **Official Benchmarks**: Ground-truth items are explicitly classified into \`static_detectable\`, \`runtime_only\`, \`config_deployment\`, \`business_logic\`, and \`unsupported\` (e.g., Java/PHP/Go/Python). Unsupported and non-statically-evaluable items are **never** counted as Sentinel false negatives.`,
    `- **Randomly Sampled Real-World GitHub Repositories**: Treated strictly as an **unverified discovery dataset**. Findings are reported as **candidates requiring human review**; no false-positive or false-negative percentages are fabricated for unverified repositories.`,
    ``,
    `## 4. Run-Specific Limitations Observed`,
  );

  for (const lim of report.limitations) {
    lines.push(`- ${lim}`);
  }

  return lines.join('\n') + '\n';
}

function buildSummaryMd(report: EvaluationRunReport): string {
  const sm = report.syntheticMetrics.overallSupported;
  const bm = report.benchmarkMetrics.overallSupportedStatic;
  const benchRepos = report.repositories.filter((r) => r.dataset === 'benchmark');
  const randomRepos = report.repositories.filter((r) => r.dataset === 'random');
  const targetedRepos = report.repositories.filter((r) => r.dataset === 'targeted');

  const lines: string[] = [
    `# Sentinel Security Evaluation Lab Report — ${report.label}`,
    ``,
    `- **Run ID**: \`${report.runId}\``,
    `- **Profile**: \`${report.profile}\``,
    `- **Random Seed**: \`${report.randomSeed}\``,
    `- **Runtime**: Node ${report.nodeVersion} on ${report.platform}`,
    `- **Duration**: ${report.totalDurationMs} ms (Total scan time: ${report.operationalStats.totalScanDurationMs} ms, Peak RSS: ${Math.round(report.operationalStats.peakRssBytes / (1024 * 1024))} MB)`,
    `- **Crashes / Timeouts**: ${report.operationalStats.crashes} / ${report.operationalStats.timeouts}`,
    ``,
    `## 1. Controlled Synthetic Corpus Metrics (Verified Ground Truth — Supported Scope Only)`,
    ``,
    `> Methodology: Evaluated across **${report.syntheticMetrics.supportedFixtures} supported fixtures** (${report.syntheticMetrics.unsupportedFixtures} explicitly unsupported fixtures excluded from FN/FP).`,
    ``,
    `| Metric | Value |`,
    `|---|---|`,
    `| True Positives (TP) | ${sm.tp} |`,
    `| False Positives (FP) | ${sm.fp} |`,
    `| True Negatives (TN) | ${sm.tn} |`,
    `| False Negatives (FN) | ${sm.fn} |`,
    `| Unsupported Excluded | ${sm.unsupportedExcluded} |`,
    `| **Precision** \`TP/(TP+FP)\` | **${sm.precisionDisplay}** |`,
    `| **Recall** \`TP/(TP+FN)\` | **${sm.recallDisplay}** |`,
    `| **F1 Score** | **${sm.f1Display}** |`,
    `| **Specificity** \`TN/(TN+FP)\` | ${sm.specificityDisplay} |`,
    `| **False Positive Rate** | ${sm.fprDisplay} |`,
    `| **False Negative Rate** | ${sm.fnrDisplay} |`,
    ``,
    `### Synthetic Metrics by Category`,
    `| Category | Supported | Unsupported | TP | FP | TN | FN | Precision | Recall | F1 |`,
    `|---|---:|---:|---:|---:|---:|---:|---|---|---|`,
  ];

  for (const cat of report.coverageByCategory) {
    lines.push(
      `| ${cat.category} | ${cat.supportedFixtures} | ${cat.unsupportedFixtures} | ${cat.tp} | ${cat.fp} | ${cat.tn} | ${cat.fn} | ${cat.metrics.precisionDisplay} | ${cat.metrics.recallDisplay} | ${cat.metrics.f1Display} |`,
    );
  }

  lines.push(
    ``,
    `## 2. Official Known-Vulnerable Benchmark Results`,
    ``,
    `> Methodology: **${report.benchmarkMetrics.staticSupportedCases}** statically detectable supported benchmark cases evaluated (**${report.benchmarkMetrics.excludedNonStaticOrUnsupportedCases}** runtime-only / business-logic / unsupported-language cases excluded from FN).`,
    ``,
    `- **Static Supported Benchmark Recall**: **${bm.recallDisplay}** (TP=${bm.tp}, FN=${bm.fn}, Excluded=${bm.unsupportedExcluded})`,
    ``,
    `| Repository | Commit SHA | Language | Files Analyzed / Discovered | Unique Findings | Duration (ms) | Security Test Artifacts |`,
    `|---|---|---|---:|---:|---:|---:|`,
  );

  for (const r of [...benchRepos, ...targetedRepos]) {
    lines.push(
      `| ${r.repository} | \`${r.commitSha.slice(0, 10) || 'N/A'}\` | ${r.language} | ${r.filesAnalyzed} / ${r.filesDiscovered} | ${r.uniqueFindingsCount} | ${r.scanDurationMs} | ${r.securityTestInventory?.totalArtifacts ?? 0} |`,
    );
  }

  if (report.benchmarkMetrics.outcomes.length > 0) {
    lines.push(
      ``,
      `### Benchmark Ground-Truth Case Breakdown`,
      `| Case ID | Repository | Category | Kind | Classification | Matched Location(s) | Notes |`,
      `|---|---|---|---|---|---|---|`,
    );
    for (const o of report.benchmarkMetrics.outcomes) {
      lines.push(
        `| ${o.caseId} | ${o.repository} | ${o.category} | ${o.kind} | **${o.classification}** | ${o.matchedLocations.slice(0, 2).join(', ') || '—'} | ${o.notes.replace(/\|/g, '\\|')} |`,
      );
    }
  }

  lines.push(
    ``,
    `## 3. Randomly Sampled Real-World GitHub Repositories (Candidates Requiring Review)`,
    ``,
    `> **Important**: Random repositories have **no verified ground truth**. Findings below are **candidates requiring manual triage**—false-positive and false-negative rates are intentionally NOT computed on unverified repositories.`,
    ``,
    `| Repository | Commit SHA | Language | Stars | Size (KB) | Files Analyzed / Discovered | Candidate Findings (C/H/M/L) | Duration (ms) | Security Tests Found |`,
    `|---|---|---|---:|---:|---:|---|---:|---:|`,
  );

  for (const r of randomRepos) {
    const sev = `${r.severityTotals.Critical}/${r.severityTotals.High}/${r.severityTotals.Medium}/${r.severityTotals.Low}`;
    lines.push(
      `| ${r.repository} | \`${r.commitSha.slice(0, 10) || 'N/A'}\` | ${r.language} | ${r.stars} | ${r.sizeKb} | ${r.filesAnalyzed} / ${r.filesDiscovered} | ${r.uniqueFindingsCount} (${sev}) | ${r.scanDurationMs} | ${r.securityTestInventory?.totalArtifacts ?? 0} |`,
    );
  }

  lines.push(
    ``,
    `## 4. Independent Security Tool Comparison`,
    ``,
    `| Tool | Availability | Version / Install Requirement |`,
    `|---|---|---|`,
  );
  for (const t of report.externalToolAvailability) {
    lines.push(
      `| ${t.name} | ${t.available ? 'Available' : 'Unavailable'} | ${t.available ? t.version || 'installed' : t.installHint} |`,
    );
  }

  lines.push(
    ``,
    `## 5. Prioritized Weaknesses & Next Engineering Actions`,
    ``,
  );
  if (report.prioritizedWeaknesses.length === 0) {
    lines.push(`No verified FN/FP weaknesses observed on the supported evaluation scope in this run.`);
  } else {
    for (const w of report.prioritizedWeaknesses.slice(0, 20)) {
      lines.push(
        `${w.rank}. **[${w.impact}] ${w.area}**`,
        `   - **Evidence**: ${w.evidence}`,
        `   - **Action**: ${w.recommendedAction}`,
      );
    }
  }

  lines.push(
    ``,
    `## 6. Evidence & Remediation Quality`,
    ``,
  );
  const totalRepoFindings = report.repositories.reduce((s, r) => s + r.uniqueFindingsCount, 0);
  const withEvidence = report.repositories.reduce((s, r) => s + r.findingsWithUsableEvidence, 0);
  const withRemediation = report.repositories.reduce(
    (s, r) => s + r.findingsWithActionableRemediation,
    0,
  );
  lines.push(
    `- Total unique repository findings: **${totalRepoFindings}**`,
    `- Findings with usable source file/line/snippet evidence: **${withEvidence} / ${totalRepoFindings}**`,
    `- Findings with actionable remediation guidance: **${withRemediation} / ${totalRepoFindings}**`,
  );

  return lines.join('\n') + '\n';
}

export function writeEvaluationReportBundle(options: {
  outputDir: string;
  report: EvaluationRunReport;
  manifest: AcquisitionManifest;
  executionLogs: string[];
}): string[] {
  const { outputDir, report, manifest, executionLogs } = options;
  fs.mkdirSync(outputDir, { recursive: true });

  const externalComparison = {
    runId: report.runId,
    generatedAt: report.completedAt,
    toolAvailability: report.externalToolAvailability,
    perRepositoryComparison: report.repositories.map((r) => ({
      repository: r.repository,
      commitSha: r.commitSha,
      sentinelUniqueFindings: r.uniqueFindingsCount,
      externalTools: (r.externalToolResults || []).map((t) => ({
        toolId: t.toolId,
        status: t.status,
        durationMs: t.durationMs,
        findingsCount: t.findings.length,
        notes: t.notes,
        sampleFindings: t.findings.slice(0, 20),
      })),
    })),
  };

  const coverageJson = {
    runId: report.runId,
    profile: report.profile,
    byCategory: report.coverageByCategory,
    byTechnology: report.coverageByTechnology,
    syntheticByComplexity: report.syntheticMetrics.byComplexity,
  };

  const filesToWrite: [string, string][] = [
    ['summary.md', buildSummaryMd(report)],
    ['results.json', JSON.stringify(report, null, 2)],
    ['repository-manifest.json', JSON.stringify(manifest, null, 2)],
    ['findings.csv', buildFindingsCsv(report)],
    ['benchmark-results.csv', buildBenchmarkCsv(report)],
    ['vulnerability-coverage.json', JSON.stringify(coverageJson, null, 2)],
    ['external-tool-comparison.json', JSON.stringify(externalComparison, null, 2)],
    ['execution-log.txt', executionLogs.join('\n') + '\n'],
    ['limitations.md', buildLimitationsMd(report)],
  ];

  const written: string[] = [];
  for (const [name, content] of filesToWrite) {
    const target = path.join(outputDir, name);
    fs.writeFileSync(target, content, 'utf8');
    written.push(target);
  }

  // Update latest pointer file for `sentinel eval --report latest`
  const latestPtr = path.join(path.dirname(outputDir), 'LATEST_RUN.txt');
  fs.writeFileSync(latestPtr, report.runId + '\n', 'utf8');

  return written;
}

export function writeRegressionReport(
  outputDir: string,
  diff: RegressionComparisonReport,
): { mdPath: string; jsonPath: string } {
  fs.mkdirSync(outputDir, { recursive: true });
  const jsonPath = path.join(outputDir, 'regression-diff.json');
  const mdPath = path.join(outputDir, 'regression-report.md');

  const fmtPct = (v: number | null) => (v === null ? 'N/A' : `${(v * 100).toFixed(1)}%`);
  const fmtDelta = (n: number) => (n > 0 ? `+${n}` : `${n}`);

  const m = diff.matchedSyntheticDelta;
  const lines: string[] = [
    `# Sentinel Before/After Regression Report`,
    ``,
    `- **Baseline Run**: \`${diff.baselineRunId}\` (seed: \`${diff.baselineSeed}\`)`,
    `- **Candidate Run**: \`${diff.candidateRunId}\` (seed: \`${diff.candidateSeed}\`, same seed: ${diff.sameSeed ? 'YES' : 'NO'})`,
    `- **Compared At**: ${diff.comparedAt}`,
    ``,
    `## 1. Matched-Fixture Synthetic Comparison (Exact Same ${m.matchedSupportedCases} Supported Cases, ${m.matchedUnsupportedExcluded} Unsupported Excluded)`,
    ...(m.corpusSizeMismatchWarning ? [`> **Integrity Notice**: ${m.corpusSizeMismatchWarning}`, ``] : []),
    `| Metric | Before (Matched) | After (Matched) | Delta |`,
    `|---|---:|---:|---:|`,
    `| True Positives (TP) | ${m.before.tp} | ${m.after.tp} | **${fmtDelta(m.tpDelta)}** |`,
    `| False Positives (FP) | ${m.before.fp} | ${m.after.fp} | **${fmtDelta(m.fpDelta)}** |`,
    `| True Negatives (TN) | ${m.before.tn} | ${m.after.tn} | **${fmtDelta(m.tnDelta)}** |`,
    `| False Negatives (FN) | ${m.before.fn} | ${m.after.fn} | **${fmtDelta(m.fnDelta)}** |`,
    `| Precision | ${fmtPct(m.before.precision)} | ${fmtPct(m.after.precision)} | — |`,
    `| Recall | ${fmtPct(m.before.recall)} | ${fmtPct(m.after.recall)} | — |`,
    `| F1 Score | ${fmtPct(m.before.f1)} | ${fmtPct(m.after.f1)} | — |`,
    `| Specificity | ${fmtPct(m.before.specificity)} | ${fmtPct(m.after.specificity)} | — |`,
    ``,
    `- **Matched Newly Detected**: ${m.newlyDetectedFixtures.join(', ') || 'None'}`,
    `- **Matched Regressions (Newly Missed)**: ${m.newlyMissedFixtures.join(', ') || 'None'}`,
    `- **Matched Newly Introduced FPs**: ${m.newlyIntroducedFpFixtures.join(', ') || 'None'}`,
    `- **Matched Eliminated FPs**: ${m.eliminatedFpFixtures.join(', ') || 'None'}`,
    `- **Candidate-Only Added Fixtures (${m.candidateOnlyFixtureIds.length})**: ${m.candidateOnlyFixtureIds.join(', ') || 'None'}`,
    `- **Baseline-Only Removed Fixtures (${m.baselineOnlyFixtureIds.length})**: ${m.baselineOnlyFixtureIds.join(', ') || 'None'}`,
    ``,
    `## 2. Unmatched Full-Corpus Totals (Informational Only When Corpus Sizes Differ)`,
    `| Metric | Before | After | Delta |`,
    `|---|---|---|---|`,
    `| True Positives (TP) | — | — | **${fmtDelta(diff.syntheticDelta.tpDelta)}** |`,
    `| False Positives (FP) | — | — | **${fmtDelta(diff.syntheticDelta.fpDelta)}** |`,
    `| True Negatives (TN) | — | — | **${fmtDelta(diff.syntheticDelta.tnDelta)}** |`,
    `| False Negatives (FN) | — | — | **${fmtDelta(diff.syntheticDelta.fnDelta)}** |`,
    `| Precision | ${fmtPct(diff.syntheticDelta.precisionBefore)} | ${fmtPct(diff.syntheticDelta.precisionAfter)} | — |`,
    `| Recall | ${fmtPct(diff.syntheticDelta.recallBefore)} | ${fmtPct(diff.syntheticDelta.recallAfter)} | — |`,
    `| F1 Score | ${fmtPct(diff.syntheticDelta.f1Before)} | ${fmtPct(diff.syntheticDelta.f1After)} | — |`,
    ``,
    `## 3. Official Benchmark Delta`,
    `- **Benchmark TP Delta**: **${fmtDelta(diff.benchmarkDelta.tpDelta)}**`,
    `- **Benchmark FN Delta**: **${fmtDelta(diff.benchmarkDelta.fnDelta)}**`,
    `- **Newly Detected Benchmark Cases**: ${diff.benchmarkDelta.newlyDetectedCases.join(', ') || 'None'}`,
    `- **Newly Missed Benchmark Cases (Regressions)**: ${diff.benchmarkDelta.newlyMissedCases.join(', ') || 'None'}`,
    ``,
    `## 4. Repository-by-Repository Diff (Exact Same Commits)`,
    `| Repository | Same Commit SHA | Findings Before | Findings After | Delta | Duration Before (ms) | Duration After (ms) |`,
    `|---|---|---:|---:|---:|---:|---:|`,
  ];

  for (const r of diff.repositoryDeltas) {
    lines.push(
      `| ${r.repository} | ${r.sameCommitSha ? `YES (\`${r.baselineSha.slice(0, 8)}\`)` : `NO (\`${r.baselineSha.slice(0, 8)}\` -> \`${r.candidateSha.slice(0, 8)}\`)`} | ${r.findingsBefore} | ${r.findingsAfter} | ${fmtDelta(r.findingsAfter - r.findingsBefore)} | ${r.durationBeforeMs} | ${r.durationAfterMs} |`,
    );
  }

  lines.push(
    ``,
    `## 4. Performance Delta`,
    `- Total Scan Duration Before: **${diff.performanceDelta.totalScanDurationBeforeMs} ms**`,
    `- Total Scan Duration After: **${diff.performanceDelta.totalScanDurationAfterMs} ms**`,
    `- Delta: **${fmtDelta(diff.performanceDelta.durationDeltaMs)} ms**`,
  );

  fs.writeFileSync(jsonPath, JSON.stringify(diff, null, 2), 'utf8');
  fs.writeFileSync(mdPath, lines.join('\n') + '\n', 'utf8');

  return { mdPath, jsonPath };
}
