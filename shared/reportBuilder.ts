import { ALL_PERSPECTIVES, SEVERITY_ORDER, THREAT_PERSPECTIVES } from './taxonomy';
import type { Finding, ScanResult } from './types';

/**
 * Strict HTML entity escaping for untrusted source code, filenames, and metadata.
 */
export function escapeHtml(raw: unknown): string {
  const str = typeof raw === 'string' ? raw : raw == null ? '' : String(raw);
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}

/**
 * Defense-in-depth secret redaction for exported reports so raw credentials
 * can never leak into downloaded JSON or HTML artifacts.
 */
export function maskReportSecrets(raw: string): string {
  if (!raw) return raw;
  return raw
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\b(AKIA[0-9A-Z]{16})\b/g, 'AKIA************[REDACTED]')
    .replace(/\b(AIza[0-9A-Za-z\-_]{20,})\b/g, 'AIza****[REDACTED]')
    .replace(/\b(gh[pousr]_[0-9A-Za-z]{20,})\b/g, 'ghp_****[REDACTED]')
    .replace(/\b(sk_(?:live|test)_[0-9A-Za-z]{16,})\b/g, 'sk_****[REDACTED]')
    .replace(/\b(xox[baprs]-[0-9A-Za-z-]{16,})\b/g, 'xox-****[REDACTED]')
    .replace(/\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g, 'eyJ****.[REDACTED_JWT]')
    .replace(
      /((?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*["'`])([^"'`\r\n]{6,})(["'`])/gi,
      (_m, prefix: string, _val: string, quote: string) => `${prefix}[REDACTED]${quote}`,
    );
}

function sanitizeFindingForReport(finding: Finding): Finding {
  return {
    ...finding,
    description: maskReportSecrets(finding.description),
    evidence: finding.evidence.map((ev) => ({
      ...ev,
      snippet: maskReportSecrets(ev.snippet),
      contextBefore: ev.contextBefore?.map((l) => ({ ...l, text: maskReportSecrets(l.text) })),
      contextAfter: ev.contextAfter?.map((l) => ({ ...l, text: maskReportSecrets(l.text) })),
    })),
    taintPath: finding.taintPath?.map((step) => ({
      ...step,
      snippet: maskReportSecrets(step.snippet),
    })),
    technicalExplanation: maskReportSecrets(finding.technicalExplanation),
    userFriendlyExplanation: maskReportSecrets(finding.userFriendlyExplanation),
    attackScenario: maskReportSecrets(finding.attackScenario),
    recommendedRemediation: maskReportSecrets(finding.recommendedRemediation),
    aiEnriched: finding.aiEnriched
      ? {
          ...finding.aiEnriched,
          plainEnglish: maskReportSecrets(finding.aiEnriched.plainEnglish),
          technicalDeepDive: maskReportSecrets(finding.aiEnriched.technicalDeepDive),
          impactSummary: maskReportSecrets(finding.aiEnriched.impactSummary),
          remediationSteps: finding.aiEnriched.remediationSteps.map(maskReportSecrets),
        }
      : undefined,
  };
}

function deduplicateFindingsById(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];
  for (const f of findings) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    unique.push(sanitizeFindingForReport(f));
  }
  return unique;
}

export function buildSafeReportFilename(scan: ScanResult, ext: 'json' | 'html'): string {
  const safeName =
    scan.project.projectName
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .replace(/_{2,}/g, '_')
      .slice(0, 64) || 'project';
  const shortId = scan.scanId.replace(/[^a-zA-Z0-9-]/g, '').slice(0, 8) || 'scan';
  return `sentinel-report-${safeName}-${shortId}.${ext}`;
}

export function buildJsonReportObject(scan: ScanResult) {
  const uniqueFindings = deduplicateFindingsById(scan.findings);
  return {
    schemaVersion: 'sentinel-report-v1',
    generatedBy: 'Sentinel V1 Application Security Intelligence',
    generatedAt: new Date().toISOString(),
    scanId: scan.scanId,
    scanCreatedAt: scan.createdAt,
    scanDate: scan.completedAt,
    scanMode: scan.mode,
    status: scan.status,
    isPartialScan: scan.status !== 'completed',
    durationMs: scan.durationMs,
    project: {
      ...scan.project,
      sourceLabel: maskReportSecrets(scan.project.sourceLabel),
    },
    summary: {
      uniqueTotalFindings: uniqueFindings.length,
      severityBreakdown: scan.severityTotals,
      verificationBreakdown: scan.verificationTotals,
      codeQualitySignalCount: scan.codeQualitySignals.length,
    },
    coverage: scan.coverage,
    enginesExecuted: scan.engines,
    threatClassifications: ALL_PERSPECTIVES.map((id) => ({
      ...scan.perspectives[id],
      name: THREAT_PERSPECTIVES[id].name,
      tier: THREAT_PERSPECTIVES[id].tier,
    })),
    findings: uniqueFindings,
    codeQualitySignals: scan.codeQualitySignals.map((sig) => ({
      ...sig,
      snippet: maskReportSecrets(sig.snippet),
    })),
    knownLimitations: scan.limitations,
  };
}

export function buildJsonReportPayload(scan: ScanResult): string {
  return JSON.stringify(buildJsonReportObject(scan), null, 2);
}

export function buildHtmlReport(scan: ScanResult): string {
  const uniqueFindings = deduplicateFindingsById(scan.findings);
  const isPartial = scan.status !== 'completed';

  const severityRows = SEVERITY_ORDER.map(
    (sev) => `<tr><td>${escapeHtml(sev)}</td><td class="num">${scan.severityTotals[sev] ?? 0}</td></tr>`,
  ).join('');

  const verificationRows = (['Confirmed', 'Strong Evidence', 'Needs Review', 'Not Tested'] as const)
    .map(
      (status) =>
        `<tr><td>${escapeHtml(status)}</td><td class="num">${scan.verificationTotals[status] ?? 0}</td></tr>`,
    )
    .join('');

  const engineRows = scan.engines
    .map(
      (eng) => `<tr>
        <td><strong>${escapeHtml(eng.name)}</strong><div class="muted">${escapeHtml(eng.layer)}</div></td>
        <td><span class="badge badge-${escapeHtml(eng.status)}">${escapeHtml(eng.status)}</span></td>
        <td class="num">${eng.filesAnalyzed}</td>
        <td class="num">${eng.findingsProduced}</td>
        <td>${escapeHtml(eng.notes)}</td>
      </tr>`,
    )
    .join('');

  const perspectiveRows = ALL_PERSPECTIVES.map((id) => {
    const def = THREAT_PERSPECTIVES[id];
    const p = scan.perspectives[id];
    return `<tr>
      <td><strong>${escapeHtml(def.name)}</strong> (${escapeHtml(def.tier)})</td>
      <td class="num">${p.uniqueFindingCount}</td>
      <td>${escapeHtml(p.coverageStatus)}</td>
      <td>${escapeHtml(p.coverageDetail)}</td>
    </tr>`;
  }).join('');

  const findingCards =
    uniqueFindings.length === 0
      ? `<p class="clean">No vulnerabilities detected within the tested static scope. Note: static analysis cannot prove complete security outside evaluated rules and engines.</p>`
      : uniqueFindings
          .map((f) => {
            const ev = f.evidence[0];
            const perspList = f.perspectives
              .map((m) => `${THREAT_PERSPECTIVES[m.perspective].shortName} (${m.categoryCode})`)
              .join(', ');
            const taintHtml =
              f.taintPath && f.taintPath.length > 0
                ? `<div class="taint"><strong>Data-Flow Path:</strong><ol>${f.taintPath
                    .map(
                      (step) =>
                        `<li><span class="role">[${escapeHtml(step.role.toUpperCase())}]</span> ${escapeHtml(step.label)} — <code>${escapeHtml(step.file)}:${step.line}</code></li>`,
                    )
                    .join('')}</ol></div>`
                : '';
            const aiHtml = f.aiEnriched
              ? `<div class="ai-box"><strong>AI-Assisted Context (${escapeHtml(f.aiEnriched.model)}):</strong><p>${escapeHtml(f.aiEnriched.plainEnglish)}</p></div>`
              : '';
            return `<article class="finding">
              <div class="meta">${escapeHtml(f.id)} · <strong>${escapeHtml(f.severity)}</strong> · Confidence: ${escapeHtml(f.confidence)} · Status: ${escapeHtml(f.verificationStatus)}${f.cweId ? ` · ${escapeHtml(f.cweId)}` : ''}${f.owaspCategory ? ` · ${escapeHtml(f.owaspCategory)}` : ''}</div>
              <h3>${escapeHtml(f.title)}</h3>
              <p class="path">Location: <code>${escapeHtml(f.primaryFile)}:${f.primaryLine}</code> · Perspectives: ${escapeHtml(perspList)}</p>
              ${ev ? `<pre><code>${escapeHtml(ev.snippet)}</code></pre>` : ''}
              ${taintHtml}
              <p><strong>Plain-English Summary:</strong> ${escapeHtml(f.userFriendlyExplanation)}</p>
              <p><strong>Technical Detail:</strong> ${escapeHtml(f.technicalExplanation)}</p>
              <p><strong>Potential Impact:</strong> ${escapeHtml(f.potentialImpact)}</p>
              <p><strong>Recommended Remediation:</strong> ${escapeHtml(f.recommendedRemediation)}</p>
              ${aiHtml}
            </article>`;
          })
          .join('\n');

  const limitationsList = scan.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('');
  const partialNotice = isPartial
    ? `<div class="notice"><strong>Partial Scan Disclosure (${escapeHtml(scan.status)}):</strong> One or more optional external engines or taxonomy checks were unavailable or out of scope for this run. Review engine statuses and coverage boundaries below before making release decisions.</div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>Sentinel Security Report — ${escapeHtml(scan.project.projectName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; background:#0B1015; color:#F4F7F6; margin:0; padding:32px; line-height:1.55; }
  .wrap { max-width:980px; margin:0 auto; }
  h1,h2,h3 { font-weight:600; letter-spacing:-0.01em; }
  h2 { margin-top:32px; border-bottom:1px solid #202D35; padding-bottom:8px; }
  .muted { color:#AAB6BC; font-size:13px; }
  .notice { background:#241D12; border:1px solid #E6B96B; color:#F4F7F6; padding:14px 16px; border-radius:8px; margin:18px 0; font-size:13px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin:20px 0 28px; }
  .stat { background:#111920; border:1px solid #202D35; padding:14px 16px; border-radius:8px; }
  .stat .val { font-size:26px; font-weight:700; font-variant-numeric:tabular-nums; margin-top:4px; }
  .split { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:16px; }
  table { width:100%; border-collapse:collapse; margin:14px 0 24px; background:#111920; border:1px solid #202D35; }
  th,td { text-align:left; padding:10px 12px; border-bottom:1px solid #202D35; font-size:13px; vertical-align:top; }
  td.num { font-family:ui-monospace, SFMono-Regular, monospace; font-variant-numeric:tabular-nums; }
  .badge { display:inline-block; padding:2px 8px; border-radius:4px; font-family:ui-monospace, monospace; font-size:11px; text-transform:uppercase; }
  .badge-executed { background:#102922; color:#69DDA5; }
  .badge-partial { background:#2A2213; color:#E6B96B; }
  .badge-unavailable, .badge-skipped { background:#1A232B; color:#AAB6BC; }
  .badge-failed { background:#2C1417; color:#EF7777; }
  .finding { background:#111920; border:1px solid #202D35; border-radius:8px; padding:18px; margin-bottom:14px; }
  .meta { font-family:ui-monospace, SFMono-Regular, monospace; font-size:12px; color:#AAB6BC; margin-bottom:6px; }
  .path { font-size:13px; color:#AAB6BC; }
  pre { background:#0B1015; border:1px solid #202D35; padding:10px 12px; overflow-x:auto; border-radius:6px; font-size:12px; white-space:pre-wrap; word-break:break-word; }
  code { font-family:ui-monospace, SFMono-Regular, monospace; color:#69DDA5; }
  .taint { background:#0E151B; border:1px solid #202D35; border-radius:6px; padding:10px 14px; margin:10px 0; font-size:12px; }
  .taint ol { margin:6px 0 0 18px; padding:0; }
  .role { font-family:ui-monospace, monospace; color:#83B8EC; }
  .ai-box { background:#0E171D; border-left:3px solid #83B8EC; padding:10px 14px; margin-top:12px; font-size:13px; }
  .clean { background:#111920; border:1px solid #69DDA5; padding:16px; border-radius:8px; color:#69DDA5; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>Sentinel Security Analysis Report</h1>
    <p class="muted">Project: <strong>${escapeHtml(scan.project.projectName)}</strong> · Source: ${escapeHtml(maskReportSecrets(scan.project.sourceLabel))} · Mode: ${escapeHtml(scan.mode)} · Status: ${escapeHtml(scan.status)} · Scan ID: ${escapeHtml(scan.scanId)} · Completed: ${escapeHtml(scan.completedAt)}</p>
    ${partialNotice}
    <div class="grid">
      <div class="stat"><div class="muted">Unique Findings</div><div class="val">${uniqueFindings.length}</div></div>
      <div class="stat"><div class="muted">Critical</div><div class="val" style="color:#EF7777">${scan.severityTotals.Critical ?? 0}</div></div>
      <div class="stat"><div class="muted">High</div><div class="val" style="color:#E6B96B">${scan.severityTotals.High ?? 0}</div></div>
      <div class="stat"><div class="muted">Engines Full / Total</div><div class="val" style="color:${scan.coverage.engineExecution.unavailableEngines > 0 || scan.coverage.engineExecution.partialEngines > 0 ? '#E6B96B' : '#69DDA5'}">${scan.coverage.engineExecution.executedEngines} / ${scan.coverage.engineExecution.totalEngines}</div></div>
    </div>

    <h2>Honest Security Coverage Breakdown</h2>
    <table>
      <thead><tr><th>Dimension</th><th>Metric</th><th>Details</th></tr></thead>
      <tbody>
        <tr><td>File Processing</td><td class="num">${scan.coverage.fileProcessing.supportedFilesAnalyzed} / ${scan.coverage.fileProcessing.totalFilesSeen}</td><td>${scan.coverage.fileProcessing.skippedFiles} skipped · ${scan.coverage.fileProcessing.unsupportedFiles} unsupported language files</td></tr>
        <tr><td>Engine Execution</td><td class="num">${scan.coverage.engineExecution.executedEngines} / ${scan.coverage.engineExecution.totalEngines}</td><td>${scan.coverage.engineExecution.partialEngines} partial · ${scan.coverage.engineExecution.unavailableEngines} unavailable · ${scan.coverage.engineExecution.failedEngines} failed</td></tr>
        <tr><td>Security Checks</td><td class="num">${scan.coverage.securityChecks.executedChecks} / ${scan.coverage.securityChecks.applicableChecks}</td><td>${escapeHtml(scan.coverage.securityChecks.denominatorLabel)} (${scan.coverage.securityChecks.triggeredChecks} triggered, ${scan.coverage.securityChecks.passedChecks} passed, ${scan.coverage.securityChecks.notTestedChecks} not tested)</td></tr>
      </tbody>
    </table>

    <h2>Detection Engine Availability &amp; Execution</h2>
    <table>
      <thead><tr><th>Engine</th><th>Status</th><th>Files</th><th>Raw Findings</th><th>Notes</th></tr></thead>
      <tbody>${engineRows}</tbody>
    </table>

    <div class="split">
      <div>
        <h2>Severity Distribution</h2>
        <table><thead><tr><th>Severity</th><th>Unique Count</th></tr></thead><tbody>${severityRows}</tbody></table>
      </div>
      <div>
        <h2>Verification Breakdown</h2>
        <table><thead><tr><th>Verification Status</th><th>Unique Count</th></tr></thead><tbody>${verificationRows}</tbody></table>
      </div>
    </div>

    <h2>Six Threat Perspectives</h2>
    <p class="muted">A single vulnerability may affect multiple threat perspectives. Global totals always count unique findings once.</p>
    <table><thead><tr><th>Perspective</th><th>Associated Findings</th><th>Coverage Status</th><th>Scope Detail</th></tr></thead><tbody>${perspectiveRows}</tbody></table>

    <h2>Unique Findings Registry (${uniqueFindings.length})</h2>
    ${findingCards}

    <h2>Known Limitations &amp; Coverage Boundaries</h2>
    <ul>${limitationsList}</ul>
  </div>
</body>
</html>`;
}
