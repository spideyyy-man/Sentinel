import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Code2,
  ExternalLink,
  GitCommitHorizontal,
  Loader2,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import {
  CONFIDENCE_META,
  SEVERITY_META,
  THREAT_PERSPECTIVES,
  VERIFICATION_STATUS_META,
} from '../../shared/taxonomy';
import type { Finding, ScanResult, ThreatPerspectiveId } from '../../shared/types';

interface FindingDetailScreenProps {
  scan: ScanResult;
  finding: Finding;
  sourcePerspective: ThreatPerspectiveId | null;
  onBackOverview: () => void;
  onBackPerspective: (id: ThreatPerspectiveId) => void;
  onSelectFinding: (finding: Finding) => void;
  onEnrichFinding: (findingId: string) => Promise<void>;
}

export const FindingDetailScreen: React.FC<FindingDetailScreenProps> = ({
  scan,
  finding,
  sourcePerspective,
  onBackOverview,
  onBackPerspective,
  onSelectFinding,
  onEnrichFinding,
}) => {
  const [enrichLoading, setEnrichLoading] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  const sevMeta = SEVERITY_META[finding.severity];
  const verMeta = VERIFICATION_STATUS_META[finding.verificationStatus];
  const confMeta = CONFIDENCE_META[finding.confidence];

  const relatedFindings = finding.relatedFindingIds
    .map((id) => scan.findings.find((f) => f.id === id))
    .filter((f): f is Finding => Boolean(f));

  const uniquePerspectives = Array.from(new Set(finding.perspectives.map((m) => m.perspective)));

  const handleRequestGemini = async () => {
    setEnrichError(null);
    setEnrichLoading(true);
    try {
      await onEnrichFinding(finding.id);
    } catch (err) {
      setEnrichError(
        err instanceof Error
          ? err.message
          : 'Unable to fetch Gemini explanation. Deterministic analysis remains available below.',
      );
    } finally {
      setEnrichLoading(false);
    }
  };

  return (
    <main className="relative z-10 mx-auto w-full max-w-5xl px-4 py-6 sm:px-6 lg:px-8 space-y-6">
      {/* Navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          {sourcePerspective && (
            <button
              type="button"
              onClick={() => onBackPerspective(sourcePerspective)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#F4F7F6]/12 bg-[#111920]/90 px-3.5 py-2 text-xs font-medium text-[#F4F7F6] hover:bg-[#19242C] whitespace-nowrap cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back to {THREAT_PERSPECTIVES[sourcePerspective].name}
            </button>
          )}
          <button
            type="button"
            onClick={onBackOverview}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#F4F7F6]/10 bg-[#0B1015]/80 px-3 py-2 text-xs font-medium text-[#AAB6BC] hover:text-[#F4F7F6] whitespace-nowrap cursor-pointer"
          >
            Security Overview
          </button>
        </div>

        <span className="font-mono text-xs text-[#AAB6BC]">
          Unique Registry ID: <strong className="text-[#F4F7F6]">{finding.id}</strong>
        </span>
      </div>

      {/* Primary Header & Classification Metadata */}
      <section className="sentinel-glass rounded-xl p-6 space-y-5">
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs">
            <span className="font-semibold" style={{ color: sevMeta.color }}>
              [{sevMeta.marker}] {finding.severity} Severity
            </span>
            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
            <span className="text-[#F4F7F6]">{confMeta.label}</span>
            <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
            <span style={{ color: verMeta.color }}>Status: {finding.verificationStatus}</span>
            {finding.cweId && (
              <>
                <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                <span className="text-[#83B8EC]">{finding.cweId}</span>
              </>
            )}
            {finding.owaspCategory && (
              <>
                <span aria-hidden="true" className="text-[#AAB6BC]/40">·</span>
                <span className="text-[#AAB6BC]">{finding.owaspCategory}</span>
              </>
            )}
          </div>

          <h1 className="font-display text-2xl sm:text-3xl font-semibold text-[#F4F7F6] leading-tight">
            {finding.title}
          </h1>

          <p className="text-sm leading-relaxed text-[#AAB6BC]">{finding.description}</p>
        </div>

        {/* Key Technical Facts Grid */}
        <div className="grid grid-cols-1 gap-4 border-t border-[#F4F7F6]/[0.08] pt-4 sm:grid-cols-3 text-xs">
          <div className="space-y-1">
            <p className="font-mono text-[11px] text-[#AAB6BC]">Affected Location</p>
            <p className="font-mono text-[#69DDA5] break-all">
              {finding.primaryFile}:{finding.primaryLine}
            </p>
            <p className="text-[#AAB6BC]">
              Component: {finding.affectedComponents.join(', ')}
            </p>
          </div>

          <div className="space-y-1">
            <p className="font-mono text-[11px] text-[#AAB6BC]">Verification Rationale</p>
            <p className="text-[#F4F7F6] font-medium">{finding.verificationStatus}</p>
            <p className="text-[#AAB6BC] leading-relaxed">{finding.verificationRationale}</p>
          </div>

          <div className="space-y-1">
            <p className="font-mono text-[11px] text-[#AAB6BC]">Detected By</p>
            <p className="text-[#F4F7F6]">{finding.detectionMethods.join(' + ')}</p>
            <p className="text-[#AAB6BC]">{confMeta.description}</p>
          </div>
        </div>

        {/* Mapped Threat Perspectives (Clickable) */}
        <div className="border-t border-[#F4F7F6]/[0.08] pt-4 space-y-2">
          <p className="font-mono text-[11px] text-[#AAB6BC]">
            Affected Threat Perspectives (counted once globally)
          </p>
          <div className="flex flex-wrap gap-2">
            {uniquePerspectives.map((pId) => {
              const codes = finding.perspectives
                .filter((m) => m.perspective === pId)
                .map((m) => m.categoryCode)
                .join(', ');
              return (
                <button
                  key={pId}
                  type="button"
                  onClick={() => onBackPerspective(pId)}
                  className="rounded-md border border-[#F4F7F6]/12 bg-[#0B1015]/75 px-3 py-1.5 text-xs text-[#F4F7F6] transition-colors hover:border-[#69DDA5]/50 cursor-pointer"
                >
                  <span className="font-medium">{THREAT_PERSPECTIVES[pId].name}</span>
                  <span className="ml-2 font-mono text-[11px] text-[#AAB6BC]">{codes}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Captured Source Code Evidence + Source-to-Sink Trace */}
      <section className="sentinel-glass rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Code2 className="h-4 w-4 text-[#69DDA5]" aria-hidden="true" />
            <h2 className="font-display text-lg font-semibold text-[#F4F7F6]">
              Captured Source Code Evidence
            </h2>
          </div>
          <span className="font-mono text-[11px] text-[#AAB6BC]">
            Actual code from submitted project · Sensitive literals masked
          </span>
        </div>

        <div className="space-y-4">
          {finding.evidence.map((ev, idx) => (
            <div
              key={`${ev.file}-${ev.line}-${idx}`}
              className="overflow-hidden rounded-lg border border-[#F4F7F6]/10 bg-[#0B1015]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#F4F7F6]/[0.07] bg-[#111920] px-4 py-2 font-mono text-xs">
                <span className="text-[#F4F7F6]">
                  {ev.file} <span className="text-[#69DDA5]">line {ev.line}</span>
                </span>
                <span className="text-[11px] text-[#AAB6BC]">{ev.engine}</span>
              </div>
              <div className="overflow-x-auto py-2 font-mono text-xs leading-6">
                {ev.contextBefore?.map((c) => (
                  <div key={`b-${c.line}`} className="flex px-4 text-[#AAB6BC]/65">
                    <span className="w-10 select-none text-right pr-4 tabular-nums">{c.line}</span>
                    <span className="whitespace-pre">{c.text}</span>
                  </div>
                ))}
                <div
                  className="flex px-4 font-medium text-[#F4F7F6]"
                  style={{ backgroundColor: sevMeta.bg }}
                >
                  <span
                    className="w-10 select-none text-right pr-4 tabular-nums font-semibold"
                    style={{ color: sevMeta.color }}
                  >
                    {ev.line}
                  </span>
                  <span className="whitespace-pre">{ev.snippet}</span>
                </div>
                {ev.contextAfter?.map((c) => (
                  <div key={`a-${c.line}`} className="flex px-4 text-[#AAB6BC]/65">
                    <span className="w-10 select-none text-right pr-4 tabular-nums">{c.line}</span>
                    <span className="whitespace-pre">{c.text}</span>
                  </div>
                ))}
              </div>
              {ev.note && (
                <p className="border-t border-[#F4F7F6]/[0.06] bg-[#111920]/70 px-4 py-1.5 font-mono text-[11px] text-[#AAB6BC]">
                  Note: {ev.note}
                </p>
              )}
            </div>
          ))}
        </div>

        {/* Source-to-Sink Data-Flow Trace */}
        {finding.taintPath && finding.taintPath.length > 0 && (
          <div className="space-y-3 border-t border-[#F4F7F6]/[0.08] pt-5">
            <div className="flex items-center gap-2">
              <GitCommitHorizontal className="h-4 w-4 text-[#E6B96B]" aria-hidden="true" />
              <h3 className="font-display text-sm font-semibold text-[#F4F7F6]">
                Source-to-Sink Data-Flow Pathway
              </h3>
            </div>
            <ol className="space-y-2">
              {finding.taintPath.map((step, i) => {
                const roleColor =
                  step.role === 'source'
                    ? '#83B8EC'
                    : step.role === 'sink'
                      ? '#EF7777'
                      : '#E6B96B';
                return (
                  <li
                    key={`${step.role}-${step.line}-${i}`}
                    className="rounded-lg border border-[#F4F7F6]/[0.08] bg-[#0B1015]/80 px-4 py-2.5 text-xs space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                      <span className="font-semibold uppercase" style={{ color: roleColor }}>
                        {i + 1}. {step.role}: {step.label}
                      </span>
                      <span className="text-[#AAB6BC]">
                        {step.file}:{step.line}
                      </span>
                    </div>
                    <code className="block font-mono text-[11px] text-[#F4F7F6]/90 overflow-x-auto">
                      {step.snippet}
                    </code>
                  </li>
                );
              })}
            </ol>
          </div>
        )}
      </section>

      {/* Plain-English + Technical Explanations (+ Optional Gemini Enrichment) */}
      <section className="grid grid-cols-1 gap-5 md:grid-cols-2">
        <div className="sentinel-glass rounded-xl p-6 space-y-3">
          <div className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-[#69DDA5]" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-[#F4F7F6]">
              Plain-English Explanation
            </h2>
          </div>
          <p className="text-sm leading-relaxed text-[#F4F7F6]/90">
            {finding.aiEnriched?.plainEnglish || finding.userFriendlyExplanation}
          </p>
          <div className="border-t border-[#F4F7F6]/[0.07] pt-3 space-y-1">
            <h3 className="font-mono text-[11px] text-[#AAB6BC]">Potential Impact</h3>
            <p className="text-xs leading-relaxed text-[#AAB6BC]">
              {finding.aiEnriched?.impactSummary || finding.potentialImpact}
            </p>
          </div>
        </div>

        <div className="sentinel-glass rounded-xl p-6 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#E6B96B]" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-[#F4F7F6]">
              Technical Analysis &amp; Illustrative Attack Scenario
            </h2>
          </div>
          <p className="text-sm leading-relaxed text-[#AAB6BC]">
            {finding.aiEnriched?.technicalDeepDive || finding.technicalExplanation}
          </p>
          <div className="rounded-lg border border-[#E6B96B]/25 bg-[#0B1015]/80 p-3.5 space-y-1">
            <p className="font-mono text-[10px] text-[#E6B96B]">
              Illustrative Attack Scenario (Hypothetical Example — Not Executed Against Your App)
            </p>
            <p className="text-xs leading-relaxed text-[#F4F7F6]/90">{finding.attackScenario}</p>
          </div>
        </div>
      </section>

      {/* Optional Gemini Explanation Control */}
      <section className="sentinel-glass-subtle rounded-xl p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="space-y-0.5 text-xs">
          <p className="font-medium text-[#F4F7F6] flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5 text-[#69DDA5]" aria-hidden="true" />
            <span>
              {finding.aiEnriched
                ? `AI-assisted walkthrough active (${finding.aiEnriched.model})`
                : 'Need a deeper step-by-step walkthrough grounded in this evidence?'}
            </span>
          </p>
          <p className="text-[#AAB6BC]">
            {scan.aiAvailable
              ? 'Privacy notice: clicking Expand with Gemini sends only this finding’s redacted metadata and masked code snippet (never full archives or unmasked secrets) to the Gemini API.'
              : 'Gemini API is not configured in this environment; deterministic engineering guidance is active and no finding data leaves Sentinel.'}
          </p>
          {enrichError && (
            <p className="text-[#EF7777] flex items-center gap-1 pt-1">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {enrichError}
            </p>
          )}
        </div>
        {!finding.aiEnriched && (
          <button
            type="button"
            disabled={enrichLoading || !scan.aiAvailable}
            onClick={handleRequestGemini}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#69DDA5]/35 bg-[#69DDA5]/12 px-3.5 py-2 text-xs font-medium text-[#69DDA5] hover:bg-[#69DDA5]/20 disabled:opacity-45 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {enrichLoading ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                Generating walkthrough...
              </>
            ) : (
              <>
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                Expand with Gemini
              </>
            )}
          </button>
        )}
      </section>

      {/* Recommended Remediation & Verification Method */}
      <section className="sentinel-glass rounded-xl p-6 space-y-5">
        <div className="flex items-center gap-2">
          <Wrench className="h-4 w-4 text-[#69DDA5]" aria-hidden="true" />
          <h2 className="font-display text-lg font-semibold text-[#F4F7F6]">
            Recommended Remediation &amp; Verification
          </h2>
        </div>

        <p className="text-sm leading-relaxed text-[#F4F7F6]/90">{finding.recommendedRemediation}</p>

        {finding.aiEnriched?.remediationSteps && finding.aiEnriched.remediationSteps.length > 0 && (
          <ol className="list-decimal pl-5 space-y-1.5 text-sm text-[#AAB6BC]">
            {finding.aiEnriched.remediationSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        )}

        {finding.remediationExample && (
          <div className="overflow-hidden rounded-lg border border-[#69DDA5]/25 bg-[#0B1015]">
            <div className="border-b border-[#F4F7F6]/[0.07] bg-[#111920] px-4 py-2 font-mono text-xs text-[#69DDA5]">
              Secure Pattern — {finding.remediationExample.beforeLabel}
            </div>
            <pre className="overflow-x-auto p-4 font-mono text-xs leading-6 text-[#F4F7F6]">
              <code>{finding.remediationExample.afterCode}</code>
            </pre>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 border-t border-[#F4F7F6]/[0.08] pt-4 sm:grid-cols-2 text-xs">
          <div className="space-y-1.5">
            <p className="font-mono text-[11px] text-[#69DDA5] flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              How to Verify Your Fix
            </p>
            <p className="leading-relaxed text-[#AAB6BC]">{finding.verificationMethod}</p>
          </div>

          <div className="space-y-1.5">
            <p className="font-mono text-[11px] text-[#AAB6BC]">Standards &amp; References</p>
            {finding.references.length === 0 ? (
              <p className="text-[#AAB6BC]">Internal Sentinel deterministic security check.</p>
            ) : (
              <ul className="space-y-1">
                {finding.references.map((ref, idx) => (
                  <li key={idx} className="font-mono text-xs text-[#83B8EC]">
                    {ref.url ? (
                      <a
                        href={ref.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 hover:underline"
                      >
                        {ref.standard} {ref.id}: {ref.label}
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    ) : (
                      <span>
                        {ref.standard} {ref.id}: {ref.label}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Related Findings */}
      {relatedFindings.length > 0 && (
        <section className="sentinel-glass rounded-xl p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#F4F7F6]">
            Related Findings in This Application
          </h2>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {relatedFindings.map((rel) => (
              <button
                key={rel.id}
                type="button"
                onClick={() => onSelectFinding(rel)}
                className="flex items-center justify-between gap-3 rounded-lg border border-[#F4F7F6]/[0.08] bg-[#0B1015]/75 px-3.5 py-2.5 text-left hover:border-[#69DDA5]/45 cursor-pointer"
              >
                <div className="min-w-0">
                  <p className="font-mono text-[11px]" style={{ color: SEVERITY_META[rel.severity].color }}>
                    {rel.id} · {rel.severity}
                  </p>
                  <p className="truncate text-xs font-medium text-[#F4F7F6]">{rel.title}</p>
                  <p className="truncate font-mono text-[11px] text-[#AAB6BC]">
                    {rel.primaryFile}:{rel.primaryLine}
                  </p>
                </div>
                <ArrowRight className="h-3.5 w-3.5 text-[#AAB6BC] shrink-0" aria-hidden="true" />
              </button>
            ))}
          </div>
        </section>
      )}
    </main>
  );
};
