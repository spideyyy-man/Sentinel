import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Code2,
  ExternalLink,
  GitCommitHorizontal,
  Info,
  ListFilter,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  XCircle,
} from 'lucide-react';
import {
  CONFIDENCE_META,
  SEVERITY_META,
  THREAT_PERSPECTIVES,
  VERIFICATION_STATUS_META,
} from '../../shared/taxonomy';
import type {
  Finding,
  RemediationPlan,
  RemediationVerificationResult,
  RemediationVerificationStatus,
  ScanResult,
  SecurityHeaderState,
  Severity,
  ThreatPerspectiveId,
} from '../../shared/types';

interface FindingDetailScreenProps {
  scan: ScanResult;
  finding: Finding;
  sourcePerspective: ThreatPerspectiveId | null;
  fromView?: 'findings' | 'overview';
  onBackOverview: () => void;
  onBackFindings: () => void;
  onBackPerspective: (id: ThreatPerspectiveId) => void;
  onSelectFinding: (finding: Finding) => void;
  onEnrichFinding: (findingId: string) => Promise<void>;
  reviewPanel?: React.ReactNode;
  onFetchRemediationPlan?: (
    findingId: string,
  ) => Promise<{ remediationPlan: RemediationPlan; snapshotAvailable: boolean }>;
  onVerifyRemediation?: (
    findingId: string,
    payload: { approved: boolean; patches?: { file: string; proposedCode: string }[] },
  ) => Promise<RemediationVerificationResult>;
}

const VERIFICATION_BADGE_STYLE: Record<
  RemediationVerificationStatus,
  { color: string; bg: string; border: string; icon: 'success' | 'error' | 'warning' | 'unknown' }
> = {
  'Verified Fixed': {
    color: '#75DDB1',
    bg: 'rgba(24, 56, 46, 0.72)',
    border: 'rgba(117, 221, 177, 0.45)',
    icon: 'success',
  },
  'Finding Still Present': {
    color: '#F07178',
    bg: 'rgba(240, 113, 120, 0.12)',
    border: 'rgba(240, 113, 120, 0.4)',
    icon: 'error',
  },
  'Partially Fixed': {
    color: '#E5C36D',
    bg: 'rgba(229, 195, 109, 0.12)',
    border: 'rgba(229, 195, 109, 0.4)',
    icon: 'warning',
  },
  'New Security Issue Introduced': {
    color: '#F07178',
    bg: 'rgba(240, 113, 120, 0.15)',
    border: 'rgba(240, 113, 120, 0.5)',
    icon: 'error',
  },
  'Verification Incomplete': {
    color: '#E5C36D',
    bg: 'rgba(229, 195, 109, 0.12)',
    border: 'rgba(229, 195, 109, 0.4)',
    icon: 'warning',
  },
  'Unable to Verify': {
    color: '#8792AB',
    bg: 'rgba(130, 147, 156, 0.12)',
    border: 'rgba(130, 147, 156, 0.35)',
    icon: 'unknown',
  },
};

const HEADER_STATE_LABELS: Record<SecurityHeaderState, { label: string; color: string }> = {
  explicitly_configured: { label: 'Explicitly Configured', color: '#75DDB1' },
  middleware_configured: { label: 'Middleware Configured', color: '#75DDB1' },
  proxy_configured: { label: 'Proxy Configured', color: '#88BCE8' },
  absent_in_app_code: { label: 'Absent in App Code (check proxy/CDN)', color: '#E5C36D' },
  weak_configuration: { label: 'Weak Configuration', color: '#F07178' },
  unknown: { label: 'Unknown (Static Limit)', color: '#8792AB' },
};

function SeverityGlyph({ severity, color }: { severity: Severity; color: string }) {
  if (severity === 'Critical') return <ShieldAlert className="h-3.5 w-3.5 shrink-0" style={{ color }} aria-hidden="true" />;
  if (severity === 'High') return <AlertTriangle className="h-3.5 w-3.5 shrink-0" style={{ color }} aria-hidden="true" />;
  if (severity === 'Medium') return <AlertCircle className="h-3.5 w-3.5 shrink-0" style={{ color }} aria-hidden="true" />;
  return <Info className="h-3.5 w-3.5 shrink-0" style={{ color }} aria-hidden="true" />;
}

export const FindingDetailScreen: React.FC<FindingDetailScreenProps> = ({
  scan,
  finding,
  sourcePerspective,
  fromView,
  onBackOverview,
  onBackFindings,
  onBackPerspective,
  onSelectFinding,
  onEnrichFinding,
  reviewPanel,
  onFetchRemediationPlan,
  onVerifyRemediation,
}) => {
  const [enrichLoading, setEnrichLoading] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  // Phase 11/12: 4-step Verified Remediation Workflow state
  const [workflowStep, setWorkflowStep] = useState<1 | 2 | 3 | 4>(1);
  const [planLoading, setPlanLoading] = useState(false);
  const [planError, setPlanError] = useState<string | null>(null);
  const [snapshotAvailable, setSnapshotAvailable] = useState(true);
  const [userApproved, setUserApproved] = useState(false);
  const [rejectedSuggestion, setRejectedSuggestion] = useState(false);
  const [verifyLoading, setVerifyLoading] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  useEffect(() => {
    setWorkflowStep(finding.remediationVerification ? 4 : finding.remediationPlan ? 2 : 1);
    setUserApproved(false);
    setRejectedSuggestion(false);
    setPlanError(null);
    setVerifyError(null);
  }, [finding.id, finding.remediationPlan, finding.remediationVerification]);

  const handleLoadRemediationPlan = async () => {
    if (!onFetchRemediationPlan) return;
    setPlanError(null);
    setRejectedSuggestion(false);
    setPlanLoading(true);
    try {
      const res = await onFetchRemediationPlan(finding.id);
      setSnapshotAvailable(res.snapshotAvailable);
      setWorkflowStep(2);
    } catch (err) {
      setPlanError(err instanceof Error ? err.message : 'Unable to generate remediation plan.');
    } finally {
      setPlanLoading(false);
    }
  };

  const handleRunVerification = async () => {
    if (!onVerifyRemediation || !userApproved || !finding.remediationPlan?.patchProposal?.canAutoPatch) {
      return;
    }
    setVerifyError(null);
    setVerifyLoading(true);
    try {
      const prop = finding.remediationPlan.patchProposal;
      await onVerifyRemediation(finding.id, {
        approved: true,
        patches: [{ file: prop.file, proposedCode: prop.proposedCode }],
      });
      setWorkflowStep(4);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : 'Unable to run remediation verification rescan.');
    } finally {
      setVerifyLoading(false);
    }
  };

  const sevMeta = SEVERITY_META[finding.severity];
  const verMeta = VERIFICATION_STATUS_META[finding.verificationStatus];
  const confMeta = CONFIDENCE_META[finding.confidence];

  const relatedFindings = finding.relatedFindingIds
    .map((id) => scan.findings.find((f) => f.id === id))
    .filter((f): f is Finding => Boolean(f));

  const uniquePerspectives = Array.from(new Set(finding.perspectives.map((m) => m.perspective)));

  // Explicit lifecycle badge for remediation status (never color alone)
  const remediationLifecycle = (() => {
    if (verifyLoading) {
      return { label: 'Applying & Verifying', color: '#88BCE8', bg: 'rgba(136,188,232,0.12)', border: 'rgba(136,188,232,0.38)' };
    }
    if (finding.remediationVerification) {
      const st = VERIFICATION_BADGE_STYLE[finding.remediationVerification.status];
      return { label: finding.remediationVerification.status, color: st.color, bg: st.bg, border: st.border };
    }
    if (rejectedSuggestion) {
      return { label: 'Patch Rejected', color: '#8792AB', bg: 'rgba(130,147,156,0.12)', border: 'rgba(130,147,156,0.35)' };
    }
    if (finding.remediationPlan) {
      return {
        label: userApproved ? 'Approved — Ready to Verify' : 'Awaiting Approval',
        color: userApproved ? '#75DDB1' : '#E5C36D',
        bg: userApproved ? 'rgba(24,56,46,0.72)' : 'rgba(229,195,109,0.12)',
        border: userApproved ? 'rgba(117,221,177,0.4)' : 'rgba(229,195,109,0.38)',
      };
    }
    return { label: 'Not Started', color: '#8792AB', bg: 'rgba(25,38,48,0.8)', border: '#2C3650' };
  })();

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
    <main
      id="sentinel-main"
      className="relative z-10 mx-auto w-full max-w-[1280px] px-4 py-6 sm:px-6 lg:px-8 space-y-6"
    >
      {/* Top Breadcrumb & Context Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {fromView === 'findings' ? (
            <button
              type="button"
              onClick={onBackFindings}
              data-testid="back-to-findings-btn"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#1A2133] px-3.5 py-2 text-xs font-medium text-[#EEF1F8] hover:bg-[#252E44] whitespace-nowrap cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5 text-[#9DB0FF]" aria-hidden="true" />
              Back to Finding Registry
            </button>
          ) : sourcePerspective ? (
            <button
              type="button"
              onClick={() => onBackPerspective(sourcePerspective)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#1A2133] px-3.5 py-2 text-xs font-medium text-[#EEF1F8] hover:bg-[#252E44] whitespace-nowrap cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5 text-[#9DB0FF]" aria-hidden="true" />
              Back to {THREAT_PERSPECTIVES[sourcePerspective].name}
            </button>
          ) : null}

          {fromView !== 'findings' && (
            <button
              type="button"
              onClick={onBackFindings}
              data-testid="open-findings-registry-btn"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#121726] px-3 py-2 text-xs font-medium text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] whitespace-nowrap cursor-pointer"
            >
              <ListFilter className="h-3.5 w-3.5" aria-hidden="true" />
              Finding Registry
            </button>
          )}

          <button
            type="button"
            onClick={onBackOverview}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#121726] px-3 py-2 text-xs font-medium text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] whitespace-nowrap cursor-pointer"
          >
            Security Overview
          </button>
        </div>

        <span className="font-mono text-xs text-[#8792AB]">
          Registry ID: <strong className="text-[#EEF1F8]">{finding.id}</strong>
        </span>
      </div>

      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[minmax(0,1fr)_300px]">
      <div className="min-w-0 space-y-6">
      {/* 1. Primary Summary & Classification Metadata */}
      <section
        id="section-summary"
        className="sentinel-panel rounded-2xl border-l-4 p-5 sm:p-6"
        style={{ borderLeftColor: sevMeta.color }}
      >
        <div className="space-y-3">
          {/* Separated Severity vs Confidence vs Verification Status (never conflated, never color alone) */}
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span
              className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-semibold"
              style={{
                color: sevMeta.color,
                backgroundColor: sevMeta.bg,
                borderColor: sevMeta.border,
              }}
            >
              <SeverityGlyph severity={finding.severity} color={sevMeta.color} />
              {finding.severity} Severity
            </span>

            <span className="inline-flex items-center gap-1.5 rounded-md border border-[#2C3650] bg-[#1A2133] px-2.5 py-1 text-[#EEF1F8]">
              {confMeta.label}
            </span>

            <span
              className="inline-flex items-center gap-1.5 rounded-md border border-[#2C3650] bg-[#1A2133] px-2.5 py-1"
              style={{ color: verMeta.color }}
            >
              Evidence: {finding.verificationStatus}
            </span>

            {finding.remediationVerification && (
              <span
                className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-semibold"
                style={{
                  color: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].color,
                  backgroundColor: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].bg,
                  borderColor: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].border,
                }}
              >
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                {finding.remediationVerification.status}
              </span>
            )}
          </div>

          <h1 className="sn-display text-2xl sm:text-4xl text-[#EEF1F8] break-words">
            {finding.title}
          </h1>

          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-xs text-[#B4BDD0]">
            {finding.language && (
              <span className="text-[#75DDB1]">
                {finding.language === 'python' ? 'Python' : finding.language}
                {finding.framework ? ` · ${finding.framework}` : ''}
              </span>
            )}
            {finding.cweId && (
              <>
                {finding.language && <span aria-hidden="true" className="text-[#2C3650]">·</span>}
                <span className="text-[#83B8E5]">{finding.cweId}</span>
              </>
            )}
            {finding.owaspCategory && (
              <>
                {(finding.language || finding.cweId) && (
                  <span aria-hidden="true" className="text-[#2C3650]">·</span>
                )}
                <span>{finding.owaspCategory}</span>
              </>
            )}
          </div>

          <p className="text-sm leading-relaxed text-[#B4BDD0]">{finding.description}</p>
        </div>
      </section>

      {/* 2. Captured Source Code Evidence + Source-to-Sink Trace */}
      <section
        id="section-evidence"
        className="rounded-xl border border-[#2C3650] bg-[#121726] p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Code2 className="h-4 w-4 text-[#9DB0FF]" aria-hidden="true" />
            <h2 className="font-display text-lg font-semibold text-[#EEF1F8]">
              Captured Source Code Evidence
            </h2>
          </div>
          <span className="font-mono text-[11px] text-[#8792AB]">
            Actual code from submitted project · Sensitive literals masked
          </span>
        </div>

        {/* Source-to-Sink Data-Flow Trace */}
        {finding.taintPath && finding.taintPath.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <GitCommitHorizontal className="h-4 w-4 text-[#E5C36D]" aria-hidden="true" />
              <h3 className="font-display text-sm font-semibold text-[#EEF1F8]">
                Source-to-Sink Data-Flow Pathway
              </h3>
            </div>
            <ol className="space-y-2">
              {finding.taintPath.map((step, i) => {
                const roleColor =
                  step.role === 'source'
                    ? '#83B8E5'
                    : step.role === 'sink'
                      ? '#F07178'
                      : '#E5C36D';
                return (
                  <li
                    key={`${step.role}-${step.line}-${i}`}
                    className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-4 py-2.5 text-xs space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                      <span className="font-semibold uppercase" style={{ color: roleColor }}>
                        {i + 1}. {step.role}: {step.label}
                      </span>
                      <span className="text-[#8792AB]">
                        {step.file}:{step.line}
                      </span>
                    </div>
                    <code className="block font-mono text-[11px] text-[#EEF1F8]/90 overflow-x-auto">
                      {step.snippet}
                    </code>
                  </li>
                );
              })}
            </ol>
          </div>
        )}

        <div className="space-y-4">
          {finding.evidence.map((ev, idx) => (
            <div
              key={`${ev.file}-${ev.line}-${idx}`}
              className="overflow-hidden rounded-lg border border-[#2C3650] bg-[#0B0E17]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2C3650] bg-[#1A2133] px-4 py-2 font-mono text-xs">
                <span className="text-[#EEF1F8]">
                  {ev.file} <span className="text-[#75DDB1]">line {ev.line}</span>
                </span>
                <span className="text-[11px] text-[#8792AB]">{ev.engine}</span>
              </div>
              <div className="overflow-x-auto py-2 font-mono text-xs leading-6">
                {ev.contextBefore?.map((c) => (
                  <div key={`b-${c.line}`} className="flex px-4 text-[#8792AB]">
                    <span className="w-10 select-none text-right pr-4 tabular-nums">{c.line}</span>
                    <span className="whitespace-pre">{c.text}</span>
                  </div>
                ))}
                <div
                  className="flex px-4 font-medium text-[#EEF1F8]"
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
                  <div key={`a-${c.line}`} className="flex px-4 text-[#8792AB]">
                    <span className="w-10 select-none text-right pr-4 tabular-nums">{c.line}</span>
                    <span className="whitespace-pre">{c.text}</span>
                  </div>
                ))}
              </div>
              {ev.note && (
                <p className="border-t border-[#2C3650] bg-[#1A2133]/70 px-4 py-1.5 font-mono text-[11px] text-[#B4BDD0]">
                  Note: {ev.note}
                </p>
              )}
            </div>
          ))}
        </div>

      </section>

      {/* 4. Recommended Remediation & Approval-Gated Patch Verification */}
      <section
        id="section-remediation"
        className="rounded-xl border border-[#2C3650] bg-[#121726] p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Wrench className="h-4 w-4 text-[#9DB0FF]" aria-hidden="true" />
            <h2 className="font-display text-lg font-semibold text-[#EEF1F8]">
              Recommended Remediation &amp; Verification
            </h2>
          </div>
          <span
            className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold"
            style={{
              color: remediationLifecycle.color,
              backgroundColor: remediationLifecycle.bg,
              borderColor: remediationLifecycle.border,
            }}
          >
            Workflow: {remediationLifecycle.label}
          </span>
        </div>

        <p className="text-sm leading-relaxed text-[#EEF1F8]/90">{finding.recommendedRemediation}</p>

        {finding.aiEnriched?.remediationSteps && finding.aiEnriched.remediationSteps.length > 0 && (
          <ol className="list-decimal pl-5 space-y-1.5 text-sm text-[#B4BDD0]">
            {finding.aiEnriched.remediationSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        )}

        {finding.remediationExample && (
          <div className="overflow-hidden rounded-lg border border-[#2C3650] bg-[#0B0E17]">
            <div className="border-b border-[#2C3650] bg-[#1A2133] px-4 py-2 font-mono text-xs text-[#75DDB1]">
              Secure Pattern — {finding.remediationExample.beforeLabel}
            </div>
            <pre className="overflow-x-auto p-4 font-mono text-xs leading-6 text-[#EEF1F8]">
              <code>{finding.remediationExample.afterCode}</code>
            </pre>
          </div>
        )}

        {/* Interactive 4-Step Verified Remediation Workflow */}
        {onFetchRemediationPlan && onVerifyRemediation && (
          <div
            id="section-verification"
            aria-label="Verified Remediation Workflow"
            className="rounded-xl border border-[#2C3650] bg-[#0B0E17] p-5 space-y-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#75DDB1]" aria-hidden="true" />
                <h3 className="font-display text-sm font-semibold text-[#EEF1F8]">
                  Verified Remediation Workflow
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                {[
                  { step: 1 as const, label: '1. Review Fix' },
                  { step: 2 as const, label: '2. Preview Diff' },
                  { step: 3 as const, label: '3. Approve Changes' },
                  { step: 4 as const, label: '4. Verify Fix' },
                ].map((item) => (
                  <span
                    key={item.step}
                    className={`rounded px-2 py-0.5 border ${
                      workflowStep >= item.step
                        ? 'border-[#9DB0FF]/45 bg-[#1E2750] text-[#9DB0FF]'
                        : 'border-[#2C3650] bg-[#121726] text-[#8792AB]'
                    }`}
                  >
                    {item.label}
                  </span>
                ))}
              </div>
            </div>

            <p className="text-xs text-[#B4BDD0] leading-relaxed">
              Sentinel never modifies files automatically. Review the evidence-backed fix plan, inspect the exact unified diff, explicitly approve the proposed change, and verify it against an actual Sentinel rescan on an isolated session copy.
            </p>

            {/* Step 1 action */}
            {!finding.remediationPlan && (
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={planLoading}
                  onClick={handleLoadRemediationPlan}
                  data-testid="review-fix-btn"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#9DB0FF] px-4 py-2 text-xs font-semibold text-[#0B0E17] hover:bg-[#BCC9FF] disabled:opacity-50 cursor-pointer"
                >
                  {planLoading ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      Building remediation plan...
                    </>
                  ) : (
                    <>
                      <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                      Review Fix &amp; Preview Diff
                    </>
                  )}
                </button>
                {planError && (
                  <span className="text-xs text-[#F07178]">{planError}</span>
                )}
              </div>
            )}

            {/* Step 2 & 3: Evidence-Backed Plan + Diff Preview + Explicit Approval Gate */}
            {finding.remediationPlan && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
                  <div className="rounded-lg border border-[#2C3650] bg-[#121726] p-3.5 space-y-1">
                    <p className="font-mono text-[11px] text-[#83B8E5]">Source &amp; Sink / Context</p>
                    <p className="text-[#EEF1F8]/90 leading-relaxed">{finding.remediationPlan.sourceAndSink}</p>
                  </div>
                  <div className="rounded-lg border border-[#2C3650] bg-[#121726] p-3.5 space-y-1">
                    <p className="font-mono text-[11px] text-[#75DDB1]">Why This Fix Resolves the Issue</p>
                    <p className="text-[#EEF1F8]/90 leading-relaxed">{finding.remediationPlan.whyFixAddressesIssue}</p>
                  </div>
                </div>

                {finding.remediationPlan.patchProposal?.canAutoPatch ? (
                  <div className="space-y-3">
                    <div className="overflow-hidden rounded-lg border border-[#2C3650] bg-[#0B0E17]">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2C3650] bg-[#1A2133] px-3.5 py-2 font-mono text-[11px]">
                        <span className="text-[#EEF1F8]">
                          Proposed Patch Diff · {finding.remediationPlan.patchProposal.file}
                        </span>
                        {finding.remediationPlan.patchProposal.environmentTargetNote && (
                          <span className="text-[#E5C36D]">
                            {finding.remediationPlan.patchProposal.environmentTargetNote}
                          </span>
                        )}
                      </div>
                      <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-5">
                        {finding.remediationPlan.patchProposal.unifiedDiff.split('\n').map((line, i) => {
                          const cls = line.startsWith('+') && !line.startsWith('+++')
                            ? 'text-[#9DB0FF] bg-[#1E2750]/70'
                            : line.startsWith('-') && !line.startsWith('---')
                              ? 'text-[#F07178] bg-[#F07178]/12'
                              : line.startsWith('@@')
                                ? 'text-[#83B8E5]'
                                : 'text-[#B4BDD0]';
                          return (
                            <div key={i} className={`px-1 ${cls}`}>
                              {line}
                            </div>
                          );
                        })}
                      </pre>
                    </div>

                    {rejectedSuggestion ? (
                      <div className="rounded-lg border border-[#2C3650] bg-[#121726] p-3 flex items-center justify-between gap-3 text-xs">
                        <span className="text-[#B4BDD0]">
                          Proposed patch rejected. No changes were applied or rescanned.
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            setRejectedSuggestion(false);
                            setWorkflowStep(2);
                          }}
                          className="font-mono text-[#9DB0FF] hover:underline cursor-pointer"
                        >
                          Re-open Diff
                        </button>
                      </div>
                    ) : (
                      <div className="rounded-lg border border-[#2C3650] bg-[#121726] p-3.5 space-y-3 text-xs">
                        <label className="flex items-start gap-2.5 cursor-pointer text-[#EEF1F8]">
                          <input
                            type="checkbox"
                            data-testid="approve-patch-checkbox"
                            checked={userApproved}
                            onChange={(e) => {
                              setUserApproved(e.target.checked);
                              if (e.target.checked && workflowStep < 3) setWorkflowStep(3);
                            }}
                            className="mt-0.5 h-4 w-4 rounded border-[#2C3650] accent-[#9DB0FF]"
                          />
                          <span>
                            I have reviewed the unified diff above and explicitly approve applying this patch to an isolated session copy for rescan verification (original project files on disk are not modified).
                          </span>
                        </label>

                        <div className="flex flex-wrap items-center gap-2.5">
                          <button
                            type="button"
                            data-testid="approve-verify-fix-btn"
                            disabled={!userApproved || verifyLoading || !snapshotAvailable}
                            onClick={handleRunVerification}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-[#9DB0FF] px-4 py-2 text-xs font-semibold text-[#0B0E17] hover:bg-[#BCC9FF] disabled:opacity-40 cursor-pointer"
                          >
                            {verifyLoading ? (
                              <>
                                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                                Running Verification Rescan...
                              </>
                            ) : (
                              <>
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                                Approve &amp; Verify Fix
                              </>
                            )}
                          </button>

                          <button
                            type="button"
                            disabled={verifyLoading}
                            onClick={() => {
                              setUserApproved(false);
                              setRejectedSuggestion(true);
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#2C3650] bg-[#1A2133] px-3.5 py-2 text-xs font-medium text-[#B4BDD0] hover:bg-[#252E44] hover:text-[#EEF1F8] cursor-pointer"
                          >
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                            Reject Suggestion
                          </button>

                          {!snapshotAvailable && (
                            <span className="text-[11px] text-[#E5C36D]">
                              Re-run this scan to attach a live verification snapshot.
                            </span>
                          )}
                        </div>

                        {verifyError && (
                          <p className="text-xs text-[#F07178] flex items-center gap-1.5">
                            <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            {verifyError}
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="rounded-lg border border-[#E5C36D]/35 bg-[#E5C36D]/[0.07] p-3.5 text-xs space-y-1.5">
                    <p className="font-mono text-[11px] font-semibold text-[#E5C36D]">
                      Manual Architectural Fix Required (Auto-Patch Declined Safely)
                    </p>
                    <p className="text-[#EEF1F8]/90 leading-relaxed">
                      {finding.remediationPlan.patchProposal?.uncertaintyReason ||
                        'This issue requires structural refactoring rather than a mechanical single-line replacement.'}
                    </p>
                  </div>
                )}

                {/* Step 4: Verification Result Banner & Regression Checks */}
                {finding.remediationVerification && (
                  <div
                    aria-label="Remediation Verification Result"
                    data-testid="remediation-verification-result"
                    className="rounded-lg border p-4 space-y-3 text-xs"
                    style={{
                      backgroundColor: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].bg,
                      borderColor: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].border,
                    }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span
                        className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold uppercase"
                        style={{ color: VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].color }}
                      >
                        {VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].icon === 'success' ? (
                          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                        ) : VERIFICATION_BADGE_STYLE[finding.remediationVerification.status].icon === 'error' ? (
                          <XCircle className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                        )}
                        Verification Result: {finding.remediationVerification.status}
                      </span>
                      <span className="font-mono text-[11px] text-[#B4BDD0]">
                        Findings: {finding.remediationVerification.originalFindingCount} →{' '}
                        {finding.remediationVerification.updatedFindingCount} · Rescan{' '}
                        {Math.round(finding.remediationVerification.timingsMs.rescanMs)}ms
                      </span>
                    </div>

                    <p className="text-[#EEF1F8] leading-relaxed">
                      {finding.remediationVerification.rationale}
                    </p>

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {finding.remediationVerification.regressionChecks.map((chk, idx) => (
                        <div
                          key={idx}
                          className="rounded border border-[#2C3650] bg-[#0B0E17] px-3 py-2 space-y-0.5"
                        >
                          <p className="font-mono text-[11px] font-semibold flex items-center gap-1.5">
                            <span style={{ color: chk.passed ? '#75DDB1' : '#F07178' }}>
                              {chk.passed ? 'PASS' : 'FAIL'}
                            </span>
                            <span className="text-[#EEF1F8]">{chk.name}</span>
                          </p>
                          <p className="text-[11px] text-[#B4BDD0]">{chk.detail}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* 5. Verification Guidance & Standards */}
        <div
          id={!onFetchRemediationPlan ? 'section-verification' : undefined}
          className="grid grid-cols-1 gap-4 border-t border-[#2C3650] pt-4 sm:grid-cols-2 text-xs"
        >
          <div className="space-y-1.5">
            <p className="font-mono text-[11px] text-[#75DDB1] flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              How to Verify Your Fix
            </p>
            <p className="leading-relaxed text-[#B4BDD0]">{finding.verificationMethod}</p>
          </div>

          <div className="space-y-1.5">
            <p className="font-mono text-[11px] text-[#8792AB]">Standards &amp; References</p>
            {finding.references.length === 0 ? (
              <p className="text-[#B4BDD0]">Internal Sentinel deterministic security check.</p>
            ) : (
              <ul className="space-y-1">
                {finding.references.map((ref, idx) => (
                  <li key={idx} className="font-mono text-xs text-[#83B8E5]">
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

      {/* Location, rationale, engine and perspectives */}
      <section aria-label="Technical facts" className="rounded-xl border border-[#2C3650] bg-[#121726] p-6 space-y-5">
        {/* Key Technical Facts Grid */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 text-xs">
          <div className="space-y-1">
            <p className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Affected Location
            </p>
            <p className="font-mono text-[#75DDB1] break-all">
              {finding.primaryFile}:{finding.primaryLine}
            </p>
            <p className="text-[#B4BDD0]">
              Component: {finding.affectedComponents.join(', ')}
            </p>
          </div>

          <div className="space-y-1">
            <p className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Verification Rationale
            </p>
            <p className="text-[#EEF1F8] font-medium">{finding.verificationStatus}</p>
            <p className="text-[#B4BDD0] leading-relaxed">{finding.verificationRationale}</p>
          </div>

          <div className="space-y-1">
            <p className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Detection Engine &amp; Confidence
            </p>
            <p className="text-[#EEF1F8]">{finding.detectionMethods.join(' + ')}</p>
            <p className="text-[#B4BDD0]">{confMeta.description}</p>
          </div>
        </div>

        {/* Mapped Threat Perspectives (Clickable) */}
        <div className="border-t border-[#2C3650] pt-4 space-y-2">
          <p className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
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
                  className="rounded-md border border-[#2C3650] bg-[#1A2133] px-3 py-1.5 text-xs text-[#EEF1F8] transition-colors hover:border-[#9DB0FF]/60 hover:bg-[#252E44] cursor-pointer"
                >
                  <span className="font-medium">{THREAT_PERSPECTIVES[pId].name}</span>
                  <span className="ml-2 font-mono text-[11px] text-[#8792AB]">{codes}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Contextual Security Configuration & Environment Intelligence */}
      {finding.configContext && (
        <section
          aria-label="Contextual Security Configuration"
          className="rounded-xl border border-[#2C3650] bg-[#121726] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-base font-semibold text-[#EEF1F8]">
              Contextual Security Configuration &amp; Environment Analysis
            </h2>
            <span className="font-mono text-xs text-[#88BCE8] uppercase">
              Env: {finding.configContext.environment} · {finding.configContext.configCategory.replace(/_/g, ' ')}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 text-xs">
            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Inferred Environment</p>
              <p className="font-mono font-semibold uppercase text-[#75DDB1]">
                {finding.configContext.environment} ({finding.configContext.effectiveConfigConfidence} confidence)
              </p>
              <p className="text-[#B4BDD0] leading-relaxed">
                {finding.configContext.environmentEvidence}
              </p>
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Resolved Effective Settings</p>
              {Object.entries(finding.configContext.resolvedValues).map(([k, v]) => (
                <p key={k} className="font-mono text-[#EEF1F8] break-all">
                  <span className="text-[#83B8E5]">{k}</span>: {v}
                </p>
              ))}
              {finding.configContext.importedConfigSources.length > 0 && (
                <p className="text-[11px] text-[#8792AB] pt-1">
                  Inherited from: {finding.configContext.importedConfigSources.join(', ')}
                </p>
              )}
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Exploitability Conditions</p>
              <p className="text-[#EEF1F8] leading-relaxed">
                {finding.configContext.exploitabilityConditions}
              </p>
            </div>
          </div>

          {finding.configContext.configRelationshipChain.length > 0 && (
            <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5 text-xs">
              <span className="font-mono text-[11px] text-[#8792AB]">
                Configuration Relationship Chain:{' '}
              </span>
              <span className="font-mono text-[#EEF1F8]">
                {finding.configContext.configRelationshipChain.join(' → ')}
              </span>
            </div>
          )}

          {finding.configContext.headerStates &&
            Object.keys(finding.configContext.headerStates).length > 0 && (
              <div className="space-y-2">
                <p className="font-mono text-[11px] text-[#8792AB]">
                  Evaluated HTTP Security Header States (Static App &amp; Proxy Scope)
                </p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 text-xs">
                  {Object.entries(finding.configContext.headerStates).map(([header, state]) => {
                    const meta = HEADER_STATE_LABELS[state] || HEADER_STATE_LABELS.unknown;
                    return (
                      <div
                        key={header}
                        className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3 py-2 flex flex-col gap-0.5"
                      >
                        <span className="font-mono text-[11px] text-[#EEF1F8]">{header}</span>
                        <span className="font-mono text-[11px]" style={{ color: meta.color }}>
                          {meta.label}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
        </section>
      )}

      {/* Template Security Metadata (Jinja2 / Django Templates) */}
      {finding.templateMetadata && (
        <section
          aria-label="Template Security Context"
          className="rounded-xl border border-[#2C3650] bg-[#121726] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-base font-semibold text-[#EEF1F8]">
              Template Rendering &amp; Escaping Context
            </h2>
            <span className="font-mono text-xs text-[#83B8E5]">
              {finding.templateMetadata.engine}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 text-xs">
            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Output Context</p>
              <p className="font-mono font-semibold text-[#EEF1F8]">
                {finding.templateMetadata.context.replace(/_/g, ' ')}
              </p>
              {finding.templateMetadata.templateFile && (
                <p className="font-mono text-[11px] text-[#75DDB1] break-all">
                  {finding.templateMetadata.templateFile}
                  {finding.templateMetadata.templateLine ? `:${finding.templateMetadata.templateLine}` : ''}
                </p>
              )}
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Autoescape State</p>
              <p
                className="font-mono font-semibold uppercase"
                style={{
                  color:
                    finding.templateMetadata.autoescapeState === 'disabled' ||
                    finding.templateMetadata.autoescapeState === 'bypassed'
                      ? '#F07178'
                      : finding.templateMetadata.autoescapeState === 'enabled'
                        ? '#75DDB1'
                        : '#E5C36D',
                }}
              >
                {finding.templateMetadata.autoescapeState}
              </p>
              <p className="text-[#B4BDD0] leading-relaxed">
                {finding.templateMetadata.autoescapeEvidence}
              </p>
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Python View → Template Link</p>
              {finding.templateMetadata.sourceFile ? (
                <p className="font-mono text-[#83B8E5] break-all">
                  Source: {finding.templateMetadata.sourceFile}
                  {finding.templateMetadata.sourceLine ? `:${finding.templateMetadata.sourceLine}` : ''}
                </p>
              ) : (
                <p className="font-mono text-[#8792AB]">Static template configuration</p>
              )}
              {finding.templateMetadata.templateFile && (
                <p className="font-mono text-[11px] text-[#B4BDD0] break-all">
                  Sink: {finding.templateMetadata.templateFile}
                  {finding.templateMetadata.templateLine ? `:${finding.templateMetadata.templateLine}` : ''}
                </p>
              )}
            </div>
          </div>

          {finding.templateMetadata.inheritanceChain &&
            finding.templateMetadata.inheritanceChain.length > 0 && (
              <div className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5 text-xs">
                <span className="font-mono text-[11px] text-[#8792AB]">
                  Template Inheritance / Include Chain:{' '}
                </span>
                <span className="font-mono text-[#EEF1F8]">
                  {finding.templateMetadata.inheritanceChain.join(' → ')}
                </span>
              </div>
            )}
        </section>
      )}

      {/* XML Parser & XXE Configuration Metadata */}
      {finding.xmlMetadata && (
        <section
          aria-label="XML Parser Configuration"
          className="rounded-xl border border-[#2C3650] bg-[#121726] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-base font-semibold text-[#EEF1F8]">
              XML Parser Configuration &amp; XXE Risk Analysis
            </h2>
            <span className="font-mono text-xs text-[#83B8E5]">
              {finding.xmlMetadata.library}
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 text-xs">
            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Parser Sink</p>
              <p className="font-mono font-semibold text-[#EEF1F8]">
                {finding.xmlMetadata.parserCall}
              </p>
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Risk Classification</p>
              <p
                className="font-mono font-semibold"
                style={{
                  color:
                    finding.xmlMetadata.externalEntityRisk === 'xxe_enabled'
                      ? '#F07178'
                      : '#E5C36D',
                }}
              >
                {finding.xmlMetadata.externalEntityRisk === 'xxe_enabled'
                  ? 'External Entity Resolution (XXE)'
                  : finding.xmlMetadata.externalEntityRisk === 'entity_expansion_dos'
                    ? 'Entity Expansion DoS (Expat Stdlib)'
                    : finding.xmlMetadata.externalEntityRisk === 'dtd_loading'
                      ? 'External DTD Loading'
                      : 'Unresolved Parser Config (Needs Review)'}
              </p>
            </div>

            <div className="rounded-lg border border-[#2C3650] bg-[#1A2133] p-3.5 space-y-1">
              <p className="font-mono text-[11px] text-[#8792AB]">Untrusted XML Input Source</p>
              <p className="font-mono text-[#83B8E5] break-all">
                {finding.xmlMetadata.inputSource || 'Untrusted XML stream'}
              </p>
            </div>
          </div>

          <p className="rounded-lg border border-[#2C3650] bg-[#0B0E17] px-3.5 py-2.5 text-xs text-[#B4BDD0] leading-relaxed">
            <span className="font-mono text-[11px] text-[#EEF1F8]">Configuration Evidence: </span>
            {finding.xmlMetadata.parserConfigEvidence}
          </p>
        </section>
      )}

      {/* Analysis Limitations & Uncertainties */}
      {finding.analysisLimitations && finding.analysisLimitations.length > 0 && (
        <section
          aria-label="Analysis Limitations"
          className="rounded-xl border border-[#E5C36D]/35 bg-[#E5C36D]/[0.07] p-4 space-y-2 text-xs"
        >
          <p className="font-mono text-[11px] font-semibold text-[#E5C36D] flex items-center gap-1.5">
            <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            Analysis Scope &amp; Limitations
          </p>
          <ul className="list-disc pl-5 space-y-1 text-[#EEF1F8]/90 leading-relaxed">
            {finding.analysisLimitations.map((lim, idx) => (
              <li key={idx}>{lim}</li>
            ))}
          </ul>
        </section>
      )}

      {/* 3. Plain-English + Technical Explanations */}
      <section
        id="section-explanation"
        className="grid grid-cols-1 gap-5 md:grid-cols-2"
      >
        <div className="rounded-xl border border-[#2C3650] bg-[#121726] p-6 space-y-3">
          <div className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-[#9DB0FF]" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-[#EEF1F8]">
              Plain-English Explanation
            </h2>
          </div>
          <p className="text-sm leading-relaxed text-[#EEF1F8]/90">
            {finding.aiEnriched?.plainEnglish || finding.userFriendlyExplanation}
          </p>
          <div className="border-t border-[#2C3650] pt-3 space-y-1">
            <h3 className="font-mono text-[11px] uppercase tracking-wider text-[#8792AB]">
              Potential Impact
            </h3>
            <p className="text-xs leading-relaxed text-[#B4BDD0]">
              {finding.aiEnriched?.impactSummary || finding.potentialImpact}
            </p>
          </div>
        </div>

        <div className="rounded-xl border border-[#2C3650] bg-[#121726] p-6 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#E5C36D]" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-[#EEF1F8]">
              Technical Analysis &amp; Illustrative Attack Scenario
            </h2>
          </div>
          <p className="text-sm leading-relaxed text-[#B4BDD0]">
            {finding.aiEnriched?.technicalDeepDive || finding.technicalExplanation}
          </p>
          <div className="rounded-lg border border-[#E5C36D]/30 bg-[#0B0E17] p-3.5 space-y-1">
            <p className="font-mono text-[11px] text-[#E5C36D]">
              Illustrative Attack Scenario (Hypothetical — Not Executed Against Your App)
            </p>
            <p className="text-xs leading-relaxed text-[#EEF1F8]/90">{finding.attackScenario}</p>
          </div>
        </div>
      </section>

      {/* Optional Gemini AI Walkthrough — Restrained AI Violet (#A99CEB) used strictly here */}
      <section className="rounded-xl border border-[#A99CEB]/35 bg-[#121726] p-4 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="space-y-1 text-xs">
          <p className="font-medium text-[#EEF1F8] flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5 text-[#A99CEB]" aria-hidden="true" />
            <span>
              {finding.aiEnriched
                ? `AI-assisted walkthrough active (${finding.aiEnriched.model})`
                : 'Optional AI-assisted walkthrough grounded in this finding evidence'}
            </span>
          </p>
          <p className="text-[#B4BDD0]">
            {scan.aiAvailable
              ? 'Privacy notice: clicking Expand with Gemini sends only this finding’s redacted metadata and masked code snippet (never full archives or unmasked secrets) to the Gemini API.'
              : 'Gemini API is not configured in this environment; deterministic engineering guidance is active and no finding data leaves Sentinel.'}
          </p>
          {enrichError && (
            <p className="text-[#F07178] flex items-center gap-1 pt-1">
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
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#A99CEB]/45 bg-[#A99CEB]/12 px-3.5 py-2 text-xs font-medium text-[#A99CEB] hover:bg-[#A99CEB]/20 disabled:opacity-45 whitespace-nowrap shrink-0 cursor-pointer"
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

      {/* Related Findings */}
      {relatedFindings.length > 0 && (
        <section className="rounded-xl border border-[#2C3650] bg-[#121726] p-5 space-y-3">
          <h2 className="font-display text-sm font-semibold text-[#EEF1F8]">
            Related Findings in This Application
          </h2>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {relatedFindings.map((rel) => (
              <button
                key={rel.id}
                type="button"
                onClick={() => onSelectFinding(rel)}
                className="flex items-center justify-between gap-3 rounded-lg border border-[#2C3650] bg-[#1A2133] px-3.5 py-2.5 text-left hover:border-[#9DB0FF]/50 hover:bg-[#252E44] cursor-pointer transition-colors"
              >
                <div className="min-w-0">
                  <p className="font-mono text-[11px] font-semibold" style={{ color: SEVERITY_META[rel.severity].color }}>
                    {rel.id} · {rel.severity}
                  </p>
                  <p className="truncate text-xs font-medium text-[#EEF1F8]">{rel.title}</p>
                  <p className="truncate font-mono text-[11px] text-[#8792AB]">
                    {rel.primaryFile}:{rel.primaryLine}
                  </p>
                </div>
                <ArrowRight className="h-3.5 w-3.5 text-[#8792AB] shrink-0" aria-hidden="true" />
              </button>
            ))}
          </div>
        </section>
      )}
      </div>
      <aside aria-label="Review actions" className="min-w-0 space-y-3 lg:sticky lg:top-20">
      {reviewPanel}
      {/* In-Page Section Anchors for Rapid Technical Triage */}
      <nav
        aria-label="Finding sections"
        className="flex flex-wrap gap-1 rounded-xl border border-[#2C3650] bg-[#121726] p-2 text-xs lg:flex-col"
      >
        {[
          { href: '#section-summary', label: 'Summary' },
          { href: '#section-evidence', label: 'Evidence and trace' },
          { href: '#section-remediation', label: 'Fix and diff' },
          { href: '#section-verification', label: 'Verification' },
          { href: '#section-explanation', label: 'Explanation' },
        ].map((item) => (
          <a
            key={item.href}
            href={item.href}
            className="rounded-md px-2.5 py-1 font-mono text-[11px] text-[#B4BDD0] hover:bg-[#1A2133] hover:text-[#EEF1F8] transition-colors"
          >
            {item.label}
          </a>
        ))}
      </nav>

      </aside>
      </div>
    </main>
  );
};
