import { useEffect, useMemo, useState } from 'react';
import { assessEvidenceAge } from '../../shared/evidenceAge';
import { assessAssurance } from '../../shared/assuranceAssessment';
import { compareAssessedSnapshots } from '../../shared/snapshotIdentity';
import type { Finding, ScanResult, ScanSummaryItem } from '../../shared/types';
import { REVIEW_STATES, type ReviewState, type compareScanFindings } from '../../shared/findingReview';
import { downloadSarifReport, downloadDependencySbom, downloadAssuranceReport } from '../utils/reportExport';

const labels: Record<ReviewState, string> = {
  unreviewed: 'Unreviewed', reviewed: 'Evidence reviewed', 'remediation-planned': 'Remediation planned', 'needs-follow-up': 'Needs follow-up',
};
const control = 'rounded-md border border-[#2C3650] bg-[#121726] px-3 py-2 text-sm text-[#EEF1F8]';
export function FindingReviewPanel({ finding, onSave }: { finding: Finding; onSave: (state: ReviewState) => Promise<void> }) {
  const [state,setState] = useState<ReviewState>(finding.review?.state ?? 'unreviewed');
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState('');
  async function save() {
    setBusy(true);setMessage('');
    try { await onSave(state);setMessage('Review saved.'); }
    catch { setMessage('Unable to save review. Please retry.'); }
    finally { setBusy(false); }
  }
  return <section className="rounded-xl border border-[#2C3650] bg-[#121726] p-4 space-y-3">
    <h2 className="font-semibold text-[#EEF1F8]">Finding review</h2>
    <p className="text-xs text-[#B4BDD0]">Review annotations do not change severity, verification status, or release blockers.</p>
    <div className="flex flex-wrap items-center gap-2">
      <label className="text-sm" htmlFor="finding-review-state">Review status</label>
      <select id="finding-review-state" className={control} value={state} disabled={busy} onChange={e => setState(e.target.value as ReviewState)}>
        {REVIEW_STATES.map(s => <option key={s} value={s}>{labels[s]}</option>)}
      </select>
      <button type="button" className={control} onClick={() => void save()} disabled={busy}>{busy ? 'Saving…' : 'Save review'}</button>
    </div>
    {finding.review && <p className="text-xs text-[#B4BDD0]">Saved: {labels[finding.review.state]} · {new Date(finding.review.reviewedAt).toLocaleString()}</p>}
    <p role="status" className="text-sm text-[#B4BDD0]">{message}</p>
    <details className="text-sm"><summary className="cursor-pointer">Review history ({finding.reviewHistory?.length ?? (finding.review ? 1 : 0)})</summary><ol className="mt-2 max-h-48 overflow-auto space-y-1 text-xs text-[#B4BDD0]">{[...(finding.reviewHistory ?? (finding.review ? [finding.review] : []))].reverse().map((event,i) => <li key={event.reviewedAt + ':' + i}>{labels[event.state]} · {new Date(event.reviewedAt).toLocaleString()}</li>)}</ol><p className="mt-2 text-xs text-[#B4BDD0]">Local annotation history, not a tamper-proof audit log. Up to 200 events per finding.</p></details>
  </section>;
}
type Comparison = NonNullable<ReturnType<typeof compareScanFindings>>;
export function ScanManagementPanel({ scan, recentScans, onCompare, onReassess }: { scan: ScanResult; recentScans: ScanSummaryItem[]; onCompare: (baselineId: string) => Promise<Comparison>; onReassess: () => void }) {
  const assurance = useMemo(() => assessAssurance(scan), [scan]);
  const [now,setNow] = useState(Date.now);
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 30000); return () => window.clearInterval(timer); }, []);
  const age = assessEvidenceAge(scan,now);
  const candidates = recentScans.filter(s => s.scanId !== scan.scanId && s.projectName === scan.project.projectName && s.mode === scan.mode && s.sourceType === scan.project.sourceType && ['completed','partial'].includes(s.status) && s.createdAt <= scan.createdAt);
  const [baseline,setBaseline] = useState('');
  const [comparison,setComparison] = useState<Comparison|null>(null);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState('');
  async function compare() {
    setBusy(true);setError('');setComparison(null);
    try { setComparison(await onCompare(baseline)); }
    catch { setError('Unable to compare. Select an accessible scan with matching analysis settings.'); }
    finally { setBusy(false); }
  }
  return <details className="relative z-10 mx-auto my-3 w-[calc(100%-2rem)] max-w-[1440px] rounded-xl border border-[#2C3650] bg-[#121726] p-3">
    <summary className="cursor-pointer font-semibold text-sm">Scan management and reporting</summary>
    <div className="mt-3 space-y-3 text-sm">
      <section aria-label="Assurance readiness" className="rounded-lg border border-[#2C3650] p-3 space-y-2">
        <h3 className="font-semibold">Sentinel Assurance</h3>
        <p>Readiness: {assurance.readiness.replaceAll('-', ' ')}. Verification: not issued.</p>
        <p className="text-xs text-[#B4BDD0]">{compareAssessedSnapshots(scan.project.assessedSnapshot, scan.project.assessedSnapshot) === 'matching-ingested-text' ? 'Recorded input snapshot identity (ingested text only).' : 'Input snapshot identity unavailable for this record.'} Current folder freshness: unknown until reassessed.</p>
        <ul className="list-disc pl-5 text-xs text-[#B4BDD0]">
          {assurance.reasons.map(reason => <li key={reason}>{reason.replaceAll('-', ' ')}</li>)}
        </ul>
        <p className="text-xs text-[#B4BDD0]">Additional evidence required for every project:</p>
        <ul className="list-disc pl-5 text-xs text-[#B4BDD0]">
          {assurance.requiredExternalEvidence.map(reason => <li key={reason}>{reason}</li>)}
        </ul>
        <p className="text-xs text-[#8792AB]">Local readiness assessment only. A lack of findings is not proof of security.</p>
        <button type="button" className={control} onClick={() => downloadAssuranceReport(scan)}>Download assurance evidence</button>
        <p className="text-xs text-[#B4BDD0]">Aggregate counts and recorded input identifier only. Independent review is not performed. Review before sharing.</p>
      </section>
      <section aria-label="Evidence age and reassessment" className="rounded-lg border border-[#2C3650] p-3 space-y-2">
        <h3 className="font-semibold">Reassessment status</h3>
        <p role="status">Evidence: {age.status.replaceAll('-', ' ')} · {age.reassessmentDue ? 'Reassessment due' : 'Within age policy'}</p>
        <p className="text-xs text-[#B4BDD0]">Age: {age.ageMs === null ? 'Unknown' : Math.floor(age.ageMs / 3600000) + ' hours'} · Review interval: {age.policyHours} hours. Live folder freshness is unknown. Folder monitoring is a separate opt-in CLI command, not connected to this scan record.</p>
        <button type="button" className={control} onClick={onReassess}>Start fresh assessment</button>
      </section>
      <p className="text-[#B4BDD0]">{scan.findings.filter(f => f.review && f.review.state !== 'unreviewed').length} of {scan.findings.length} findings have a review annotation.</p>
      <div className="flex flex-wrap gap-2"><button type="button" className={control} onClick={() => downloadSarifReport(scan)}>Download SARIF</button>
      <button type="button" className={control} onClick={() => downloadDependencySbom(scan)} disabled={!scan.project.dependencyInventories?.length}>Download SBOM</button></div>
      <p className="text-xs text-[#B4BDD0]">CycloneDX manifest inventory only; installed dependencies and dependency relationships are not verified. No inventory report means export is unavailable.</p>
      <p className="text-xs text-[#B4BDD0]">Local export includes rule metadata and eligible relative file locations, not source snippets. Review before sharing.</p>
      <div className="flex flex-wrap gap-2 items-center">
        <label htmlFor="comparison-baseline">Earlier scan</label>
        <select id="comparison-baseline" className={control+' max-w-full'} value={baseline} disabled={busy} onChange={e => {setBaseline(e.target.value);setComparison(null);setError('');}}>
          <option value="">{candidates.length ? 'Select a baseline' : 'No matching saved scan'}</option>
          {candidates.map(s => <option key={s.scanId} value={s.scanId}>{new Date(s.createdAt).toLocaleString()} · {s.status} · {s.uniqueFindingCount} findings</option>)}
        </select>
        <button type="button" className={control} disabled={busy || !baseline || !candidates.some(s => s.scanId === baseline)} onClick={() => void compare()}>{busy?'Comparing…':'Compare scans'}</button>
      </div>
      {comparison && <div role="status" className="space-y-1 text-sm">
        <p>Matched: {comparison.matched} · Newly observed: {comparison.newlyObserved} · Not observed: {comparison.notObserved}</p>
        <p className="text-xs text-[#B4BDD0]">{comparison.incomplete?'At least one scan has incomplete or unknown coverage. ':''}Exact fingerprint matching only. File or line changes can change identity. Not observed does not mean fixed.</p>
        <p className="text-xs text-[#B4BDD0]">Historical input comparison: {(comparison.snapshotComparison ?? 'unavailable').replaceAll('-', ' ')}. Matching admitted text does not establish current folder freshness, matching deployment state, or security approval.</p>
        {comparison.inventory ? <div className="mt-3 rounded-lg border border-[#2C3650] p-3 space-y-2">
          <h3 className="font-semibold">Dependency inventory changes</h3>
          <p>Listed components: {comparison.inventory.previousComponents} to {comparison.inventory.currentComponents}</p>
          <p>Unchanged packages: {comparison.inventory.unchangedPackages} · Newly listed: {comparison.inventory.newlyListedPackages} · No longer listed: {comparison.inventory.noLongerListedPackages} · Changed version sets: {comparison.inventory.changedVersionSets}</p>
          <p className="text-xs text-[#B4BDD0]">Current packages with unknown versions: {comparison.inventory.packagesWithUnknownVersions}. Omitted entries: {comparison.inventory.omittedEntries}. Reported parse errors: {comparison.inventory.reportedParseErrors}.{comparison.inventory.differentEcosystems?' Ecosystem coverage differs between reports.':''}</p>
          <p className="text-xs text-[#B4BDD0]">Manifest-derived observations only. These differences do not establish installations, removals, upgrades or dependency relationships.</p>
        </div> : <p className="text-xs text-[#B4BDD0]">Dependency comparison unavailable: both scans need an inventory report.</p>}
      </div>}
      {error && <p role="alert" className="text-sm">{error}</p>}
    </div>
  </details>;
}
