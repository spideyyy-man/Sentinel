import type { ScanResult } from './types';
import { maskReportSecrets } from './reportBuilder';

/** Export review metadata only: no source snippets, raw fingerprints or credential values. */
export function buildSarifReport(scan: ScanResult) {
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  const results = scan.findings.map(f => {
    const rawId = f.ruleId || f.cweId || 'SENTINEL-REVIEW';
    const ruleId = /^[A-Za-z0-9_-]{1,100}$/.test(rawId) && maskReportSecrets(rawId) === rawId ? rawId : 'SENTINEL-REVIEW';
    rules.set(ruleId, { id: ruleId, shortDescription: { text: 'Sentinel static analysis review' } });
    const file = f.primaryFile.replace(/\\/g, '/');
    const parts = file.split('/');
    const safePath = file.length <= 500 && !file.includes(':') && parts.every(p => p && p !== '.' && p !== '..' && /^[A-Za-z0-9._@ ()-]+$/.test(p)) && maskReportSecrets(file) === file;
    const locations = safePath && Number.isSafeInteger(f.primaryLine) && f.primaryLine > 0 ? [{
      physicalLocation: { artifactLocation: { uri: parts.map(encodeURIComponent).join('/') }, region: { startLine: f.primaryLine } },
    }] : [];
    const level = f.severity === 'Critical' || f.severity === 'High' ? 'error' : f.severity === 'Medium' ? 'warning' : 'note';
    return { ruleId, level, message: { text: 'Static analysis finding; review the original local report for evidence.' }, ...(locations.length ? { locations } : {}),
      properties: { severity: f.severity, verificationStatus: f.verificationStatus, reviewState: f.review?.state ?? 'unreviewed' } };
  });
  return { version: '2.1.0', $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json',
    runs: [{ tool: { driver: { name: 'Sentinel', rules: [...rules.values()] } }, results,
      properties: { scanStatus: scan.status, coverageNote: 'Static analysis scope only; missing findings do not prove remediation.' } }] };
}
