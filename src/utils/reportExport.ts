import {
  buildHtmlReport,
  buildJsonReportPayload,
  buildSafeReportFilename,
  escapeHtml,
  maskReportSecrets,
} from '../../shared/reportBuilder';
import type { ScanResult } from '../../shared/types';
import { buildSarifReport } from '../../shared/sarifReport';
import { buildDependencySbom } from '../../shared/dependencySbom';
import { buildAssuranceReport } from '../../shared/assuranceReport';

export function downloadAssuranceReport(scan: ScanResult): void {
  triggerDownload('sentinel-assurance-evidence.json', JSON.stringify(buildAssuranceReport(scan), null, 2), 'application/json;charset=utf-8');
}

export function downloadDependencySbom(scan: ScanResult): void {
  const filename = buildSafeReportFilename(scan, 'json').replace(/\.json$/, '.cdx.json');
  triggerDownload(filename, JSON.stringify(buildDependencySbom(scan), null, 2), 'application/json;charset=utf-8');
}

export function downloadSarifReport(scan: ScanResult): void {
  const filename = buildSafeReportFilename(scan, 'json').replace(/\.json$/, '.sarif');
  triggerDownload(filename, JSON.stringify(buildSarifReport(scan), null, 2), 'application/sarif+json;charset=utf-8');
}

export { buildHtmlReport, buildJsonReportPayload, buildSafeReportFilename, escapeHtml, maskReportSecrets };

function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadJsonReport(scan: ScanResult): void {
  const filename = buildSafeReportFilename(scan, 'json');
  const json = buildJsonReportPayload(scan);
  triggerDownload(filename, json, 'application/json;charset=utf-8');
}

export function downloadHtmlReport(scan: ScanResult): void {
  const filename = buildSafeReportFilename(scan, 'html');
  const html = buildHtmlReport(scan);
  triggerDownload(filename, html, 'text/html;charset=utf-8');
}
