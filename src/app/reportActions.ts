import type { ScanResult } from '../../shared/types';

export async function exportReport(scan: ScanResult | null, format: 'json' | 'html'): Promise<void> {
  if (!scan) return;
  try {
    const reports = await import('../utils/reportExport');
    if (format === 'json') reports.downloadJsonReport(scan);
    else reports.downloadHtmlReport(scan);
  } catch {
    window.alert('Unable to prepare the report. Please retry the export.');
  }
}
