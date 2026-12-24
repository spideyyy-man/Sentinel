/** Judges one grid case: did a finding of the expected class appear exactly when it should? */
import { PythonLanguageAdapter } from '../../../server/engine/adapters/pythonLanguageAdapter';
import { runScanPipeline } from '../../../server/engine/scanOrchestrator';
import type { GridCase } from './generate';

export async function judge(c: GridCase): Promise<{ ok: boolean; got: string[] }> {
  const files = Object.entries(c.files).map(([path, content]) => ({ path, content, size: Buffer.byteLength(content) }));
  // Policy cases are judged on the whole product: several of those rules are cross-language.
  if (c.dims.source === 'policy') {
    const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
    const scan = await runScanPipeline({ projectName: 'grid', sourceType: 'folder', sourceLabel: 'grid', files, totalFilesSeen: files.length, skippedFiles: 0, skippedReasons: [], totalBytes }, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
    const found = scan.findings.filter((f) => c.cwes.includes(String(f.cweId)));
    return { ok: found.length > 0 === c.expected, got: scan.findings.map((f) => `${f.ruleId}@${f.cweId}`) };
  }
  const result = await new PythonLanguageAdapter().analyze({ files, mode: 'fullstack' });
  if (result.completeness.filesParsedUnsuccessfully > 0) return { ok: false, got: ['parse-error'] };
  const got = result.detections.map((d) => `${d.ruleId}@${d.cweId}`);
  const hit = result.detections.some((d) => c.cwes.includes(String(d.cweId)));
  return { ok: hit === c.expected, got };
}
