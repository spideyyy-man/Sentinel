/**
 * Runs the grid through the Python adapter and groups failures by dimension.
 * Usage: tsx evaluation/grid/python/run.ts [seed...]     (GRID_OUT=<file> writes every failing case)
 */
import fs from 'node:fs';
import os from 'node:os';
import { PythonLanguageAdapter } from '../../../server/engine/adapters/pythonLanguageAdapter';
import { runScanPipeline } from '../../../server/engine/scanOrchestrator';
import { buildGrid, type GridCase } from './generate';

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

async function main(seeds: number[]) {
  const cases = seeds.flatMap((seed) => buildGrid(seed).map((c) => ({ ...c, id: `s${seed}/${c.id}` })));
  const results: { c: GridCase; ok: boolean; got: string[] }[] = [];
  let next = 0;
  const started = Date.now();
  await Promise.all(Array.from({ length: Math.max(2, os.cpus().length) }, async () => {
    while (next < cases.length) {
      const c = cases[next++];
      results.push({ c, ...(await judge(c)) });
    }
  }));
  results.sort((a, b) => (a.c.id < b.c.id ? -1 : 1));

  const failed = results.filter((r) => !r.ok);
  const vulnerable = results.filter((r) => r.c.expected);
  const safe = results.filter((r) => !r.c.expected);
  const rate = (list: typeof results) => `${list.filter((r) => r.ok).length}/${list.length} (${((100 * list.filter((r) => r.ok).length) / (list.length || 1)).toFixed(1)}%)`;
  console.log(`cells: ${results.length}  seeds: ${seeds.join(',')}  seconds: ${Math.round((Date.now() - started) / 1000)}`);
  console.log(`pass: ${rate(results)}  detected (vulnerable): ${rate(vulnerable)}  quiet (safe): ${rate(safe)}`);
  console.log(`parse errors: ${failed.filter((r) => r.got[0] === 'parse-error').length}`);

  const group = (title: string, key: (r: (typeof results)[number]) => string, limit = 40) => {
    const counts = new Map<string, number>();
    for (const r of failed) counts.set(key(r), (counts.get(key(r)) ?? 0) + 1);
    console.log(`\n## ${title}`);
    for (const [k, n] of [...counts].sort((a, b) => b[1] - a[1]).slice(0, limit)) console.log(`${String(n).padStart(5)}  ${k}  of ${results.filter((r) => key(r) === k).length}`);
  };
  const kind = (r: { c: GridCase }) => (r.c.expected ? 'MISS' : 'FP');
  group('by class and kind', (r) => `${kind(r)} ${r.c.dims.class}`);
  group('by source', (r) => `${kind(r)} ${r.c.dims.source}`);
  group('by propagation', (r) => `${kind(r)} ${r.c.dims.propagation}`);
  group('by protection', (r) => `${kind(r)} ${r.c.dims.class}:${r.c.dims.protection}`, 80);
  group('by sink', (r) => `${kind(r)} ${r.c.dims.class}:${r.c.dims.sink}`, 60);

  console.log('\n## samples');
  const seen = new Set<string>();
  for (const r of failed) {
    const signature = `${kind(r)} ${r.c.dims.class} ${r.c.dims.source === 'policy' ? r.c.dims.sink : `${r.c.dims.protection} ${r.c.dims.source === 'flask' ? r.c.dims.propagation : r.c.dims.source}`}`;
    if (seen.has(signature) || seen.size >= Number(process.env.GRID_SAMPLES ?? 60)) continue;
    seen.add(signature);
    console.log(`\n--- ${kind(r)} ${r.c.id}  got: ${r.got.join(' ') || 'nothing'}`);
    for (const [file, content] of Object.entries(r.c.files)) console.log(`# ${file}\n${content.trimEnd()}`);
  }
  console.log('\n## all failures');
  for (const r of failed) console.log(`${kind(r)} ${r.c.id} :: ${r.got.join(' ')}`);
  if (process.env.GRID_OUT) fs.writeFileSync(process.env.GRID_OUT, JSON.stringify(failed.map((r) => ({ id: r.c.id, expected: r.c.expected, got: r.got, files: r.c.files })), null, 1));
  // Ratchet: CI fails when the grid gets worse than the recorded floor.
  const floor = Number(process.env.GRID_FLOOR ?? 0);
  if ((100 * (results.length - failed.length)) / results.length < floor) { console.error(`pass rate below the floor of ${floor}%`); process.exitCode = 1; }
}

const seeds = process.argv.slice(2).map(Number);
await main(seeds.length ? seeds : [1]);
