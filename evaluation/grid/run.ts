// Scans every grid case and reports failures grouped by cause. Cases are data: nothing in them is executed.
// Usage: tsx evaluation/grid/run.ts [out.json]     (GRID_SEED, GRID_FILTER=regex, GRID_MIN=percent)
import { fork } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { buildGrid, type GridCase } from './generate';
import { buildRuleGrid } from './rules';

interface Result { id: string; pass: boolean; found: string[]; stray: string[] }

const SELF = fileURLToPath(import.meta.url);
// Hardening advice that any small project earns: not a verdict on the case.
const NEUTRAL = new Set([353, 693, 1021, 250, 1395, 1104]);

function grid(): GridCase[] {
  const seed = Number(process.env.GRID_SEED ?? 1);
  const filter = process.env.GRID_FILTER ? new RegExp(process.env.GRID_FILTER) : null;
  return [...buildGrid(seed), ...buildRuleGrid(seed)].filter((c) => !filter || filter.test(c.id));
}

async function scan(c: GridCase): Promise<Result> {
  const files = Object.entries(c.files).map(([p, content]) => ({ path: p, content, size: Buffer.byteLength(content) }));
  const ingestion = {
    projectName: 'case', sourceType: 'folder' as const, sourceLabel: 'case', files,
    totalFilesSeen: files.length, skippedFiles: 0, skippedReasons: [], totalBytes: files.reduce((a, f) => a + f.size, 0),
  };
  const result = await runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
  const found = result.findings
    .map((f) => ({ rule: f.ruleId ?? f.title, cwe: Number(/\d+/.exec(f.cweId ?? '')?.[0] ?? 0), severity: f.severity, line: f.primaryLine, file: f.primaryFile }))
    .filter((f) => !NEUTRAL.has(f.cwe));
  const hits = found.filter((f) => c.cwes.includes(f.cwe));
  return {
    id: c.id,
    pass: c.vulnerable ? hits.length > 0 : hits.length === 0,
    found: found.map((f) => `${f.rule}@${f.file}:${f.line}`),
    stray: found.filter((f) => !c.cwes.includes(f.cwe) && /Critical|High/.test(f.severity)).map((f) => f.rule),
  };
}

function report(cases: GridCase[], results: Result[], out?: string) {
  const byId = new Map(results.map((r) => [r.id, r]));
  const rows = cases.map((c) => ({ ...c, result: byId.get(c.id) }));
  const failed = rows.filter((c) => !c.result?.pass);
  const rate = (list: typeof rows) => `${list.filter((c) => c.result?.pass).length}/${list.length}`;
  const percent = (list: typeof rows) => (100 * list.filter((c) => c.result?.pass).length) / (list.length || 1);
  console.log(`## Grid: ${rows.length} cells, ${rate(rows)} pass (${percent(rows).toFixed(1)}%)`);
  console.log(`vulnerable cells found: ${rate(rows.filter((c) => c.vulnerable))}; safe cells quiet: ${rate(rows.filter((c) => !c.vulnerable))}`);
  for (const dimension of ['vuln', 'source', 'propagation', 'protection', 'variant'] as const) {
    console.log(`\n### by ${dimension}`);
    const values = [...new Set(rows.map((c) => c[dimension]))];
    for (const v of values) {
      const list = rows.filter((c) => c[dimension] === v);
      const missed = list.filter((c) => !c.result?.pass && c.vulnerable).length;
      const noisy = list.filter((c) => !c.result?.pass && !c.vulnerable).length;
      if (missed || noisy) console.log(`${v}: ${rate(list)} (missed ${missed}, false alarm ${noisy})`);
    }
  }
  // A cause shows up as the pair of dimensions whose cells nearly all fail.
  console.log('\n### failure clusters');
  const groups = new Map<string, { bad: typeof rows; all: number }>();
  const pairs = [['vuln', 'source'], ['vuln', 'propagation'], ['source', 'propagation'], ['vuln', 'variant'], ['source', 'protection']] as const;
  for (const c of rows) {
    for (const [a, b] of pairs) {
      const key = `${a}=${c[a]} ${b}=${c[b]} expected=${c.vulnerable ? 'finding' : 'quiet'}`;
      const g = groups.get(key) ?? { bad: [], all: 0 };
      g.all++;
      if (!c.result?.pass) g.bad.push(c);
      groups.set(key, g);
    }
  }
  const open = new Set(failed.map((c) => c.id));
  const ranked = [...groups].filter(([, g]) => g.bad.length >= 2 && g.bad.length / g.all >= 0.5)
    .sort((a, b) => b[1].bad.length / b[1].all - a[1].bad.length / a[1].all || b[1].bad.length - a[1].bad.length);
  let shown = 0;
  for (const [key, g] of ranked) {
    const fresh = g.bad.filter((c) => open.has(c.id));
    if (fresh.length < 2 || shown >= 60) continue;
    shown++;
    console.log(`${key}: ${g.bad.length}/${g.all} fail, e.g. ${fresh[0].id} [${fresh[0].result?.found.join(' ') ?? 'no result'}]`);
    for (const c of g.bad) open.delete(c.id);
  }
  const stray = new Map<string, number>();
  for (const c of rows) for (const s of c.result?.stray ?? []) stray.set(`${s} on ${c.vuln}`, (stray.get(`${s} on ${c.vuln}`) ?? 0) + 1);
  console.log('\n### other High or Critical findings on cells of another class');
  for (const [k, v] of [...stray].sort((a, b) => b[1] - a[1]).slice(0, 25)) console.log(`${k}: ${v}`);
  if (out) {
    fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
    fs.writeFileSync(out, JSON.stringify(failed.map((c) => ({ id: c.id, vulnerable: c.vulnerable, variant: c.variant, found: c.result?.found, files: c.files })), null, 1));
  }
  return percent(rows);
}

async function main() {
  const cases = grid();
  const shard = process.env.GRID_SHARD;
  if (shard !== undefined) {
    const [index, count] = shard.split('/').map(Number);
    const results: Result[] = [];
    console.log = console.info = console.warn = () => {};
    for (let i = index; i < cases.length; i += count) {
      try {
        results.push(await scan(cases[i]));
      } catch (error) {
        results.push({ id: cases[i].id, pass: false, found: [`SCAN-ERROR ${String(error)}`], stray: [] });
      }
    }
    process.send!(results, () => process.exit(0));
    return;
  }
  const count = Math.max(1, os.cpus().length);
  const started = Date.now();
  const results = (await Promise.all(Array.from({ length: count }, (_, i) => new Promise<Result[]>((resolve, reject) => {
    const child = fork(SELF, [], { env: { ...process.env, GRID_SHARD: `${i}/${count}` }, stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
    let got: Result[] | undefined;
    child.on('message', (m) => { got = m as Result[]; });
    child.on('exit', (code) => (got ? resolve(got) : reject(new Error(`grid shard ${i} exited ${code}`))));
  })))).flat();
  const passed = report(cases, results, process.argv[2]);
  console.log(`\nran in ${Math.round((Date.now() - started) / 1000)}s on ${count} processes`);
  if (passed < Number(process.env.GRID_MIN ?? 0)) process.exit(1);
}

await main();
