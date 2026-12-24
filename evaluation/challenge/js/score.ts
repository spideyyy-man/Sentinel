// Scores Sentinel on the challenge corpus. Usage: tsx evaluation/challenge/js/score.ts [batch...]
// The corpus is data: it is read and scanned, never executed.
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { runScanPipeline } from '../../../server/engine/scanOrchestrator';
import { folderSources, ingest } from '../../review';

export interface Case { file: string; line: number; class: string; label: 'vulnerable' | 'safe'; knownMiss?: boolean }

const CWES: Record<string, number[]> = {
  'path-traversal': [22, 23, 73],
  ssrf: [918],
  'sql-injection': [89],
  'nosql-injection': [943, 89, 1333],
  'secret-logging': [532],
  'access-control': [284, 285, 306, 639, 862, 863, 915],
  jwt: [287, 321, 327, 345, 347, 613, 798],
  'prototype-pollution': [915, 1321],
  xss: [79, 80],
  'command-injection': [77, 78, 88],
  'open-redirect': [601],
  'code-injection': [94, 95],
};

const root = import.meta.dirname;
export const cases: Case[] = JSON.parse(readFileSync(path.join(root, 'manifest.json'), 'utf8')).cases;
export const batches = readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();

export async function scoreBatch(batch: string) {
  const { ingestion } = ingest(folderSources(path.join(root, batch)).sources, batch);
  const scan = await runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
  const mine = cases.filter((c) => `${c.file}`.startsWith(`${batch}/`));
  const hits = new Map<Case, string[]>();
  const stray: string[] = [];
  for (const f of scan.findings) {
    const cwe = Number(/\d+/.exec(f.cweId ?? '')?.[0]);
    const where = `${batch}/${f.primaryFile}`;
    // A finding counts for the nearest case of its class, at most two lines away.
    const near = mine
      .filter((c) => c.file === where && CWES[c.class].includes(cwe) && Math.abs(c.line - f.primaryLine) <= 2)
      .sort((a, b) => Math.abs(a.line - f.primaryLine) - Math.abs(b.line - f.primaryLine))[0];
    const text = `${where}:${f.primaryLine} CWE-${cwe} ${f.ruleId ?? ''} ${f.title}`;
    if (near) hits.set(near, [...(hits.get(near) ?? []), text]);
    else stray.push(text);
  }
  const results = mine.map((c) => ({ ...c, pass: hits.has(c) === (c.label === 'vulnerable'), findings: hits.get(c) ?? [] }));
  return { results, stray };
}

export function summary(results: Array<Case & { pass: boolean }>) {
  const of = (label: string) => results.filter((r) => r.label === label);
  const found = of('vulnerable').filter((r) => r.pass).length;
  const alarms = of('safe').filter((r) => !r.pass).length;
  return `found ${found}/${of('vulnerable').length}, false alarms ${alarms}/${of('safe').length}`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const print = console.log;
  console.log = console.info = console.warn = console.error = () => {};
  const picked = process.argv.slice(2);
  for (const batch of picked.length ? picked : batches) {
    const { results, stray } = await scoreBatch(batch);
    print(`== ${batch}: ${summary(results)}`);
    for (const cls of [...new Set(results.map((r) => r.class))].sort()) print(`   ${cls}: ${summary(results.filter((r) => r.class === cls))}`);
    for (const r of results.filter((x) => !x.pass)) {
      print(`${r.label === 'safe' ? 'FALSE-ALARM' : 'MISS'} ${r.class} ${r.file}:${r.line}${r.knownMiss ? ' (known)' : ''} ${r.findings.join(' | ')}`);
    }
    for (const r of results.filter((x) => x.pass && x.knownMiss)) print(`NOW-PASSING ${r.class} ${r.file}:${r.line}`);
    for (const line of stray) print(`STRAY ${line}`);
  }
  process.exit(0);
}
