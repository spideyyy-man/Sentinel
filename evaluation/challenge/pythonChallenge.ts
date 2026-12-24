// Scores the Python challenge corpus: a finding of the case's CWE family on the case's exact line.
// Usage: tsx evaluation/challenge/pythonChallenge.ts [batch1 ...]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { folderSources, ingest } from '../review';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), 'python');

const CWES: Record<string, number[]> = {
  'sql-injection': [89], 'path-traversal': [22, 23, 73, 434], 'template-injection': [1336, 94, 95],
  'open-redirect': [601], deserialization: [502], 'secret-logging': [532, 312], 'access-control': [284, 285, 306, 639, 862, 863],
  'mass-assignment': [915], ssrf: [918], xss: [79, 80], 'command-injection': [77, 78, 88], jwt: [345, 347],
  'code-injection': [94, 95], xxe: [611, 776], 'weak-random': [330, 338], 'weak-crypto': [327, 328, 916], 'insecure-temp': [377], 'insecure-config': [489], 'hardcoded-secret': [798],
};

export interface Case { id: string; file: string; line: number; class: string; label: 'vulnerable' | 'safe'; knownMiss?: boolean }
export interface Finding { file: string; line: number; cwe: string; rule: string }

export async function scoreBatch(batch: string) {
  const root = path.join(ROOT, batch);
  const { cases } = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8')) as { cases: Case[] };
  const { ingestion } = ingest(folderSources(root).sources.filter((s) => !s.path.endsWith('manifest.json')), batch);
  const scan = await runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
  const findings: Finding[] = scan.findings.map((f) => ({ file: f.primaryFile, line: f.primaryLine, cwe: f.cweId ?? '', rule: f.ruleId ?? f.title }));
  // Access control is a property of the whole handler: accept a finding anywhere from its `def` to the tagged line.
  const firstLine = (c: Case) => {
    if (c.class !== 'access-control') return c.line;
    const lines = fs.readFileSync(path.join(root, c.file), 'utf8').split('\n');
    for (let i = c.line - 1; i >= 0 && !/^class /.test(lines[i]); i--) if (/^\s*(?:async )?def /.test(lines[i])) return i + 1;
    return c.line;
  };
  const matches = (c: Case, f: Finding) =>
    f.file === c.file && f.line >= firstLine(c) && f.line <= c.line && CWES[c.class].includes(Number(f.cwe.replace(/\D/g, '')));
  const results = cases.map((c) => {
    const reported = findings.some((f) => matches(c, f));
    return { ...c, passed: reported === (c.label === 'vulnerable') };
  });
  const unlisted = findings.filter((f) => !cases.some((c) => matches(c, f)));
  return { batch, results, unlisted, findings };
}

export function summarize(results: { label: string; passed: boolean }[]) {
  const count = (label: string, passed: boolean) => results.filter((r) => r.label === label && r.passed === passed).length;
  const tp = count('vulnerable', true), fn = count('vulnerable', false), tn = count('safe', true), fp = count('safe', false);
  const pct = (a: number, b: number) => (b ? `${((100 * a) / b).toFixed(1)}%` : 'n/a');
  return `recall ${tp}/${tp + fn} (${pct(tp, tp + fn)}), safe cases flagged ${fp}/${fp + tn}, precision on cases ${pct(tp, tp + fp)}`;
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  console.info = console.error;
  const batches = process.argv.slice(2).length ? process.argv.slice(2) : fs.readdirSync(ROOT).sort();
  for (const batch of batches) {
    const { results, unlisted, findings } = await scoreBatch(batch);
    console.log(`\n== ${batch}: ${summarize(results)}`);
    for (const r of results.filter((x) => !x.passed)) {
      const near = findings.filter((f) => f.file === r.file && Math.abs(f.line - r.line) <= 2).map((f) => `${f.line}:${f.cwe}:${f.rule}`);
      console.log(`${r.label === 'vulnerable' ? 'MISS ' : 'FALSE'} ${r.id} ${r.class} ${r.file}:${r.line} ${near.length ? `[near ${near.join(' ')}]` : ''}`);
    }
    for (const f of unlisted) console.log(`UNLISTED ${f.file}:${f.line} ${f.cwe} ${f.rule}`);
  }
  process.exit(0);
}
