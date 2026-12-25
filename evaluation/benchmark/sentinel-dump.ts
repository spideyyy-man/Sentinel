// Same ingestion and pipeline options as `sentinel review`, keeping the CWE that the review reports omit.
// Usage: tsx evaluation/benchmark/sentinel-dump.ts <folder> <out.json>
import fs from 'node:fs';
import path from 'node:path';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { folderSources, ingest } from '../review';

console.log = console.info = console.error;
const [folder, out] = process.argv.slice(2);
const root = path.resolve(folder);
const { ingestion } = ingest(folderSources(root).sources, path.basename(root));
const scan = await runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, onlinePyPiOsvLookup: false });
fs.writeFileSync(out, JSON.stringify(scan.findings.map((f) => ({
  file: f.primaryFile, line: f.primaryLine, cwe: f.cweId ?? '', rule: f.ruleId ?? '', title: f.title, severity: f.severity,
  status: f.verificationStatus, confidence: f.confidence, traced: (f.taintPath?.length ?? 0) > 1, methods: f.detectionMethods,
  path: f.taintPath?.map((step) => `${step.file}:${step.line}`),
  places: f.evidence.map((e) => `${e.file}:${e.line}`),
})), null, 1));
// Findings lost to an exhausted analysis budget look like misses, so the log names it.
for (const note of JSON.stringify(scan).match(/[^"]*budget reached[^"]*/g) ?? []) console.error(note);
process.exit(0);
