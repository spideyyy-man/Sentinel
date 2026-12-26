import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { runScanPipeline } from '../server/engine/scanOrchestrator';
import {
  INGESTION_LIMITS,
  classifyPathForIngestion,
  computeIngestionPriority,
  isIgnoredDirectoryName,
  looksLikeBinaryBytes,
} from '../shared/ingestionFilter';
import { maskReportSecrets } from '../shared/reportBuilder';
import { buildSarifReport } from '../shared/sarifReport';
import { SEVERITY_ORDER } from '../shared/taxonomy';
import type { Finding, IngestedFile, IngestionResult, ScanResult, Severity } from '../shared/types';
import { aiReview, canCallClaude, type AiOutcome } from './aiReview';

export const REVIEW_USAGE = `Usage: sentinel review <folder> [options]
  --base <git-ref>       Compare against a git commit/branch/tag (read with git, never checked out)
  --baseline <file>      Compare against a result saved earlier with --save
  --save <file>          Save this result as a baseline
  --fail-on <level>      critical | high | medium | low | none (default: high)
  --suppressions <file>  Use this suppression file instead of the baseline's .sentinel.json
  --markdown <file>      Write the markdown report (default: stdout)
  --sarif <file>         Write a SARIF 2.1.0 report of new findings
  --strict               Report and gate on high-confidence findings only (fewer false alarms, more misses)
  --online               Query OSV.dev for dependency advisories (default: offline)
  --ai                   Also ask Claude to check each finding and to look at access control, login and business
                         logic. Sends source code to Anthropic and costs money; run "sentinel connect" once to
                         sign in, or set ANTHROPIC_API_KEY. Never changes the exit code
  --ai-max-usd <n>       Stop the AI review before it can cost more than this (default: 2)
Exit codes: 0 pass, 1 new findings at or above --fail-on, 2 scan incomplete, 3 usage or setup error`;

const SUPPRESSION_FILE = '.sentinel.json';
const BASELINE_FORMAT = 'sentinel-review-baseline-v1';
const ZERO_WIDTH_SPACE = String.fromCharCode(0x200b);

interface Entry { key: string; severity: Severity; title: string; file: string; line: number }
interface Baseline { format: string; complete: boolean; findings: Entry[]; suppressions: string | null }
interface Suppression { reason: string; rule?: string; path?: string; fingerprint?: string; expires?: string }
interface Item extends Entry { finding: Finding; suppression?: Suppression }
interface Source { path: string; size: number; read: () => Buffer }
export interface ReviewOutcome { code: 0 | 1 | 2 | 3; markdown: string; sarif?: string }

/** Turns a list of source files into an ingestion, recording everything that should have been read but was not. */
export function ingest(sources: Source[], projectName: string): { ingestion: IngestionResult; gaps: string[] } {
  const files: IngestedFile[] = [];
  const gaps: string[] = [];
  let skipped = 0;
  let totalBytes = 0;
  const ordered = [...sources].sort((a, b) =>
    computeIngestionPriority(a.path) - computeIngestionPriority(b.path) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const source of ordered) {
    if (!classifyPathForIngestion(source.path).accepted) { skipped++; continue; }
    if (files.length >= INGESTION_LIMITS.maxFiles) { gaps.push(`${source.path}: over the analyzable file limit`); skipped++; continue; }
    if (source.size > INGESTION_LIMITS.maxFileBytes) { gaps.push(`${source.path}: over the single-file size limit`); skipped++; continue; }
    if (totalBytes + source.size > INGESTION_LIMITS.maxUncompressedBytes) { gaps.push(`${source.path}: over the total size limit`); skipped++; continue; }
    let buffer: Buffer;
    try { buffer = source.read(); } catch { gaps.push(`${source.path}: unreadable`); skipped++; continue; }
    if (looksLikeBinaryBytes(buffer)) { gaps.push(`${source.path}: source file with binary content`); skipped++; continue; }
    totalBytes += buffer.length;
    files.push({ path: source.path, content: buffer.toString('utf8'), size: buffer.length });
  }
  return {
    ingestion: { projectName, sourceType: 'folder', sourceLabel: projectName, files, totalFilesSeen: sources.length, skippedFiles: skipped, skippedReasons: [], totalBytes },
    gaps,
  };
}

/** Lists a local folder without following symlinks. */
export function folderSources(root: string): { sources: Source[]; gaps: string[] } {
  const sources: Source[] = [];
  const gaps: string[] = [];
  let seen = 0;
  const walk = (dir: string, prefix: string): void => {
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { gaps.push(`${prefix || '.'}: unreadable directory`); return; }
    for (const entry of entries) {
      if (++seen > INGESTION_LIMITS.maxTotalEntriesSeen) return;
      const full = path.join(dir, entry.name);
      const relative = prefix + entry.name;
      if (entry.isDirectory()) {
        if (!isIgnoredDirectoryName(entry.name)) walk(full, relative + '/');
      } else if (entry.isFile()) {
        try { sources.push({ path: relative, size: fs.statSync(full).size, read: () => fs.readFileSync(full) }); }
        catch { gaps.push(`${relative}: unreadable`); }
      }
    }
  };
  walk(root, '');
  if (seen > INGESTION_LIMITS.maxTotalEntriesSeen) gaps.push('folder has too many entries to inspect');
  return { sources, gaps };
}

/** Argument arrays only (no shell); the reviewed repository cannot trigger hooks, monitors or lazy fetches. */
function git(root: string, args: string[], input?: string): Buffer {
  return execFileSync('git', ['-C', root, '-c', 'core.fsmonitor=false', ...args], {
    input,
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
  });
}

/** Files of the folder as they were at a ref, read straight from the object database. */
function gitSources(root: string, ref: string): Source[] {
  const commit = git(root, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`]).toString('utf8').trim();
  const blobs: { path: string; sha: string; size: number }[] = [];
  for (const record of git(root, ['ls-tree', '-r', '-z', '--long', commit]).toString('utf8').split('\0')) {
    const match = /^100\d{3} blob ([0-9a-f]+) +(\d+)\t([\s\S]+)$/.exec(record);
    if (!match) continue;
    const file = match[3];
    // The working-tree walk never descends into these, so the base must not either.
    if (!file.split('/').slice(0, -1).some(isIgnoredDirectoryName)) blobs.push({ sha: match[1], size: Number(match[2]), path: file });
  }
  const wanted = blobs.filter((b) => b.path === SUPPRESSION_FILE || (b.size <= INGESTION_LIMITS.maxFileBytes && classifyPathForIngestion(b.path).accepted));
  const contents = new Map<string, Buffer>();
  if (wanted.length > 0) {
    const out = git(root, ['cat-file', '--batch'], wanted.map((b) => b.sha).join('\n') + '\n');
    let offset = 0;
    for (const blob of wanted) {
      const headerEnd = out.indexOf(10, offset);
      const header = out.subarray(offset, headerEnd).toString('utf8').split(' ');
      if (headerEnd < 0 || header[1] !== 'blob') throw new Error(`git could not read ${blob.path} at ${ref}`);
      const size = Number(header[2]);
      contents.set(blob.path, out.subarray(headerEnd + 1, headerEnd + 1 + size));
      offset = headerEnd + size + 2;
    }
  }
  return blobs.map((b) => ({
    path: b.path,
    size: b.size,
    read: () => {
      const content = contents.get(b.path);
      if (!content) throw new Error('not loaded');
      return content;
    },
  }));
}

/** Why a scan cannot be trusted as a complete answer. Empty means complete for the declared scope. */
export function incompleteReasons(scan: ScanResult, online: boolean): string[] {
  const reasons: string[] = [];
  if (scan.status !== 'completed' && scan.status !== 'partial') reasons.push(`scan ${scan.status}`);
  for (const engine of scan.engines) {
    // Optional external binaries are switched off for determinism; OSV is out of scope when offline.
    if (engine.id === 'external-semgrep-gitleaks' || (engine.id === 'layer4-osv' && !online)) continue;
    if (['partial', 'failed', 'unavailable'].includes(engine.status)) reasons.push(`${engine.name}: ${engine.status}`);
  }
  const analysis = scan.coverage.analysisCompleteness;
  if (analysis && analysis.filesParsedUnsuccessfully > 0) reasons.push(`${analysis.filesParsedUnsuccessfully} file(s) failed to parse`);
  reasons.push(...(analysis?.budgetExhaustionReasons ?? []));
  for (const language of scan.project.languages) {
    if (language.supported === 'unsupported') reasons.push(`${language.name} (${language.fileCount} file(s)) is not analyzed`);
  }
  return reasons;
}

/** Identity independent of line numbers: file, rule, title and the text of the flagged line. */
function toItems(scan: ScanResult, files: IngestedFile[]): Item[] {
  const lines = new Map(files.map((f) => [f.path, f.content.split('\n')]));
  return scan.findings.map((finding) => {
    const text = (lines.get(finding.primaryFile)?.[finding.primaryLine - 1] ?? '').trim().replace(/\s+/g, ' ');
    const identity = [finding.primaryFile, finding.ruleId ?? finding.cweId ?? finding.vulnerabilityCategory,
      finding.title.replace(/\bline \d+/gi, 'line'), maskReportSecrets(text)];
    return {
      key: createHash('sha256').update(JSON.stringify(identity)).digest('hex').slice(0, 32),
      severity: finding.severity,
      title: maskReportSecrets(finding.title),
      file: finding.primaryFile,
      line: finding.primaryLine,
      finding,
    };
  });
}

/** Multiset comparison, so a second copy of an existing flaw still counts as new. */
export function compareKeys<T extends { key: string }, B extends { key: string }>(current: T[], baseline: B[]) {
  const remaining = new Map<string, B[]>();
  for (const b of baseline) remaining.set(b.key, [...(remaining.get(b.key) ?? []), b]);
  const added: T[] = [];
  const unchanged: T[] = [];
  for (const item of current) (remaining.get(item.key)?.pop() ? unchanged : added).push(item);
  return { added, unchanged, fixed: [...remaining.values()].flat() };
}

export function parseSuppressions(text: string): Suppression[] {
  const parsed = JSON.parse(text) as { suppressions?: unknown } | null;
  const list = parsed?.suppressions;
  if (!Array.isArray(list)) throw new Error(`${SUPPRESSION_FILE}: expected { "suppressions": [...] }`);
  return list.map((raw: unknown, index: number) => {
    const s = (raw ?? {}) as Record<string, unknown>;
    const fail = (why: string) => new Error(`${SUPPRESSION_FILE}: suppression #${index + 1} ${why}`);
    for (const field of ['reason', 'rule', 'path', 'fingerprint', 'expires']) {
      if (s[field] !== undefined && typeof s[field] !== 'string') throw fail(`has a non-text "${field}"`);
    }
    const value = s as unknown as Suppression;
    if (!value.reason?.trim()) throw fail('needs a reason');
    if (!value.fingerprint && !value.path) throw fail('needs a "fingerprint" or a "path"');
    if (value.expires !== undefined) {
      const date = new Date(`${value.expires}T00:00:00Z`);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value.expires) || Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value.expires) {
        throw fail('has an invalid "expires" date (YYYY-MM-DD)');
      }
    }
    return value;
  });
}

const expired = (s: Suppression): boolean => s.expires !== undefined && s.expires < new Date().toISOString().slice(0, 10);

function matches(s: Suppression, item: Item): boolean {
  return (!s.fingerprint || s.fingerprint === item.key) &&
    (!s.rule || s.rule === (item.finding.ruleId ?? item.finding.cweId)) &&
    (!s.path || (s.path.endsWith('/') ? item.file.startsWith(s.path) : item.file === s.path));
}

/** Markdown-safe: names and titles come from the code under review. */
const md = (value: string): string => maskReportSecrets(value)
  .replace(/[\r\n]+/g, ' ')
  .replace(/&/g, '&amp;')
  .replace(/[\\`*_[\]<>|#~]/g, '\\$&')
  // Zero-width breaks stop mentions, issue references and bare-URL autolinks.
  .replace(/[@#]|:(?=\/\/)|www(?=\.)|GH(?=-\d)/gi, '$&' + ZERO_WIDTH_SPACE);

const row = (e: Entry): string =>
  `- **${md(e.severity)}** ${md(e.title)} (${md(e.file)}:${Number(e.line)}) fingerprint ${md(e.key)}`;

function section(title: string, rows: string[]): string[] {
  return rows.length ? ['', `## ${title} (${rows.length})`, '', ...rows] : [];
}

function readBaseline(file: string): Baseline {
  const data = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<Baseline> | null;
  const valid = data?.format === BASELINE_FORMAT && Array.isArray(data.findings) &&
    data.findings.every((f) => typeof f?.key === 'string' && typeof f.title === 'string' && typeof f.file === 'string' && typeof f.severity === 'string') &&
    (data.suppressions === null || typeof data.suppressions === 'string');
  if (!valid) throw new Error(`${file} is not a Sentinel review baseline (create one with --save)`);
  return data as Baseline;
}

async function review(args: string[], cwd: string): Promise<ReviewOutcome> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      base: { type: 'string' }, baseline: { type: 'string' }, save: { type: 'string' }, 'fail-on': { type: 'string' },
      suppressions: { type: 'string' }, markdown: { type: 'string' }, sarif: { type: 'string' },
      online: { type: 'boolean' }, ai: { type: 'boolean' }, 'ai-max-usd': { type: 'string' }, strict: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) return { code: 0, markdown: REVIEW_USAGE + '\n' };
  if (positionals.length !== 1) throw new Error(`Give exactly one folder to review.\n${REVIEW_USAGE}`);
  if (values.base !== undefined && values.baseline !== undefined) throw new Error('Use either --base or --baseline, not both.');
  const failOn = (values['fail-on'] ?? 'high').toLowerCase();
  if (!['critical', 'high', 'medium', 'low', 'none'].includes(failOn)) throw new Error(`Invalid --fail-on "${failOn}".`);
  const threshold = SEVERITY_ORDER.findIndex((s) => s.toLowerCase() === failOn);

  const aiMaxUsd = Number(values['ai-max-usd'] ?? 2);
  if (!(aiMaxUsd > 0 && Number.isFinite(aiMaxUsd))) throw new Error('--ai-max-usd needs an amount above 0.');
  // Checked before the scan. Being signed in is not enough to start spending: only --ai is.
  if (values.ai && !canCallClaude()) throw new Error('--ai needs a Claude Console account: run "sentinel connect" to sign in with your browser, or set ANTHROPIC_API_KEY.');

  const root = path.resolve(cwd, positionals[0]);
  if (!fs.statSync(root).isDirectory()) throw new Error(`${root} is not a folder.`);
  const inside = (file: string): boolean => {
    const relative = path.relative(root, file);
    return !relative.startsWith('..') && !path.isAbsolute(relative);
  };
  const online = values.online === true;
  const projectName = path.basename(root) || 'project';
  const scan = (ingestion: IngestionResult): Promise<ScanResult> => runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { offlineMode: !online },
    onlinePyPiOsvLookup: online,
  });
  const notes: string[] = [];

  const headFile = path.join(root, SUPPRESSION_FILE);
  const headSuppressions = fs.existsSync(headFile) && fs.lstatSync(headFile).isFile() ? fs.readFileSync(headFile, 'utf8') : null;

  let baseline: Entry[] = [];
  let trusted: string | null = headSuppressions;
  let before: IngestionResult | undefined;
  if (values.base !== undefined) {
    const sources = gitSources(root, values.base);
    const config = sources.find((s) => s.path === SUPPRESSION_FILE);
    trusted = config ? config.read().toString('utf8') : null;
    const base = ingest(sources, projectName);
    before = base.ingestion;
    if (before.files.length > 0) {
      const result = await scan(before);
      baseline = toItems(result, before.files).map(({ finding: _finding, ...entry }) => entry);
      if (base.gaps.length + incompleteReasons(result, online).length > 0) {
        notes.push('The baseline scan was incomplete: some "new" findings may be old, and "fixed" counts are unreliable.');
      }
    }
  } else if (values.baseline !== undefined) {
    const file = path.resolve(cwd, values.baseline);
    const saved = readBaseline(file);
    baseline = saved.findings;
    trusted = saved.suppressions;
    if (inside(file)) notes.push('The baseline file is inside the reviewed folder; make sure the change under review cannot edit it.');
    if (!saved.complete) notes.push('The saved baseline came from an incomplete scan: "fixed" counts are unreliable.');
  } else {
    notes.push('No --base or --baseline given: every finding is reported as new.');
  }

  const compared = values.base !== undefined || values.baseline !== undefined;
  if (values.suppressions !== undefined) {
    const file = path.resolve(cwd, values.suppressions);
    trusted = fs.readFileSync(file, 'utf8');
    if (inside(file)) notes.push('The --suppressions file is inside the reviewed folder; make sure the change under review cannot edit it.');
  } else if (compared) {
    if (headSuppressions?.replace(/\r\n/g, '\n') !== trusted?.replace(/\r\n/g, '\n')) {
      notes.push(`${SUPPRESSION_FILE} differs from the baseline version. The changed version was NOT applied; review it as part of this change.`);
    }
  } else if (trusted !== null) {
    notes.push(`Suppressions were read from the reviewed folder's own ${SUPPRESSION_FILE}.`);
  }
  const suppressions = trusted === null ? [] : parseSuppressions(trusted);

  const current = folderSources(root);
  const head = ingest(current.sources, projectName);
  const result = await scan(head.ingestion);
  const incomplete = [...current.gaps, ...head.gaps, ...incompleteReasons(result, online)];
  if (head.ingestion.files.length === 0) incomplete.push('no analyzable files');

  const items = toItems(result, head.ingestion.files);
  for (const item of items) item.suppression = suppressions.find((s) => !expired(s) && matches(s, item));
  const { added, unchanged, fixed } = compareKeys(items, baseline);
  const unsuppressed = added.filter((i) => !i.suppression);
  // Applied to the report only, so saved baselines stay comparable between strict and normal runs.
  const open = values.strict ? unsuppressed.filter((i) => i.finding.confidence === 'High') : unsuppressed;
  if (values.strict) notes.push(`Strict mode: ${unsuppressed.length - open.length} new lower-confidence finding(s) not shown or gated.`);
  const suppressed = items.filter((i) => i.suppression);
  const blocking = threshold < 0 ? [] : open.filter((i) => SEVERITY_ORDER.indexOf(i.severity) <= threshold);
  const code = incomplete.length > 0 ? 2 : blocking.length > 0 ? 1 : 0;
  const verdict = code === 2 ? 'INCOMPLETE (not a pass)' : code === 1 ? 'FAIL' : 'PASS';

  const old = before && new Map(before.files.map((f) => [f.path, f.content]));
  const changed = old && new Set(head.ingestion.files.filter((f) => old.get(f.path) !== f.content).map((f) => f.path));
  const ai: AiOutcome = values.ai ? await aiReview(head.ingestion.files, changed, aiMaxUsd, open.map((i) => ({
    key: i.key, file: i.file, line: i.line, rule: i.finding.ruleId ?? i.finding.vulnerabilityCategory, title: i.title,
    places: [...(i.finding.taintPath ?? []), ...i.finding.evidence].map((p) => p.file),
  }))) : { findings: [], dismissed: new Map(), notes: [] };
  notes.push(...ai.notes);

  const markdown = [
    `# Sentinel review: ${verdict}`,
    '',
    `New: ${open.length} (${blocking.length} at or above gate "${failOn}") | Fixed: ${fixed.length} | Unchanged: ${unchanged.filter((i) => !i.suppression).length} | Suppressed: ${suppressed.length}`,
    ...section('Scan incomplete', incomplete.map((r) => `- ${md(r)}`)),
    ...section('Notes', notes.map((n) => `- ${n}`)),
    ...section('New findings', open.filter((i) => !ai.dismissed.has(i.key)).map(row)),
    ...section('Probably false alarms, according to the AI check', open.filter((i) => ai.dismissed.has(i.key)).map((i) => {
      const d = ai.dismissed.get(i.key)!;
      return `${row(i)}: ${md(d.reason)} (${md(d.file)}:${d.line})`;
    })),
    ...section('AI suggestions, not verified', ai.findings.map((f) =>
      `- **${md(f.severity)}** ${md(f.title)} (${md(f.file)}:${Number(f.line)}), ${md(f.category)}. ${md(f.why)} Fix: ${md(f.fix)}`)),
    ...section('Suppressed findings', suppressed.map((i) =>
      `${row(i)}${added.includes(i) ? ' [new]' : ''}: ${md(i.suppression?.reason ?? '')}${i.suppression?.expires ? ` (expires ${md(i.suppression.expires)})` : ''}`)),
    ...section('Expired suppressions', suppressions.filter(expired).map((s) =>
      `- ${md(s.path ?? s.fingerprint ?? '')} expired ${md(s.expires ?? '')}: ${md(s.reason)}`)),
    ...section('Fixed (no longer observed)', fixed.map(row)),
    '',
    `Static analysis only${online ? '' : '; dependency advisories were not queried online (use --online)'}. No findings does not prove the code is secure.`,
  ].join('\n') + '\n';

  if (values.save !== undefined) {
    const saved: Baseline = {
      format: BASELINE_FORMAT,
      complete: incomplete.length === 0,
      findings: items.map(({ finding: _finding, suppression: _suppression, ...entry }) => entry),
      suppressions: trusted,
    };
    fs.writeFileSync(path.resolve(cwd, values.save), JSON.stringify(saved, null, 2) + '\n');
  }

  const sarifItems = [...open, ...added.filter((i) => i.suppression)];
  const report = buildSarifReport({ ...result, findings: sarifItems.map((i) => i.finding) });
  const sarif = JSON.stringify({
    ...report,
    runs: report.runs.map((run) => ({
      ...run,
      invocations: [{ executionSuccessful: incomplete.length === 0 }],
      results: run.results.map((r, index) => {
        const item = sarifItems[index];
        return {
          ...r,
          baselineState: 'new',
          properties: { ...r.properties, title: item.title },
          partialFingerprints: { 'sentinelReview/v1': item.key },
          ...(item.suppression ? { suppressions: [{ kind: 'external', justification: maskReportSecrets(item.suppression.reason) }] } : {}),
        };
      }),
    })),
  }, null, 2) + '\n';

  if (values.sarif !== undefined) fs.writeFileSync(path.resolve(cwd, values.sarif), sarif);
  if (values.markdown !== undefined) fs.writeFileSync(path.resolve(cwd, values.markdown), markdown);
  return { code, markdown: values.markdown === undefined ? markdown : `Sentinel review: ${verdict}\n`, sarif };
}

/** Never throws: any failure is exit code 3, never a pass. */
export async function runReview(args: string[], cwd: string): Promise<ReviewOutcome> {
  // Native scanner binaries vary per machine; keep results deterministic.
  process.env.SENTINEL_ENABLE_NATIVE_SCANNERS = 'false';
  try {
    return await review(args, cwd);
  } catch (err) {
    return { code: 3, markdown: `[sentinel review] ERROR: ${err instanceof Error ? err.message : String(err)}\n` };
  }
}
