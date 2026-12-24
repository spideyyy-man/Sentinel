// Runs review mode on a pull request and posts the result. Everything from the pull request is hostile:
// nothing from it is executed, reaches a shell, or is rendered as live markdown.
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SUMMARY_MARKER = '<!-- sentinel-review -->';
const BOT = 'github-actions[bot]';
const MAX_INLINE = 30;
const MAX_BODY = 60000;
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const findingMarker = (key) => `<!-- sentinel-finding:${key} -->`;

/** A code span renders mentions, links, issue references and HTML as plain text. */
export const code = (value) => '`' + (String(value).replace(/[\s`]+/g, ' ').trim().slice(0, 300) || ' ') + '`';

/** Line numbers, on the new side, that a unified diff patch adds. */
export function addedLines(patch = '') {
  const lines = new Set();
  let line = 0;
  for (const text of patch.split('\n')) {
    const hunk = /^@@ -\S+ \+(\d+)/.exec(text);
    if (hunk) line = Number(hunk[1]);
    else if (text.startsWith('+')) lines.add(line++);
    else if (text.startsWith(' ')) line++;
  }
  return lines;
}

function findingsFrom(sarif) {
  return sarif.runs[0].results
    .filter((r) => !r.suppressions && r.locations?.length)
    .map((r) => ({
      key: r.partialFingerprints['sentinelReview/v1'],
      rule: r.ruleId,
      severity: r.properties.severity,
      title: r.properties.title,
      file: r.locations[0].physicalLocation.artifactLocation.uri.split('/').map(decodeURIComponent).join('/'),
      line: r.locations[0].physicalLocation.region.startLine,
    }))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

function github(fetchImpl, env) {
  const base = `${env.GITHUB_API_URL || 'https://api.github.com'}/repos/${env.GITHUB_REPOSITORY}`;
  const call = async (method, route, body) => {
    const response = await fetchImpl(base + route, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${env.SENTINEL_GITHUB_TOKEN}`,
        'content-type': 'application/json',
        'user-agent': 'sentinel-review',
        'x-github-api-version': '2022-11-28',
      },
      body: body && JSON.stringify(body),
    });
    if (!response.ok) throw Object.assign(new Error(`GitHub ${method} ${route}: HTTP ${response.status}`), { status: response.status });
    return response.json();
  };
  const list = async (route) => {
    const all = [];
    for (let page = 1; ; page++) {
      const batch = await call('GET', `${route}?per_page=100&page=${page}`);
      all.push(...batch);
      if (batch.length < 100) return all;
    }
  };
  return { call, list };
}

/** Comments on new findings that sit on changed lines, then creates or updates the one summary comment. */
export async function post({ fetchImpl, env, number, headSha, report, sarif }) {
  const api = github(fetchImpl, env);
  let omitted = 0;
  let failed = 0;

  if (sarif) {
    const changed = new Map((await api.list(`/pulls/${number}/files`)).map((f) => [f.filename, addedLines(f.patch)]));
    // Counted, not a set: identical flagged lines share a fingerprint.
    const posted = new Map();
    for (const c of await api.list(`/pulls/${number}/comments`)) {
      const key = c.user?.login === BOT && /^<!-- sentinel-finding:([0-9a-f]+) -->/.exec(c.body)?.[1];
      if (key) posted.set(key, (posted.get(key) ?? 0) + 1);
    }
    let created = 0;
    for (const f of findingsFrom(sarif)) {
      if (!changed.get(f.file)?.has(f.line)) continue;
      if (posted.get(f.key) > 0) { posted.set(f.key, posted.get(f.key) - 1); continue; }
      if (created >= MAX_INLINE) { omitted++; continue; }
      try {
        await api.call('POST', `/pulls/${number}/comments`, {
          commit_id: headSha,
          path: f.file,
          line: f.line,
          side: 'RIGHT',
          body: `${findingMarker(f.key)}\n**Sentinel: ${f.severity}** ${code(f.title)}\n\nRule ${code(f.rule)}. Static analysis finding; verify before acting.`,
        });
        created++;
      } catch (err) {
        // 422 is one comment GitHub cannot anchor; anything else (read-only token, outage) ends posting.
        if (err.status !== 422) throw err;
        failed++;
      }
    }
  }

  const extra = [
    omitted && `${omitted} more finding(s) on changed lines were not commented inline (limit ${MAX_INLINE}).`,
    failed && `GitHub rejected ${failed} inline comment(s); those findings are listed above.`,
  ].filter(Boolean);
  const text = report.length > MAX_BODY ? report.slice(0, report.lastIndexOf('\n', MAX_BODY)) + '\n\nReport truncated; see the job log.' : report;
  const body = [SUMMARY_MARKER, text, ...extra, `Reviewed commit ${code(headSha.slice(0, 12))}.`].join('\n\n');
  const existing = (await api.list(`/issues/${number}/comments`))
    .find((c) => c.user?.login === BOT && c.body?.startsWith(SUMMARY_MARKER));
  if (existing) await api.call('PATCH', `/issues/comments/${existing.id}`, { body });
  else await api.call('POST', `/issues/${number}/comments`, { body });
}

/** Returns the review-mode exit code. Posting problems are warnings and never change it. */
export async function run(env = process.env, fetchImpl = fetch) {
  // pull_request_target would hand a write token to a run over untrusted code.
  if (env.GITHUB_EVENT_NAME !== 'pull_request') throw new Error('Run this action on the pull_request event only.');
  const pr = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')).pull_request;
  const headSha = pr.head.sha;
  const baseSha = pr.base.sha;
  if (![headSha, baseSha].every((sha) => /^[0-9a-f]{40,64}$/.test(sha))) throw new Error('The event has no valid commit ids.');

  const workspace = env.GITHUB_WORKSPACE;
  const git = (...args) => execFileSync('git', ['-C', workspace, '-c', 'core.fsmonitor=false', ...args], { encoding: 'utf8' }).trim();
  if (git('rev-parse', 'HEAD') !== headSha) {
    throw new Error('Check out the pull request head first: actions/checkout with ref: ${{ github.event.pull_request.head.sha }}.');
  }
  let mergeBase;
  try { mergeBase = git('merge-base', baseSha, headSha); }
  catch { throw new Error('Cannot find the merge base: use actions/checkout with fetch-depth: 0.'); }

  const out = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'sentinel-pr-'));
  const markdownFile = path.join(out, 'review.md');
  const sarifFile = path.join(out, 'review.sarif');
  const childEnv = Object.fromEntries(Object.entries(env).filter(([name]) => !/TOKEN/i.test(name)));
  // Scanner logs can contain file names from the pull request; stop them acting as workflow commands.
  const stop = randomUUID();
  console.log(`::stop-commands::${stop}`);
  const result = spawnSync(process.execPath, [
    path.join(ROOT, 'evaluation', 'bin', 'sentinel.mjs'), 'review', workspace, '--base', mergeBase,
    `--fail-on=${env.SENTINEL_FAIL_ON || 'high'}`, '--markdown', markdownFile, '--sarif', sarifFile,
    ...(env.SENTINEL_STRICT === 'true' ? ['--strict'] : []),
  ], { cwd: ROOT, env: childEnv, stdio: 'inherit' });
  console.log(`\n::${stop}::`);
  const status = result.status ?? 3;

  const ran = [0, 1, 2].includes(status) && fs.existsSync(markdownFile) && fs.existsSync(sarifFile);
  const report = ran ? fs.readFileSync(markdownFile, 'utf8') : '# Sentinel review: ERROR (not a pass)\n\nThe review did not run; see the job log.\n';
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, report);
  try {
    await post({ fetchImpl, env, number: Number(pr.number), headSha, report, sarif: ran ? JSON.parse(fs.readFileSync(sarifFile, 'utf8')) : undefined });
  } catch (err) {
    const why = err.status === 403 || err.status === 404
      ? 'the token cannot comment (expected for pull requests from forks); the report is in the job summary'
      : String(err.message).replace(/[\r\n%]+/g, ' ');
    console.log(`::warning::Sentinel could not post its review: ${why}`);
  }
  return ran ? status : 3;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  run().then((status) => { process.exitCode = status; }, (err) => {
    console.error(`[sentinel pr-review] ERROR: ${err.message}`);
    process.exitCode = 3;
  });
}
