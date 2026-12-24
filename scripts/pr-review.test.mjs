import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { addedLines, code, post, run } from './pr-review.mjs';

const HEAD = 'a'.repeat(40);
const bot = { login: 'github-actions[bot]' };

/** In-memory GitHub: GET returns the given lists, writes are recorded. */
function fakeGitHub({ files = [], comments = [], reviews = [], deny, reject } = {}) {
  const writes = [];
  const fetchImpl = async (url, { method, body, headers }) => {
    assert.equal(headers.authorization, 'Bearer t');
    const route = new URL(url).pathname.replace('/repos/o/r', '');
    const reply = (status, data) => ({ ok: status < 300, status, json: async () => data });
    if (method === 'GET') return reply(200, route.endsWith('/files') ? files : route.startsWith('/pulls') ? reviews : comments);
    if (deny) return reply(403, {});
    const sent = JSON.parse(body);
    if (reject && sent.path === reject) return reply(422, {});
    writes.push({ method, route, ...sent });
    return reply(201, {});
  };
  return { fetchImpl, writes };
}

const env = { GITHUB_REPOSITORY: 'o/r', SENTINEL_GITHUB_TOKEN: 't' };
const result = (file, line, key, title = 'Bad thing') => ({
  ruleId: 'R1', partialFingerprints: { 'sentinelReview/v1': key }, properties: { severity: 'High', title },
  locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } } }],
});
const sarif = (...results) => ({ runs: [{ results }] });
const send = (gh, extra) => post({ fetchImpl: gh.fetchImpl, env, number: 7, headSha: HEAD, report: '# Sentinel review: FAIL\n', ...extra });

test('added lines are numbered on the new side', () => {
  assert.deepEqual([...addedLines('@@ -1,3 +1,4 @@\n a\n-b\n+c\n+d\n e\n@@ -9 +10 @@\n-x\n+y\n\\ No newline at end of file')], [2, 3, 10]);
  assert.deepEqual([...addedLines(undefined)], []);
});

test('finding text cannot leave its code span', () => {
  assert.equal(code('a`\n@octocat [x](http://e)'), '`a @octocat [x](http://e)`');
});

test('inline comments go only on changed lines and are not repeated', async () => {
  const gh = fakeGitHub({
    files: [{ filename: 'src/a b.js', patch: '@@ -0,0 +1,3 @@\n+1\n+2\n+3' }],
    reviews: [{ user: bot, body: '<!-- sentinel-finding:aa -->\nold' }, { user: { login: 'mallory' }, body: '<!-- sentinel-finding:bb -->' }],
  });
  await send(gh, { sarif: sarif(
    result('src/a%20b.js', 1, 'aa'), result('src/a%20b.js', 2, 'aa'), result('src/a%20b.js', 3, 'bb', 'x` @octocat'),
    result('src/a%20b.js', 9, 'cc'), result('other.js', 1, 'dd'),
    { ...result('src/a%20b.js', 1, 'ee'), suppressions: [{}] },
  ) });
  const inline = gh.writes.filter((w) => w.route === '/pulls/7/comments');
  assert.deepEqual(inline.map((w) => [w.path, w.line, w.commit_id, w.side]), [['src/a b.js', 2, HEAD, 'RIGHT'], ['src/a b.js', 3, HEAD, 'RIGHT']]);
  assert.match(inline[1].body, /`x @octocat`/);
});

test('one summary comment is created, then updated; a look-alike from a user is ignored', async () => {
  const first = fakeGitHub({ comments: [{ id: 1, user: { login: 'mallory' }, body: '<!-- sentinel-review -->' }] });
  await send(first);
  assert.deepEqual(first.writes.map((w) => [w.method, w.route]), [['POST', '/issues/7/comments']]);
  const again = fakeGitHub({ comments: [{ id: 2, user: bot, body: first.writes[0].body }] });
  await send(again);
  assert.deepEqual(again.writes.map((w) => [w.method, w.route]), [['PATCH', '/issues/comments/2']]);
});

test('a rejected inline comment does not stop the summary', async () => {
  const gh = fakeGitHub({ files: [{ filename: 'a.js', patch: '@@ -0,0 +1 @@\n+1' }], reject: 'a.js' });
  await send(gh, { sarif: sarif(result('a.js', 1, 'aa')) });
  assert.match(gh.writes[0].body, /rejected 1 inline/);
});

test('end to end: reviews the merge-base diff and keeps the gate with a read-only token', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel pr '));
  try {
    const repo = path.join(dir, 'repo');
    fs.mkdirSync(repo);
    const git = (...args) => execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { encoding: 'utf8' }).trim();
    const app = "const app = require('express')();\n";
    fs.writeFileSync(path.join(repo, 'app.js'), app);
    git('init');
    git('add', '.');
    git('commit', '-m', 'base');
    const base = git('rev-parse', 'HEAD');
    fs.writeFileSync(path.join(repo, 'app.js'), app + "app.get('/run', (req, res) => {\n  eval(req.query.code);\n});\n");
    git('commit', '-am', 'head');
    const head = git('rev-parse', 'HEAD');
    const event = path.join(dir, 'event.json');
    fs.writeFileSync(event, JSON.stringify({ pull_request: { number: 7, head: { sha: head }, base: { sha: base } } }));
    const actionEnv = {
      ...process.env, ...env, GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event, GITHUB_WORKSPACE: repo,
      RUNNER_TEMP: dir, GITHUB_STEP_SUMMARY: path.join(dir, 'summary.md'), SENTINEL_FAIL_ON: 'low',
    };

    const gh = fakeGitHub({ files: [{ filename: 'app.js', patch: '@@ -1 +1,4 @@\n a\n+b\n+c\n+d' }] });
    assert.equal(await run(actionEnv, gh.fetchImpl), 1);
    assert.ok(gh.writes.some((w) => w.route === '/pulls/7/comments' && w.path === 'app.js' && w.line === 3));
    assert.match(gh.writes.at(-1).body, /Sentinel review: FAIL/);

    assert.equal(await run(actionEnv, fakeGitHub({ deny: true }).fetchImpl), 1);
    assert.match(fs.readFileSync(actionEnv.GITHUB_STEP_SUMMARY, 'utf8'), /Sentinel review: FAIL/);
    await assert.rejects(run({ ...actionEnv, GITHUB_EVENT_NAME: 'pull_request_target' }, gh.fetchImpl), /pull_request event only/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
