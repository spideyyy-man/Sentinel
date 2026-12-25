import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareKeys, parseSuppressions, runReview } from '../review';

const APP = [
  "const express = require('express');",
  'const app = express();',
  "app.get('/run', (req, res) => {",
  '  eval(req.query.code);',
  "  res.send('ok');",
  '});',
  '',
].join('\n');
const SHIFTED = APP.replace('const app', '// one\n// two\n\nconst app');
const WITH_NEW = SHIFTED + "app.get('/other', (req, res) => {\n  eval(req.body.payload);\n});\n";
const SUPPRESS_ALL = JSON.stringify({ suppressions: [{ path: 'src/app.js', reason: 'accepted in test' }] });

function project(): { dir: string; app: (content: string) => void; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel review '));
  fs.mkdirSync(path.join(dir, 'repo', 'src'), { recursive: true });
  const app = (content: string) => fs.writeFileSync(path.join(dir, 'repo', 'src', 'app.js'), content);
  app(APP);
  return { dir, app, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('findings stay unchanged across line shifts and only new ones fail the gate', async () => {
  const p = project();
  try {
    const first = await runReview(['repo', '--save', 'base.json', '--fail-on', 'low'], p.dir);
    assert.equal(first.code, 1, first.markdown);
    p.app(SHIFTED);
    const shifted = await runReview(['repo', '--baseline', 'base.json', '--fail-on', 'low'], p.dir);
    assert.equal(shifted.code, 0, shifted.markdown);
    assert.match(shifted.markdown, /New: 0 /);
    assert.match(shifted.markdown, /Fixed: 0 /);
    p.app(WITH_NEW);
    const added = await runReview(['repo', '--baseline', 'base.json', '--fail-on', 'low'], p.dir);
    assert.equal(added.code, 1, added.markdown);
    assert.ok(added.sarif);
    const sarif = JSON.parse(added.sarif) as { runs: { results: { baselineState: string }[] }[] };
    assert.ok(sarif.runs[0].results.length > 0);
    assert.ok(sarif.runs[0].results.every((r) => r.baselineState === 'new'));
  } finally {
    p.cleanup();
  }
});

test('a suppression file added by the change under review does not hide new findings', async () => {
  const p = project();
  try {
    await runReview(['repo', '--save', 'base.json', '--fail-on', 'low'], p.dir);
    p.app(WITH_NEW);
    fs.writeFileSync(path.join(p.dir, 'repo', '.sentinel.json'), SUPPRESS_ALL);
    const untrusted = await runReview(['repo', '--baseline', 'base.json', '--fail-on', 'low'], p.dir);
    assert.equal(untrusted.code, 1, untrusted.markdown);
    assert.match(untrusted.markdown, /NOT applied/);

    fs.writeFileSync(path.join(p.dir, 'trusted.json'), SUPPRESS_ALL);
    const trusted = await runReview(['repo', '--baseline', 'base.json', '--fail-on', 'low', '--suppressions', 'trusted.json'], p.dir);
    assert.match(trusted.markdown, /Suppressed findings/);
    assert.match(trusted.markdown, /accepted in test/);
    assert.match(trusted.markdown, /New: 0 /);
  } finally {
    p.cleanup();
  }
});

test('--strict hides lower-confidence findings without changing what is saved', async () => {
  const p = project();
  try {
    p.app(APP + "const token = Math.random().toString(36);\n");
    const normal = await runReview(['repo', '--fail-on', 'low', '--save', 'all.json'], p.dir);
    const strict = await runReview(['repo', '--fail-on', 'low', '--strict', '--save', 'strict.json'], p.dir);
    const count = (markdown: string) => Number(/New: (\d+)/.exec(markdown)?.[1]);
    const hidden = Number(/Strict mode: (\d+)/.exec(strict.markdown)?.[1]);
    assert.equal(count(strict.markdown) + hidden, count(normal.markdown), strict.markdown);
    assert.ok(count(strict.markdown) > 0, strict.markdown);
    assert.equal(fs.readFileSync(path.join(p.dir, 'strict.json'), 'utf8'), fs.readFileSync(path.join(p.dir, 'all.json'), 'utf8'));
  } finally {
    p.cleanup();
  }
});

test('an incomplete scan or a setup error never passes', async () => {
  const p = project();
  try {
    p.app('const broken = "unterminated\n');
    const broken = await runReview(['repo', '--fail-on', 'none'], p.dir);
    assert.equal(broken.code, 2, broken.markdown);
    assert.equal((await runReview(['missing'], p.dir)).code, 3);
    assert.equal((await runReview(['repo', '--baseline', 'absent.json'], p.dir)).code, 3);
  } finally {
    p.cleanup();
  }
});

test('--base reads the earlier version with git', async () => {
  const p = project();
  const repo = path.join(p.dir, 'repo');
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', ...args], { stdio: 'pipe' });
  try {
    git('init');
    git('add', '.');
    git('commit', '-m', 'base');
    p.app(SHIFTED);
    const same = await runReview(['repo', '--base', 'HEAD', '--fail-on', 'low'], p.dir);
    assert.equal(same.code, 0, same.markdown);
    p.app(WITH_NEW);
    const added = await runReview(['repo', '--base', 'HEAD', '--fail-on', 'low'], p.dir);
    assert.equal(added.code, 1, added.markdown);
    assert.equal((await runReview(['repo', '--base', '--output=x'], p.dir)).code, 3);
    assert.equal((await runReview(['repo', '--base', 'no-such-ref'], p.dir)).code, 3);
  } finally {
    p.cleanup();
  }
});

test('file names in the report cannot mention, link or inject HTML', async () => {
  const p = project();
  try {
    fs.writeFileSync(path.join(p.dir, 'repo', 'src', '@octocat &#64;x www.e.site.js'), APP);
    const out = await runReview(['repo'], p.dir);
    assert.match(out.markdown, /octocat/);
    assert.doesNotMatch(out.markdown, /@octocat|&#64;|www\./);
  } finally {
    p.cleanup();
  }
});

test('comparison counts duplicates, and suppressions require a reason and valid expiry', () => {
  const k = (key: string) => ({ key });
  const diff = compareKeys([k('a'), k('a'), k('b')], [k('a'), k('c')]);
  assert.deepEqual([diff.added.length, diff.unchanged.length, diff.fixed.length], [2, 1, 1]);
  assert.throws(() => parseSuppressions('{"suppressions":[{"path":"a.js"}]}'), /reason/);
  assert.throws(() => parseSuppressions('{"suppressions":[{"reason":"x"}]}'), /fingerprint/);
  assert.throws(() => parseSuppressions('{"suppressions":[{"reason":"x","path":"a","expires":"2026-02-30"}]}'), /expires/);
  assert.equal(parseSuppressions('{"suppressions":[{"reason":"x","path":"a","expires":"2020-01-01"}]}').length, 1);
});
