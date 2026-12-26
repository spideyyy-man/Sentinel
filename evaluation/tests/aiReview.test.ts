import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { runReview } from '../review';

const APP = [
  "const express = require('express');",
  'const app = express();',
  "const password = 'hunter2-very-secret';",
  '/*',
  "app.get('/invoices/:id', requireAuth, async (req, res) => {",
  '  res.json(await Invoice.findById(req.params.id));',
  '});',
  '*/',
  '',
].join('\n');
const FLAW = { file: 'src/app.js', line: 2, quote: 'Invoice.findById(req.params.id)', title: 'Any user can read any invoice @octocat', why: 'No owner check.', fix: 'Filter by owner.', category: 'access-control', severity: 'High' };

interface Reply { verdicts?: unknown[]; status?: number; stop?: string; findings?: unknown[]; text?: string }
interface Sent { model: string; system: string; messages: { content: { text: string }[] }[] }

/** Runs a review against a local stand-in for the API and records what would have left the machine. */
async function review(args: string[], reply: Reply, files: Record<string, string> = { 'src/app.js': APP }, key: string | undefined = 'test-key', profile = false) {
  const all: (Sent & { auth: string })[] = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const request = JSON.parse(body) as Sent;
      const judging = request.system.startsWith('You check');
      all.push({ ...request, auth: String(req.headers.authorization ?? req.headers['x-api-key']) });
      if (reply.status) {
        res.writeHead(reply.status, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: 'no' } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const event = (data: { type: string } & Record<string, unknown>) => res.write(`event: ${data.type}\ndata: ${JSON.stringify(data)}\n\n`);
      event({ type: 'message_start', message: { id: 'm', type: 'message', role: 'assistant', model: 'x', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: judging ? 0 : 100_000, output_tokens: 0 } } });
      event({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } });
      event({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: reply.text ?? JSON.stringify(judging ? { verdicts: reply.verdicts ?? [] } : { findings: reply.findings ?? [] }) } });
      event({ type: 'content_block_stop', index: 0 });
      event({ type: 'message_delta', delta: { stop_reason: reply.stop ?? 'end_turn', stop_sequence: null }, usage: { output_tokens: judging ? 0 : 5_000 } });
      event({ type: 'message_stop' });
      res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-ai-'));
  const config = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-profile-'));
  const saved = { key: process.env.ANTHROPIC_API_KEY, url: process.env.ANTHROPIC_BASE_URL, config: process.env.ANTHROPIC_CONFIG_DIR };
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    process.env.ANTHROPIC_CONFIG_DIR = config;
    if (profile) {
      for (const kind of ['configs', 'credentials']) fs.mkdirSync(path.join(config, kind));
      fs.writeFileSync(path.join(config, 'configs', 'default.json'), JSON.stringify({ version: '1.0', authentication: { type: 'user_oauth', client_id: 'test' } }));
      fs.writeFileSync(path.join(config, 'credentials', 'default.json'), JSON.stringify({ version: '1.0', type: 'oauth_token', access_token: 'signed-in', refresh_token: 'r', expires_at: Math.floor(Date.now() / 1000) + 3600 }), { mode: 0o600 });
    }
    if (key === undefined) delete process.env.ANTHROPIC_API_KEY; else process.env.ANTHROPIC_API_KEY = key;
    const outcome = await runReview([dir, '--fail-on', 'none', ...args], dir);
    const sent = all.filter((s) => !s.system.startsWith('You check'));
    return { ...outcome, sent, judged: all.length - sent.length, auth: all[0]?.auth, text: all.map((s) => s.messages[0].content.map((c) => c.text).join('\n')).join('\n') };
  } finally {
    if (saved.key === undefined) delete process.env.ANTHROPIC_API_KEY; else process.env.ANTHROPIC_API_KEY = saved.key;
    if (saved.url === undefined) delete process.env.ANTHROPIC_BASE_URL; else process.env.ANTHROPIC_BASE_URL = saved.url;
    if (saved.config === undefined) delete process.env.ANTHROPIC_CONFIG_DIR; else process.env.ANTHROPIC_CONFIG_DIR = saved.config;
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(config, { recursive: true, force: true });
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

test('nothing is sent unless --ai is given, even with a key set', async () => {
  const r = await review([], { findings: [FLAW] });
  assert.equal(r.sent.length, 0);
  assert.doesNotMatch(r.markdown, /AI/);
});

test('--ai without a key or with a bad limit is a usage error before anything runs', async () => {
  const noKey = await review(['--ai'], {}, undefined, '');
  assert.equal(noKey.code, 3);
  assert.match(noKey.markdown, /sentinel connect/);
  const badLimit = await review(['--ai', '--ai-max-usd', '0'], {});
  assert.equal(badLimit.code, 3);
  assert.equal(noKey.sent.length + badLimit.sent.length, 0);
});

test('a suggestion is reported at the quoted line, escaped, and does not change the result', async () => {
  const plain = await review([], {});
  const r = await review(['--ai'], { findings: [FLAW, { ...FLAW, quote: 'not in the file' }, { ...FLAW, file: 'src/other.js' }] });
  assert.equal(r.code, plain.code);
  assert.match(r.markdown, /AI suggestions, not verified \(1\)/);
  assert.match(r.markdown, /src\/app\.js:6\)/);
  assert.doesNotMatch(r.markdown, /@octocat/);
  assert.match(r.markdown, /2 answer\(s\) that did not point at real code were discarded/);
  assert.match(r.markdown, /about \$0\.50/);
  assert.equal(r.sarif, plain.sarif);
});

test('secrets are masked and tests, settings and unrelated files stay on the machine', async () => {
  const r = await review(['--ai'], {}, {
    'src/app.js': APP,
    'src/key.js': "// app.get('/k', (req, res) => req.query)\nconst k = `-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----`;\nlet last = 5;\n",
    'src/colors.js': 'export const favouriteColor = 1;',
    'tests/app.test.js': "app.get('/only-in-tests', (req, res) => req.query)",
    '.env': 'STRIPE=only-in-env',
  });
  assert.equal(r.sent.length, 1);
  assert.match(r.text, /src\/app\.js/);
  assert.match(r.text, /5\tlet last = 5;/);
  assert.doesNotMatch(r.text, /hunter2|MIIabc|favouriteColor|only-in-tests|only-in-env/);
});

test('failures and refusals are reported as an incomplete AI review, never as a clean one', async () => {
  const plain = await review([], {});
  for (const [reply, why] of [[{ status: 401 }, /request failed \(401/], [{ stop: 'refusal' }, /no usable answer \(refusal\)/], [{ text: '{"findings": [' }, /could not be read/]] as const) {
    const r = await review(['--ai'], reply);
    assert.equal(r.code, plain.code);
    assert.match(r.markdown, /AI review is incomplete/);
    assert.match(r.markdown, why);
  }
});

test('the spending limit stops requests before they are sent', async () => {
  const none = await review(['--ai', '--ai-max-usd', '0.01'], {});
  assert.equal(none.sent.length, 0);
  assert.match(none.markdown, /limit/);
  const big = Object.fromEntries([1, 2, 3, 4].map((n) => [`src/r${n}.js`, `${APP}${'// filler line of text\n'.repeat(5_000)}`]));
  const some = await review(['--ai', '--ai-max-usd', '1.7'], {}, big);
  assert.ok(some.sent.length > 0 && some.sent.length < 4, `${some.sent.length} requests`);
  assert.match(some.markdown, /AI review is incomplete/);
});

test('a browser sign-in works without a key', async () => {
  const r = await review(['--ai'], { findings: [FLAW] }, undefined, '', true);
  assert.equal(r.auth, 'Bearer signed-in');
  assert.match(r.markdown, /AI suggestions, not verified \(1\)/);
});

test('a finding is set aside only when the proof the model quotes is in the code, and the result stays the same', async () => {
  const verdict = { id: 1, verdict: 'false_alarm', reason: 'Never used @octocat', file: 'src/app.js', line: 3, quote: 'const app = express();' };
  const plain = await review([], {});
  assert.match(plain.markdown, /New findings/);
  const aside = await review(['--ai'], { verdicts: [verdict] });
  assert.equal(aside.judged, 1);
  assert.match(aside.markdown, /Probably false alarms, according to the AI check \(1\)/);
  assert.match(aside.markdown, /\(src\/app\.js:2\)/);
  assert.doesNotMatch(aside.markdown, /@octocat/);
  assert.equal(aside.code, plain.code);
  assert.equal(aside.sarif, plain.sarif);
  for (const v of [{ ...verdict, quote: 'not in the file' }, { ...verdict, id: 99 }, { ...verdict, verdict: 'unsure' }, { ...verdict, verdict: 'real' }]) {
    assert.doesNotMatch((await review(['--ai'], { verdicts: [v] })).markdown, /Probably false alarms/);
  }
});
