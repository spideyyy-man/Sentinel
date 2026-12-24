import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runOptionalNativeScanners } from '../../server/engine/nativeScanners';
import { parsePnpmLockYaml, parseYarnLock, runLayer4Dependencies } from '../../server/engine/layer4Dependencies';
import type { IngestedFile } from '../../shared/types';

const file = (p: string, content: string): IngestedFile => ({ path: p, content, size: Buffer.byteLength(content) });

async function withFakeScanners(gitleaks: string, semgrep: string, config: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-scanners-'));
  try {
    fs.writeFileSync(path.join(dir, 'gitleaks'), `#!/bin/sh\n${gitleaks}\n`, { mode: 0o755 });
    fs.writeFileSync(path.join(dir, 'semgrep'), `#!/bin/sh\n${semgrep}\n`, { mode: 0o755 });
    const res = await runOptionalNativeScanners([file('a.js', 'const a = 1;')], {
      env: { PATH: dir, SENTINEL_SEMGREP_CONFIG: config },
    });
    return res.engineRecord.status;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const cleanGitleaks = 'while [ $# -gt 0 ]; do [ "$1" = --report-path ] && echo "[]" > "$2"; shift; done';
const cleanSemgrep = `echo '{"results":[],"errors":[]}'`;

test('native scanners report clean only when both actually ran', { skip: process.platform === 'win32' }, async () => {
  assert.equal(await withFakeScanners(cleanGitleaks, cleanSemgrep, 'rules.yml'), 'executed');
  assert.equal(await withFakeScanners('exit 0', cleanSemgrep, 'rules.yml'), 'partial', 'no gitleaks report');
  assert.equal(await withFakeScanners(cleanGitleaks, 'exit 0', 'rules.yml'), 'partial', 'empty semgrep output');
  assert.equal(await withFakeScanners(cleanGitleaks, `echo '{"results":[],"errors":[{}]}'`, 'rules.yml'), 'partial');
  assert.equal(await withFakeScanners(cleanGitleaks, cleanSemgrep, ''), 'partial', 'semgrep skipped');
});

const respond = (body: unknown) => async () => new Response(JSON.stringify(body), { status: 200 });
const pinned = [
  file('package.json', '{"dependencies":{"left-pad":"1.3.0"}}'),
  file('package-lock.json', '{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0"}}}'),
];

test('OSV is executed only for a well-formed, complete response', async () => {
  const run = (body: unknown) => runLayer4Dependencies(pinned, 'fullstack', { fetchImpl: respond(body), offlineMode: false });
  assert.equal((await run({ results: [{}] })).osvStatus, 'executed');
  assert.equal((await run({})).osvStatus, 'failed');
  assert.equal((await run({ results: [{ next_page_token: 'x' }] })).osvStatus, 'partial');
});

test('a malformed package.json is never a clean dependency result', async () => {
  const bad = await runLayer4Dependencies([file('package.json', '{ nope')], 'fullstack', { offlineMode: true });
  assert.equal(bad.osvStatus, 'partial');
  const none = await runLayer4Dependencies([file('package.json', '{}')], 'fullstack', { offlineMode: true });
  assert.equal(none.osvStatus, 'skipped');
});

test('pnpm keeps underscore package names and strips only legacy peer suffixes', () => {
  const lock = file('pnpm-lock.yaml', [
    "lockfileVersion: '6.0'",
    'packages:',
    '  /string_decoder@1.3.0:',
    '    dev: false',
    "  '/@types/babel__core@7.20.5':",
    '    dev: true',
    '  /react-dom/18.2.0_react@18.2.0:',
    '    dev: false',
  ].join('\n'));
  assert.deepEqual(
    parsePnpmLockYaml(lock, new Set()).dependencies.map((d) => `${d.name} ${d.resolvedVersion}`),
    ['string_decoder 1.3.0', '@types/babel__core 7.20.5', 'react-dom 18.2.0'],
  );
});

test('yarn resolves aliases to the real package and ignores workspaces', () => {
  const lock = file('yarn.lock', [
    '__metadata:',
    '  version: 6',
    '"my-app@workspace:.":',
    '  version: 0.0.0-use.local',
    '"alias@npm:@scope/real@^1.0.0":',
    '  version: 1.0.1',
    '"lodash@npm:^4.17.0":',
    '  version: 4.17.21',
  ].join('\n'));
  assert.deepEqual(parseYarnLock(lock, new Set()).dependencies.map((d) => d.name), ['@scope/real', 'lodash']);
});
