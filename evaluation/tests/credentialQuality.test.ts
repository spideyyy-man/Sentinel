import assert from 'node:assert/strict';
import test from 'node:test';
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import { buildCodeEvidence } from '../../server/engine/evidenceHelper';
import { correlateFindings } from '../../server/engine/layer5Correlator';

const syntheticToken = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
const registryValue = 'syntheticRegistryValue01234567890123456789';
const scan = (path: string, content: string) => runLayer1ConfigAndSecrets([{ path, content, size: Buffer.byteLength(content) }], 'fullstack').detections;
const registry = (content: string) => scan('.npmrc', content).filter(d => d.ruleId === 'SC-NPMRC-TOKEN');

test('registry configuration: environment references and inactive or empty directives are not literal credential findings', () => {
  for (const input of ['//registry.npmjs.org/:_authToken=${NPM_TOKEN}', '# //registry.npmjs.org/:_authToken=' + registryValue, '; _authToken=' + registryValue, '_authToken=', '_authToken=""']) {
    assert.equal(registry(input).length, 0);
  }
});

test('registry configuration: all active literal credentials are reported and masked', () => {
  const detected = registry('//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n//registry.example/:_authToken=' + registryValue + '\n//registry.other/:_authToken="' + registryValue + '"');
  assert.deepEqual(detected.map(d => d.line), [2, 3]);
  for (const d of detected) {
    assert.equal(d.severity, 'Critical');
    assert.equal(JSON.stringify(d.evidence).includes(registryValue), false);
    assert.match(d.evidence.snippet, /REDACTED/);
  }
});

test('credential findings retain severity and verification status in test context', () => {
  const source = 'const token = "' + syntheticToken + '";';
  const normal = scan('src/config.ts', source).find(d => d.ruleId === 'SEC-GITHUB-TOKEN');
  const fixture = scan('tests/test_config.py', source).find(d => d.ruleId === 'SEC-GITHUB-TOKEN');
  assert.ok(normal && fixture);
  assert.equal(fixture.severity, normal.severity);
  assert.equal(fixture.confidence, normal.confidence);
  assert.equal(fixture.verificationStatus, normal.verificationStatus);
  assert.ok(fixture.analysisLimitations?.length);
  assert.ok(correlateFindings([fixture])[0].analysisLimitations?.length);
  assert.equal(normal.analysisLimitations, undefined);
  assert.equal(scan('src/config.ts', 'const token = process.env.GITHUB_TOKEN;').some(d => d.ruleId === 'SEC-GITHUB-TOKEN'), false);
});

test('evidence masks secrets before clipping long lines, including neighboring lines', () => {
  const content = ' '.repeat(214) + 'const token = "' + syntheticToken + '";\nconst value=1;\n_authToken=' + registryValue;
  const ev = buildCodeEvidence({path:'src/long.ts',content,size:Buffer.byteLength(content)},2,'test');
  assert.equal(JSON.stringify(ev).includes(registryValue), false);
  assert.equal(JSON.stringify(ev).includes(syntheticToken.slice(0, 12)), false);
  assert.ok(ev.contextBefore?.length);
  assert.ok(ev.contextBefore[0].text.length <= 240);
});
