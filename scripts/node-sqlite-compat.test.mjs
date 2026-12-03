import assert from 'node:assert/strict';
import test from 'node:test';
import { applyNodeSqliteCompat, requiresExperimentalSqlite } from './node-sqlite-compat.mjs';

test('Node 22.5 through 22.12 receives the experimental SQLite flag', () => {
  for (const version of ['22.5.0', '22.8.1', '22.12.0']) {
    assert.equal(requiresExperimentalSqlite(version), true, version);
    const env = {};
    const result = applyNodeSqliteCompat(env, version);
    assert.equal(env.NODE_OPTIONS, '--experimental-sqlite', version);
    assert.equal(result.applied, true, version);
  }
});

test('Node 22.13 and newer stable Node releases do not receive the flag', () => {
  for (const version of ['22.13.0', '22.23.4', '23.4.0', '24.0.0']) {
    assert.equal(requiresExperimentalSqlite(version), false, version);
    const env = {};
    const result = applyNodeSqliteCompat(env, version);
    assert.equal(env.NODE_OPTIONS, undefined, version);
    assert.equal(result.required, false, version);
  }
});

test('Node 23.0 through 23.3 receives the experimental SQLite flag', () => {
  for (const version of ['23.0.0', '23.3.1']) {
    assert.equal(requiresExperimentalSqlite(version), true, version);
  }
});

test('existing NODE_OPTIONS are preserved and the flag is not duplicated', () => {
  const env = { NODE_OPTIONS: '--max-old-space-size=4096 --experimental-sqlite' };
  const result = applyNodeSqliteCompat(env, '22.12.0');
  assert.equal(env.NODE_OPTIONS, '--max-old-space-size=4096 --experimental-sqlite');
  assert.equal(result.applied, true);
});

test('existing NODE_OPTIONS are extended when the SQLite flag is absent', () => {
  const env = { NODE_OPTIONS: '--max-old-space-size=4096' };
  applyNodeSqliteCompat(env, '22.12.0');
  assert.equal(env.NODE_OPTIONS, '--max-old-space-size=4096 --experimental-sqlite');
});
