/**
 * Regression slice of the Python case grid (the whole grid runs in the "Python grid" workflow).
 * Every 17th composed case plus every adapter-level policy case, all with fixed seeds.
 */
import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGrid } from '../grid/python/generate';
import { judge } from '../grid/python/judge';

// CSRF configuration rules are cross-language; these two shapes are not implemented yet.
const KNOWN_GAPS = /^policy\/csrf\/(?:django-exempt|tornado-off)$/;

test('Python grid: sampled and policy cases still give the expected result', async () => {
  const cases = buildGrid(1).filter((c, i) => (c.dims.source === 'policy' || i % 17 === 0) && !KNOWN_GAPS.test(c.id));
  const wrong: string[] = [];
  for (const c of cases) {
    const { ok, got } = await judge(c);
    if (!ok) wrong.push(`${c.expected ? 'MISS' : 'FP'} ${c.id} ${got.join(' ')}`);
  }
  assert.deepEqual(wrong, []);
});
