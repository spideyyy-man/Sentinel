// Fails when a challenge case that passed before stops passing. Cases marked `knownMiss` may fail.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { batches, cases, scoreBatch } from '../challenge/js/score';

test('every manifest case names a scanned batch', () => {
  assert.deepEqual(cases.filter((c) => !batches.includes(c.file.split('/')[0])), []);
});

for (const batch of batches) {
  test(`challenge corpus ${batch}: no regressions`, async () => {
    const { results } = await scoreBatch(batch);
    assert.ok(results.length > 0);
    const regressions = results.filter((r) => !r.pass && !r.knownMiss).map((r) => `${r.label} ${r.class} ${r.file}:${r.line} ${r.findings.join(' | ')}`);
    assert.deepEqual(regressions, []);
  });
}
