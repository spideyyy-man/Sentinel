// Regression guard: every challenge case that is not marked `knownMiss` in its manifest must keep passing.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { scoreBatch } from '../challenge/pythonChallenge';

for (const batch of fs.readdirSync(new URL('../challenge/python/', import.meta.url)).sort()) {
  test(`python challenge ${batch}: no regression`, async () => {
    const { results } = await scoreBatch(batch);
    const regressed = results.filter((r) => !r.passed && !r.knownMiss).map((r) => `${r.id} ${r.label} ${r.class} ${r.file}:${r.line}`);
    assert.deepEqual(regressed, []);
  });
}
