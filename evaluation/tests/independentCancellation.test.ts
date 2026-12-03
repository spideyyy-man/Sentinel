import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline, ScanCancelledError } from '../../server/engine/scanOrchestrator';
import { detectPythonRuntime, getActivePythonWorkerCount } from '../../server/engine/python/pythonAstParser';
import type { IngestionResult } from '../../shared/types';

test('in-flight Python adapter cancellation is normalized to ScanCancelledError', async () => {
  assert.equal((await detectPythonRuntime()).available, true);
  const files = Array.from({length: 100}, (_, i) => {
    const content = Array.from({length: 40}, (_, j) => `def add_${j}(a,b):\n    return a+b\n`).join('\n');
    return { path: `mod${i}.py`, content, size: Buffer.byteLength(content) };
  });
  const ingestion: IngestionResult = { projectName: 'cancel-regression', sourceType: 'fixture', sourceLabel: 'test://cancel-regression', files, totalFilesSeen: files.length, skippedFiles: 0, skippedReasons: [], totalBytes: files.reduce((sum, f) => sum + f.size, 0) };
  const controller = new AbortController();
  let workerObserved = false;
  const timer = setInterval(() => {
    if (getActivePythonWorkerCount() > 0) { workerObserved = true; controller.abort(); }
  }, 5);
  const deadline = setTimeout(() => controller.abort(), 10000);
  try {
    await assert.rejects(runScanPipeline(ingestion, 'fullstack', { fastMode: true, osvOptions: { offlineMode: true }, signal: controller.signal }), ScanCancelledError);
    assert.equal(workerObserved, true, 'must abort while Python bridge is active');
    assert.equal(getActivePythonWorkerCount(), 0);
  } finally {
    clearInterval(timer);
    clearTimeout(deadline);
  }
});
