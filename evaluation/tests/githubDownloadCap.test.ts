import test from 'node:test';
import assert from 'node:assert/strict';
import { ingestGitHubRepository } from '../../server/ingestion/safeIngest';

test('GitHub download without Content-Length is cut off at the upload limit', async () => {
  let pulls = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (++pulls > 100) controller.close();
      else controller.enqueue(new Uint8Array(1024 * 1024));
    },
  });
  await assert.rejects(
    () =>
      ingestGitHubRepository('https://github.com/o/r/tree/main', {
        fetchFn: async () => new Response(body),
        githubToken: '',
      }),
    /25 MB download size limit/,
  );
  assert.ok(pulls < 40, `read ${pulls} MB before stopping`);
});
