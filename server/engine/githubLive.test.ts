import test from 'node:test';
import assert from 'node:assert/strict';
import { ingestGitHubRepository, parseGitHubRepoUrl } from '../ingestion/safeIngest';
import { runScanPipeline } from './scanOrchestrator';

const RUN_LIVE = process.env.SENTINEL_RUN_LIVE_GITHUB === '1';

test(
  'Part 9 Live GitHub Integration: read-only retrieval of public GitHub repository, default branch detection, safe ZIP extraction, and error handling',
  { skip: !RUN_LIVE },
  async () => {
    // 1. Validate HTTPS/hostname restrictions remain enforced
    assert.throws(() => parseGitHubRepoUrl('http://github.com/octocat/Hello-World'));
    assert.throws(() => parseGitHubRepoUrl('https://169.254.169.254/latest/meta-data'));

    // 2. Real read-only retrieval of small canonical public JS repo (jonschlinkert/is-number)
    const ingestion = await ingestGitHubRepository('https://github.com/jonschlinkert/is-number');
    assert.equal(ingestion.sourceType, 'github');
    assert.equal(ingestion.projectName, 'jonschlinkert/is-number');
    assert.ok(
      ingestion.files.some((f) => f.path.endsWith('package.json') || f.path.endsWith('.js')),
      'Must extract real JS/package.json files from jonschlinkert/is-number',
    );
    assert.ok(
      ingestion.files.every((f) => !f.path.includes('..') && !f.path.startsWith('/')),
      'All extracted paths must be sanitized against traversal',
    );

    // 3. Execute real static pipeline over retrieved public repo (fastMode, offline-safe OSV stub)
    const result = await runScanPipeline(ingestion, 'fullstack', {
      fastMode: true,
      osvOptions: {
        fetchImpl: async () => new Response(JSON.stringify({ results: [] }), { status: 200 }),
      },
    });
    assert.equal(result.project.sourceType, 'github');
    assert.ok(result.coverage.analyzableFilesScanned >= 1);

    // 4. Real non-existent repo returns clean 404/private error without leaking secrets
    await assert.rejects(
      () => ingestGitHubRepository('https://github.com/octocat/this-repo-definitely-does-not-exist-sentinel-v1'),
      /not found or is private/i,
    );
  },
);
