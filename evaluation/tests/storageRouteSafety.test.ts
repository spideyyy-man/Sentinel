import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from '../../server';
import { SqliteScanRepository } from '../../server/storage/scanRepository';

async function withServer(
  fn: (baseUrl: string, app: Awaited<ReturnType<typeof createApp>>, repo: SqliteScanRepository) => Promise<void>,
) {
  const repo = new SqliteScanRepository(':memory:');
  const app = await createApp({ repository: repo, disableFrontendStatic: true });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    await fn(`http://127.0.0.1:${port}`, app, repo);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await (app.locals.shutdown as () => Promise<void>)();
  }
}

test('a storage error during scan authorization returns 503 instead of crashing', async () => {
  await withServer(async (baseUrl, _app, repo) => {
    repo.findWorkspaceByTokenHash = async () => {
      throw new Error('database is not open');
    };
    const resp = await fetch(`${baseUrl}/api/scan/11111111-1111-4111-8111-111111111111`, {
      headers: { 'x-sentinel-workspace': 'a'.repeat(43) },
    });
    assert.equal(resp.status, 503);
  });
});

test('a rejected storage call inside a route handler returns 500 instead of crashing', async () => {
  await withServer(async (baseUrl, app, repo) => {
    (app.locals.scanManager as { getScanSession: () => Promise<unknown> }).getScanSession = async () => ({
      scanId: '11111111-1111-4111-8111-111111111111',
      ownerWorkspaceId: 'workspace-1',
      status: 'completed',
    });
    repo.findWorkspaceByTokenHash = async () => 'workspace-1';
    repo.getScanFindings = async () => {
      throw new Error('database is not open');
    };
    const resp = await fetch(`${baseUrl}/api/scan/11111111-1111-4111-8111-111111111111/findings`, {
      headers: { 'x-sentinel-workspace': 'a'.repeat(43) },
    });
    assert.equal(resp.status, 500);
  });
});

test('temp cleanup is refused while a scan is running', async () => {
  await withServer(async (baseUrl, app) => {
    (app.locals.scanManager as { getActiveScanCount: () => number }).getActiveScanCount = () => 1;
    const resp = await fetch(`${baseUrl}/api/storage/cleanup-temp`, { method: 'POST' });
    assert.equal(resp.status, 409);
  });
});
