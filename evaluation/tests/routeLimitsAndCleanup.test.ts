import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createApp, type CreateAppOptions } from '../../server';
import type { ScanSessionManager } from '../../server/engine/scanOrchestrator';
import { SqliteScanRepository, type PersistedScanRecord } from '../../server/storage/scanRepository';

async function withServer(
  options: CreateAppOptions,
  fn: (ctx: {
    baseUrl: string;
    server: http.Server;
    manager: ScanSessionManager;
    repo: SqliteScanRepository;
  }) => Promise<void>,
) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-route-'));
  const repo = new SqliteScanRepository(path.join(dir, 'test.sqlite'));
  const app = await createApp({ repository: repo, disableFrontendStatic: true, ...options });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  try {
    await fn({
      baseUrl: `http://127.0.0.1:${port}`,
      server,
      manager: app.locals.scanManager as ScanSessionManager,
      repo,
    });
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await (app.locals.shutdown as () => Promise<void>)();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('SSE unsubscribes when the client disconnects before the subscription resolves', async () => {
  await withServer({}, async ({ baseUrl, server, manager, repo }) => {
    const scanId = '11111111-1111-4111-8111-111111111111';
    repo.findWorkspaceByTokenHash = async () => 'ws-1';
    manager.getScanSession = async () =>
      ({ scanId, ownerWorkspaceId: 'ws-1', status: 'running', stages: [] }) as unknown as PersistedScanRecord;

    let unsubscribed = 0;
    let finishSubscribe: () => void = () => {};
    manager.subscribeToScanSession = () =>
      new Promise((resolve) => {
        finishSubscribe = () => resolve(() => { unsubscribed += 1; });
      });

    const socketClosed = new Promise<void>((resolve) => {
      server.once('connection', (socket) => socket.once('close', () => resolve()));
    });
    const client = http.get(
      `${baseUrl}/api/scan/${scanId}/events`,
      { agent: false, headers: { 'x-sentinel-workspace': 'a'.repeat(43) } },
      (res) => res.once('data', () => client.destroy()),
    );
    client.on('error', () => {});

    await socketClosed;
    await new Promise((resolve) => setTimeout(resolve, 20));
    finishSubscribe();
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(unsubscribed, 1);
  });
});

test('parallel reservations cannot exceed the workspace limit', async () => {
  await withServer({ scanManagerOptions: { maxActiveScansPerWorkspace: 1 } }, async ({ manager }) => {
    const slots = await Promise.all([1, 2, 3].map(() => manager.reserveScanSlot('ws-1')));
    const held = slots.filter((slot) => slot.allowed);
    assert.equal(held.length, 1);
    held[0]?.release?.();
    held[0]?.release?.();
    assert.equal((await manager.reserveScanSlot('ws-1')).allowed, true);
    assert.equal((await manager.reserveScanSlot('ws-1')).allowed, false);
  });
});

test('a failed scan start releases its reserved slot', async () => {
  await withServer({ scanManagerOptions: { maxGlobalActiveScans: 1 } }, async ({ baseUrl, manager }) => {
    manager.startAsyncScanSession = async () => {
      throw new Error('database is not open');
    };
    const resp = await fetch(`${baseUrl}/api/scan/fixture`, { method: 'POST' });
    assert.equal(resp.status, 503);
    assert.equal((await manager.reserveScanSlot('ws-1')).allowed, true);
  });
});

test('new sessions are rate limited while an existing session keeps working', async () => {
  await withServer({}, async ({ baseUrl }) => {
    const first = await fetch(`${baseUrl}/api/session`);
    assert.equal(first.status, 200);
    const { workspaceToken } = (await first.json()) as { workspaceToken: string };
    for (let i = 1; i < 60; i += 1) {
      const resp = await fetch(`${baseUrl}/api/session`);
      assert.equal(resp.status, 200);
      await resp.arrayBuffer();
    }
    assert.equal((await fetch(`${baseUrl}/api/session`)).status, 429);
    const existing = await fetch(`${baseUrl}/api/session`, {
      headers: { 'x-sentinel-workspace': workspaceToken },
    });
    assert.equal(existing.status, 200);
  });
});

test('backup, restore and cleanup return 503 when session storage rejects', async () => {
  await withServer({}, async ({ baseUrl, repo }) => {
    repo.getOrCreateWorkspaceByTokenHash = async () => {
      throw new Error('database is not open');
    };
    for (const route of ['backup', 'restore', 'cleanup-temp']) {
      const resp = await fetch(`${baseUrl}/api/storage/${route}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename: 'any.sqlite' }),
      });
      assert.equal(resp.status, 503, route);
    }
  });
});
