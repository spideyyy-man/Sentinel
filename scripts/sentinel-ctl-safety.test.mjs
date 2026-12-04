import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
const run = promisify(execFile);
const cli = fileURLToPath(new URL('./sentinel-ctl.mjs', import.meta.url));

test('managed stop and restart refuse an unrelated live PID and preserve its record', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-pid-identity-test-'));
  const db = path.join(dir, 'sentinel.sqlite');
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true });
  let shutdownRequests = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/api/local/shutdown') shutdownRequests++;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ service: 'sentinel', runtime: { pid: process.pid }, storage: { databasePath: db } }));
  });
  try {
    await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const port = server.address().port;
    const pidFile = path.join(dir, 'sentinel-' + port + '.pid');
    fs.writeFileSync(pidFile, JSON.stringify({ pid: child.pid, port, dbPath: db }));
    for (const command of ['stop', 'restart']) {
      await assert.rejects(run(process.execPath, [cli, command, '--port', String(port), '--db', db, '--json'], { timeout: 15000, windowsHide: true }),
        (error) => error.code === 1 && JSON.parse(error.stdout).action === 'stop_refused');
      assert.equal(child.exitCode, null);
      assert.equal(child.signalCode, null);
      assert.ok(fs.existsSync(pidFile));
    }
    assert.equal(shutdownRequests, 0);
  } finally {
    server.close();
    if (child.exitCode === null && child.signalCode === null) {
      const exited = new Promise(resolve => child.once('exit', resolve));
      child.kill();
      await exited;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('invalid startup timeout is rejected before creating a data directory', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-startup-timeout-test-'));
  const dataDir = path.join(dir, 'not-created');
  const db = path.join(dataDir, 'sentinel.sqlite');
  try {
    for (const value of ['0', '120001', '1.5', 'NaN']) {
      await assert.rejects(run(process.execPath, [cli, 'prod', '--db', db, '--startup-timeout-ms', value], { timeout: 15000, windowsHide: true }),
        error => error.code === 1 && error.stderr.includes('Startup timeout must be an integer'));
      assert.equal(fs.existsSync(dataDir), false);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
