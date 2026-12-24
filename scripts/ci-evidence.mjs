#!/usr/bin/env node
/**
 * CI-only evidence collection for the clean release workflow.
 *   node scripts/ci-evidence.mjs smoke   start/health/status/stop cycles, port conflict, leftovers, screenshots
 *   node scripts/ci-evidence.mjs eval    collect the latest `npm run eval` run into the evidence directory
 * Writes to evaluation/results/clean-release/. Requires an existing production build (smoke).
 */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const OUT = path.join(ROOT, 'evaluation', 'results', 'clean-release');
const HOST = '127.0.0.1';
const PORT = 3917;
const CYCLES = 3;
const writeJson = (name, value) => fs.writeFileSync(path.join(OUT, name), JSON.stringify(value, null, 2) + '\n');

// Output goes to a file, not a pipe: the detached server must not be able to hold this call open.
function run(command, args, scratch, timeoutMs = 90_000) {
  const file = path.join(scratch, 'command-output.txt');
  const fd = fs.openSync(file, 'w');
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: ROOT, stdio: ['ignore', fd, fd], timeout: timeoutMs, windowsHide: true });
    fs.closeSync(fd);
    child.on('error', reject);
    child.on('exit', (code) => resolve({ code, output: fs.readFileSync(file, 'utf8') }));
  });
}

const portFree = () => new Promise((resolve) => {
  const server = net.createServer();
  server.once('error', () => resolve(false));
  server.listen(PORT, HOST, () => server.close(() => resolve(true)));
});

const alive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (err) { return err.code === 'EPERM'; }
};

function serverProcesses() {
  const [command, args] = process.platform === 'win32'
    ? ['powershell.exe', ['-NoProfile', '-Command', "Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | ForEach-Object { '{0} {1}' -f $_.ProcessId, $_.CommandLine }"]]
    : ['ps', ['-eo', 'pid=,args=']];
  return execFileSync(command, args, { encoding: 'utf8' })
    .split(/\r?\n/)
    .filter((line) => /dist[\\/]server\.mjs/.test(line));
}

async function screenshots(url, scratch) {
  const candidates = process.platform === 'win32'
    ? [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)']].flatMap((base) => base
      ? [path.join(base, 'Google/Chrome/Application/chrome.exe'), path.join(base, 'Microsoft/Edge/Application/msedge.exe')]
      : [])
    : ['/usr/bin/google-chrome', '/usr/bin/microsoft-edge', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  const browser = candidates.find((candidate) => fs.existsSync(candidate));
  if (!browser) return { browser: null, shots: [] };
  const shots = [];
  for (const [name, width, height] of [['desktop', 1440, 900], ['narrow', 390, 844]]) {
    const file = path.join(OUT, `home-${name}.png`);
    try {
      const { code } = await run(browser, ['--headless=new', '--disable-gpu', '--no-first-run',
        `--user-data-dir=${path.join(scratch, 'browser-' + name)}`, `--window-size=${width},${height}`,
        '--virtual-time-budget=8000', `--screenshot=${file}`, url], scratch, 60_000);
      // Browsers may enforce a minimum window width, so record what was actually captured (PNG IHDR).
      const png = fs.readFileSync(file);
      shots.push({ name, requested: `${width}x${height}`, captured: `${png.readUInt32BE(16)}x${png.readUInt32BE(20)}`, exitCode: code });
    } catch (err) {
      shots.push({ name, error: err.message });
    }
  }
  return { browser, shots };
}

async function smoke() {
  const scratch = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'sentinel-smoke-'));
  // The data directory holds the session secret, so it stays outside the uploaded artifact.
  const dataDir = path.join(scratch, 'data');
  const db = path.join(dataDir, 'sentinel.sqlite');
  const pidFile = path.join(dataDir, `sentinel-${PORT}.pid`);
  const url = `http://${HOST}:${PORT}`;
  const report = { platform: process.platform, node: process.version, cycles: [], passed: false };
  const ctl = async (command, expectedCode = 0) => {
    const { code, output } = await run(process.execPath,
      ['scripts/sentinel-ctl.mjs', command, '--host', HOST, '--port', String(PORT), '--db', db, '--offline', '--json'], scratch);
    assert.equal(code, expectedCode, `${command} exited ${code}: ${output}`);
    return JSON.parse(output.slice(output.indexOf('{')));
  };

  try {
    assert.ok(fs.existsSync(path.join(ROOT, 'dist', 'server.mjs')), 'Production build is missing.');
    assert.ok(await portFree(), `Port ${PORT} is busy before the test.`);
    assert.deepEqual(serverProcesses(), [], 'A server process exists before the test.');

    for (let cycle = 1; cycle <= CYCLES; cycle++) {
      const startedAt = performance.now();
      const started = await ctl('start');
      const startupMs = Math.round(performance.now() - startedAt);
      assert.equal(started.action, 'started');
      const pid = JSON.parse(fs.readFileSync(pidFile, 'utf8')).pid;

      const health = await fetch(`${url}/api/health`, { signal: AbortSignal.timeout(5000) });
      assert.equal(health.status, 200);
      assert.equal((await health.json()).status, 'ok');
      assert.equal((await ctl('status')).running, true);
      assert.equal((await ctl('start')).action, 'already_running');
      if (cycle === 1) report.screenshots = await screenshots(url, scratch);

      const stoppedAt = performance.now();
      assert.equal((await ctl('stop')).action, 'stopped');
      const stopMs = Math.round(performance.now() - stoppedAt);
      assert.equal((await ctl('status', 1)).running, false);
      assert.equal(alive(pid), false, `PID ${pid} survived stop.`);
      assert.ok(await portFree(), `Port ${PORT} still bound after stop.`);
      assert.deepEqual(serverProcesses(), [], 'Leftover server process after stop.');
      report.cycles.push({ cycle, startupMs, stopMs });
    }

    const holder = net.createServer((socket) => socket.destroy());
    await new Promise((resolve, reject) => holder.once('error', reject).listen(PORT, HOST, resolve));
    try {
      assert.equal((await ctl('start', 2)).action, 'port_conflict');
      assert.ok(holder.listening, 'The process holding the port was disturbed.');
      assert.deepEqual(serverProcesses(), [], 'A server was spawned despite the port conflict.');
    } finally {
      await new Promise((resolve) => holder.close(resolve));
    }
    report.portConflictRefused = true;
    report.passed = true;
  } catch (err) {
    report.error = err.message;
    process.exitCode = 1;
    // Clean up only the server this run recorded.
    if (fs.existsSync(pidFile)) {
      try { process.kill(JSON.parse(fs.readFileSync(pidFile, 'utf8')).pid); } catch { /* already gone */ }
    }
  } finally {
    const log = path.join(dataDir, `sentinel-${PORT}.log`);
    if (fs.existsSync(log)) fs.copyFileSync(log, path.join(OUT, 'smoke-server.log'));
    writeJson('production-smoke.json', report);
    console.log(JSON.stringify(report, null, 2));
  }
}

function collectEvaluation() {
  const results = path.join(ROOT, 'evaluation', 'results');
  const runId = fs.readFileSync(path.join(results, 'LATEST_RUN.txt'), 'utf8').trim();
  // LATEST_RUN.txt is tracked, so make sure it was rewritten by this job's --label run.
  assert.ok(runId.endsWith('-ci-clean-release'), `Latest run is not from this job: ${runId}`);
  const runDir = path.join(results, runId);
  const report = JSON.parse(fs.readFileSync(path.join(runDir, 'results.json'), 'utf8'));
  fs.cpSync(runDir, path.join(OUT, 'scanner-evaluation'), { recursive: true });
  const pick = (m) => m && { tp: m.tp, fp: m.fp, tn: m.tn, fn: m.fn, unsupportedExcluded: m.unsupportedExcluded, precision: m.precisionDisplay, recall: m.recallDisplay, f1: m.f1Display };
  const summary = {
    runId,
    scope: 'Synthetic fixtures only; no pass thresholds; not a measure of accuracy on real projects.',
    synthetic: pick(report.syntheticMetrics.overallSupported),
    heldout: pick(report.heldoutMetrics?.overallSupported),
  };
  assert.ok(report.syntheticMetrics.totalFixtures > 0, 'Evaluation ran no fixtures.');
  writeJson('scanner-evaluation-summary.json', summary);
  console.log(JSON.stringify(summary, null, 2));
}

fs.mkdirSync(OUT, { recursive: true });
const mode = process.argv[2];
if (mode === 'smoke') await smoke();
else if (mode === 'eval') collectEvaluation();
else throw new Error('Usage: ci-evidence.mjs smoke | eval');
