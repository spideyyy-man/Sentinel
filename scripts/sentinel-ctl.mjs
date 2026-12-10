#!/usr/bin/env node
/**
 * Sentinel Local Production Control CLI (Cross-Platform: Windows / Linux / macOS)
 *
 * Manages local single-user startup, shutdown, duplicate-instance prevention,
 * port-conflict detection (never kills unrelated processes), health/diagnostics
 * verification, and verified local SQLite backups.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { applyNodeSqliteCompat } from './node-sqlite-compat.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

// Node 22.5–22.12 and 23.0–23.3 need the experimental flag for node:sqlite.
// Add it to NODE_OPTIONS so every backend/tsx/npm child inherits the same runtime compatibility.
applyNodeSqliteCompat(process.env);

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { command: (positional[0] || 'start').toLowerCase(), args: positional.slice(1), flags };
}

function checkNodeVersion() {
  const [major, minor] = process.versions.node.split('.').map((n) => parseInt(n, 10) || 0);
  if (major < 22 || (major === 22 && minor < 5)) {
    return {
      ok: false,
      version: process.version,
      reason: `Node.js v22.5+ is required for built-in node:sqlite (found ${process.version}).`,
    };
  }
  return { ok: true, version: process.version, reason: null };
}

function probePythonQuick() {
  const candidates =
    process.platform === 'win32'
      ? [
          { cmd: 'py', args: ['-3', '--version'] },
          { cmd: 'python', args: ['--version'] },
          { cmd: 'python3', args: ['--version'] },
        ]
      : [
          { cmd: 'python3', args: ['--version'] },
          { cmd: 'python', args: ['--version'] },
        ];
  for (const c of candidates) {
    try {
      const out = execFileSync(c.cmd, c.args, {
        encoding: 'utf8',
        timeout: 3000,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      }).trim();
      const match = out.match(/Python\s+(\d+\.\d+\.\d+)/i);
      if (match) {
        const [maj, min] = match[1].split('.').map((n) => parseInt(n, 10) || 0);
        if (maj === 3 && min >= 8) {
          return { available: true, version: match[1], command: c.cmd };
        }
      }
    } catch {
      // Try next candidate
    }
  }
  return { available: false, version: null, command: null };
}

function ensureLocalDataDir(dbPath) {
  const dataDir = path.dirname(path.resolve(dbPath));
  fs.mkdirSync(dataDir, { recursive: true });
  return dataDir;
}

function ensureLocalSessionSecret(dataDir) {
  const envSecret = process.env.SENTINEL_SESSION_SECRET?.trim();
  if (envSecret && envSecret.length >= 32) {
    return envSecret;
  }
  const secretPath = path.join(dataDir, '.local-session-secret');
  if (fs.existsSync(secretPath)) {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing.length >= 32) {
      return existing;
    }
  }
  const generated = crypto.randomBytes(48).toString('base64url');
  fs.writeFileSync(secretPath, `${generated}\n`, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

function getPidFilePath(dataDir, port) {
  return path.join(dataDir, `sentinel-${port}.pid`);
}

function readPidFile(pidFile) {
  if (!fs.existsSync(pidFile)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(pidFile, 'utf8'));
    if (parsed && typeof parsed.pid === 'number') return parsed;
  } catch {
    // Ignore malformed PID file
  }
  return null;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && err.code === 'EPERM';
  }
}

async function probeSentinelHealth(host, port, timeoutMs = 1500) {
  const url = `http://${host}:${port}/api/health`;
  try {
    const resp = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    if (!resp.ok) return { running: false, isSentinel: false, status: resp.status };
    const data = await resp.json();
    const isSentinel =
      data &&
      typeof data === 'object' &&
      data.status === 'ok' &&
      typeof data.storageEngine === 'string';
    return { running: true, isSentinel, data };
  } catch {
    return { running: false, isSentinel: false };
  }
}

async function fetchDiagnostics(host, port, timeoutMs = 3000) {
  try {
    const resp = await fetch(`http://${host}:${port}/api/diagnostics`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

function checkPortInUse(host, port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', (err) => {
      if (err && err.code === 'EADDRINUSE') {
        resolve(true);
      } else {
        resolve(false);
      }
    });
    server.once('listening', () => {
      server.close(() => resolve(false));
    });
    server.listen(port, host);
  });
}

function identifyPortHolder(port) {
  try {
    if (process.platform === 'win32') {
      const psScript = `
        $conn = Get-NetTCPConnection -LocalPort ${Number(port)} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1;
        if ($conn) {
          $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue;
          if ($proc) { Write-Output "$($proc.ProcessName) (PID $($proc.Id))" } else { Write-Output "PID $($conn.OwningProcess)" }
        }
      `;
      const out = execFileSync('powershell.exe', ['-NoProfile', '-Command', psScript], {
        encoding: 'utf8',
        timeout: 3000,
        windowsHide: true,
      }).trim();
      return out || null;
    }
    const out = execFileSync('ss', ['-tlnp'], {
      encoding: 'utf8',
      timeout: 2000,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const line = out.split(/\r?\n/).find((l) => l.includes(`:${port} `));
    if (line) {
      const m = line.match(/users:\(\("([^"]+)",pid=(\d+)/);
      if (m) return `${m[1]} (PID ${m[2]})`;
    }
  } catch {
    // Non-fatal diagnostic lookup
  }
  return null;
}

function resolveTsxCliPath() {
  const cliJs = path.join(REPO_ROOT, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  return fs.existsSync(cliJs) ? cliJs : null;
}

function buildProductionBundle() {
  console.log('[sentinel] Production bundle missing — running production build...');
  // Avoid spawning npm.cmd without shell on Windows Node 22 (CVE-2024-27980 EINVAL).
  // Invoke npm-cli.js directly through process.execPath (node.exe / node), or fall back to vite + esbuild JS binaries.
  const nodeDir = path.dirname(process.execPath);
  const npmCliCandidates = [
    path.join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.resolve(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ];
  const npmCli = npmCliCandidates.find((p) => fs.existsSync(p));
  if (npmCli) {
    execFileSync(process.execPath, [npmCli, 'run', 'build'], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      windowsHide: true,
    });
    return;
  }
  const viteBin = path.join(REPO_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
  if (fs.existsSync(viteBin)) {
    execFileSync(process.execPath, [viteBin, 'build'], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      windowsHide: true,
    });
    const esbuildScript = `import esbuild from 'esbuild'; await esbuild.build({ entryPoints: ['server.ts'], bundle: true, platform: 'node', format: 'esm', packages: 'external', outfile: 'dist/server.mjs' });`;
    execFileSync(process.execPath, ['--input-type=module', '-e', esbuildScript], {
      cwd: REPO_ROOT,
      stdio: 'inherit',
      windowsHide: true,
    });
    return;
  }
  throw new Error('Could not locate npm-cli.js or local Vite binary. Run "npm run build" manually first.');
}

function printBanner(url, diag, mode) {
  console.log('');
  console.log('================================================================');
  console.log(`  SENTINEL LOCAL SECURITY ANALYZER  (v${diag?.appVersion || '1.0.0'})`);
  console.log('================================================================');
  console.log(`  Local URL       : ${url}`);
  console.log(`  Runtime Mode    : ${mode} (localhost-only, single-user)`);
  console.log(`  Node.js         : ${diag?.runtime?.nodeVersion || process.version} (${process.platform}/${process.arch})`);
  console.log(
    `  Python Engine   : ${
      diag?.python?.available
        ? `Available (Python ${diag.python.version} via ${diag.python.command})`
        : 'Unavailable (JS/TS & Config engines active; install Python 3.8+ for .py analysis)'
    }`,
  );
  console.log(
    `  Local Database  : ${diag?.storage?.engine || 'sqlite-wal'} | WAL=${diag?.storage?.walMode ? 'ON' : 'OFF'} | Integrity=${diag?.storage?.integrityOk ? 'OK' : 'CHECK'}`,
  );
  console.log(`  Database Path   : ${diag?.storage?.databasePath || 'data/sentinel.sqlite'}`);
  console.log(
    `  Offline Mode    : ${diag?.offlineMode ? 'ENABLED (zero outbound network calls)' : 'Disabled (optional OSV/GitHub available)'}`,
  );
  console.log(
    `  Optional Tools  : Semgrep=${diag?.engines?.semgrepCli || 'optional'} | Gitleaks=${diag?.engines?.gitleaksCli || 'optional'}`,
  );
  console.log('================================================================');
  console.log('');
}

async function waitForHealth(host, port, child, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child && (child.exitCode !== null || child.signalCode !== null)) {
      return { ok: false, reason: child.signalCode ? `Server process ended prematurely with signal ${child.signalCode}.` : `Server process exited prematurely with code ${child.exitCode}.` };
    }
    const probe = await probeSentinelHealth(host, port, 1200);
    if (probe.running && probe.isSentinel) {
      return { ok: true, health: probe.data };
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  return { ok: false, reason: `Timed out after ${timeoutMs}ms waiting for http://${host}:${port}/api/health.` };
}

async function handleStart(mode, flags) {
  const startedAt = performance.now();
  const startupTimings = {};
  let stageStartedAt = startedAt;
  const markStage = (name) => {
    const now = performance.now();
    startupTimings[name] = Math.round(now - stageStartedAt);
    stageStartedAt = now;
  };
  const timingSummary = () => ({ ...startupTimings, elapsedMs: Math.round(performance.now() - startedAt) });
  const host = String(flags.host || process.env.HOST || '127.0.0.1');
  const port = Number(flags.port || process.env.PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error(`[sentinel] Invalid port: ${flags.port}`);
    process.exit(1);
  }
  const dbPath = path.resolve(
    String(flags.db || process.env.SENTINEL_DB_PATH || path.join(REPO_ROOT, 'data', 'sentinel.sqlite')),
  );
  const offlineMode = Boolean(flags.offline || process.env.SENTINEL_OFFLINE_MODE === 'true');
  const foreground = Boolean(flags.foreground);
  const jsonOut = Boolean(flags.json);
  const startupTimeoutMs = flags['startup-timeout-ms'] === undefined ? 25_000 : Number(flags['startup-timeout-ms']);
  if (!Number.isInteger(startupTimeoutMs) || startupTimeoutMs < 1_000 || startupTimeoutMs > 120_000) {
    console.error('[sentinel] Startup timeout must be an integer from 1000 to 120000 milliseconds.');
    process.exit(1);
  }

  const nodeCheck = checkNodeVersion();
  if (!nodeCheck.ok) {
    console.error(`[sentinel] ${nodeCheck.reason}`);
    process.exit(1);
  }

  const dataDir = ensureLocalDataDir(dbPath);
  const pidFile = getPidFilePath(dataDir, port);
  const url = `http://${host}:${port}`;

  // 1. Check if Sentinel is already running on this port (prevent duplicate startup)
  const existingHealth = await probeSentinelHealth(host, port);
  if (existingHealth.running && existingHealth.isSentinel) {
    const diag = await fetchDiagnostics(host, port);
    if (jsonOut) {
      console.log(JSON.stringify({ action: 'already_running', url, health: existingHealth.data, diagnostics: diag }, null, 2));
    } else {
      console.log(`[sentinel] Sentinel is already running at ${url} (no duplicate instance started).`);
      if (diag) printBanner(url, diag, diag.environment || mode);
    }
    return;
  }

  // Clean up stale PID file if the recorded process no longer exists
  const stalePid = readPidFile(pidFile);
  if (stalePid && !isPidAlive(stalePid.pid)) {
    try {
      fs.unlinkSync(pidFile);
    } catch {
      // Ignore unlink error
    }
  }

  // 2. Check if another unrelated process holds the target port — NEVER kill unrelated processes
  const portBusy = await checkPortInUse(host, port);
  if (portBusy) {
    const holder = identifyPortHolder(port);
    const msg = holder
      ? `Port ${port} on ${host} is already in use by another process: ${holder}.`
      : `Port ${port} on ${host} is already in use by another process.`;
    if (jsonOut) {
      console.log(
        JSON.stringify(
          {
            action: 'port_conflict',
            host,
            port,
            holder,
            recovery: `Stop the conflicting process or start Sentinel on another port with --port ${port + 1}.`,
          },
          null,
          2,
        ),
      );
    } else {
      console.error(`[sentinel] ERROR: ${msg}`);
      console.error('[sentinel] Sentinel will NOT terminate unrelated processes.');
      console.error(`[sentinel] Recovery: Stop that process manually, or run Sentinel on another port:`);
      console.error(`           node scripts/sentinel-ctl.mjs ${mode} --port ${port + 1}`);
    }
    process.exit(2);
  }

  markStage('preflightMs');
  const pyProbe = probePythonQuick();
  if (!pyProbe.available && !jsonOut) {
    console.warn('[sentinel] WARNING: Python 3.8+ was not detected in PATH. JavaScript/TypeScript & Config scanning remain fully operational.');
  }

  markStage('pythonProbeMs');

  // 3. Ensure production bundle exists when starting in prod mode
  const distServer = path.join(REPO_ROOT, 'dist', 'server.mjs');
  const distIndex = path.join(REPO_ROOT, 'dist', 'index.html');
  if (mode === 'prod' && (!fs.existsSync(distServer) || !fs.existsSync(distIndex))) {
    buildProductionBundle();
  }

  markStage('bundlePreparationMs');

  // 4. Prepare local-only production environment (strictly loopback + local SQLite WAL + CSPRNG secret)
  const localSecret = ensureLocalSessionSecret(dataDir);
  const childEnv = {
    ...process.env,
    NODE_ENV: mode === 'prod' ? 'production' : 'development',
    HOST: host,
    PORT: String(port),
    SENTINEL_STORAGE_PROVIDER: 'sqlite',
    SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE: 'true',
    SENTINEL_DB_PATH: dbPath,
    SENTINEL_SESSION_SECRET: localSecret,
    SENTINEL_OFFLINE_MODE: offlineMode ? 'true' : process.env.SENTINEL_OFFLINE_MODE || 'false',
    DISABLE_HMR: mode === 'dev' ? 'true' : process.env.DISABLE_HMR || 'true',
  };

  let spawnCmd;
  let spawnArgs;
  if (mode === 'prod') {
    spawnCmd = process.execPath;
    spawnArgs = [distServer, `--host=${host}`, `--port=${port}`];
  } else {
    // Always invoke Node directly with tsx's JS CLI (avoids tsx.cmd EINVAL on Windows Node 22)
    const tsxCli = resolveTsxCliPath();
    spawnCmd = process.execPath;
    spawnArgs = tsxCli
      ? [tsxCli, path.join(REPO_ROOT, 'server.ts'), `--host=${host}`, `--port=${port}`]
      : ['--import', 'tsx', path.join(REPO_ROOT, 'server.ts'), `--host=${host}`, `--port=${port}`];
  }

  const logPath = path.join(dataDir, `sentinel-${port}.log`);
  const logFd = foreground ? undefined : fs.openSync(logPath, 'a');

  markStage('environmentPreparationMs');
  const child = spawn(spawnCmd, spawnArgs, {
    cwd: REPO_ROOT,
    env: childEnv,
    detached: !foreground,
    stdio: foreground ? 'inherit' : ['ignore', logFd, logFd],
    windowsHide: true,
  });

  if (logFd !== undefined) {
    fs.closeSync(logFd);
  }

  if (!child.pid) {
    console.error('[sentinel] Failed to spawn Sentinel backend process.');
    process.exit(1);
  }

  fs.writeFileSync(
    pidFile,
    JSON.stringify(
      {
        pid: child.pid,
        host,
        port,
        mode,
        dbPath,
        startedAt: new Date().toISOString(),
        logPath,
      },
      null,
      2,
    ),
    { encoding: 'utf8', mode: 0o600 },
  );

  // The tsx development launcher may spawn a separate backend process.
  // Record the actual serving PID so authenticated stop works in both modes.
  const recordBackendPid = (diag) => {
    const actualPid = diag?.runtime?.pid;
    if (diag?.service !== 'sentinel' || !Number.isInteger(actualPid) || actualPid <= 0) return;
    const info = readPidFile(pidFile);
    if (info?.pid !== child.pid || actualPid === child.pid) return;
    fs.writeFileSync(pidFile, JSON.stringify({ ...info, launcherPid: child.pid, pid: actualPid }, null, 2), { encoding: 'utf8', mode: 0o600 });
  };

  if (foreground) {
    const forwardStop = () => {
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore
      }
    };
    process.on('SIGINT', forwardStop);
    process.on('SIGTERM', forwardStop);
    const ready = await waitForHealth(host, port, child, startupTimeoutMs);
    if (ready.ok) {
      const diag = await fetchDiagnostics(host, port);
      recordBackendPid(diag);
      if (diag && !jsonOut) printBanner(url, diag, mode);
    }
    child.on('exit', (code) => {
      try {
        if (fs.existsSync(pidFile)) fs.unlinkSync(pidFile);
      } catch {
        // Ignore
      }
      process.exit(code ?? 0);
    });
    return;
  }

  markStage('launchMs');
  child.unref();
  const ready = await waitForHealth(host, port, child, startupTimeoutMs);
  markStage('healthWaitMs');
  if (!ready.ok) {
    try {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
      if (fs.existsSync(pidFile)) fs.unlinkSync(pidFile);
    } catch {
      // Ignore cleanup errors
    }
    if (jsonOut) {
      console.log(JSON.stringify({ action: 'start_failed', error: ready.reason, logPath, startupTimings: timingSummary() }, null, 2));
    } else {
      console.error(`[sentinel] Startup failed: ${ready.reason}`);
      console.error(`[sentinel] Inspect local log file: ${logPath}`);
    }
    process.exit(1);
  }

  const diag = await fetchDiagnostics(host, port);
  recordBackendPid(diag);
  markStage('diagnosticsMs');
  if (jsonOut) {
    console.log(
      JSON.stringify(
        {
          action: 'started',
          pid: child.pid,
          url,
          mode,
          logPath,
          health: ready.health,
          diagnostics: diag,
          startupTimings: timingSummary(),
        },
        null,
        2,
      ),
    );
  } else {
    printBanner(url, diag, mode);
    console.log(`[sentinel] Running in background (PID ${child.pid}). Log: ${logPath}`);
    console.log(`[sentinel] Stop anytime with: node scripts/sentinel-ctl.mjs stop --port ${port}`);
  }
}

async function handleStop(flags) {
  const host = String(flags.host || process.env.HOST || '127.0.0.1');
  const port = Number(flags.port || process.env.PORT || 3000);
  const dbPath = path.resolve(
    String(flags.db || process.env.SENTINEL_DB_PATH || path.join(REPO_ROOT, 'data', 'sentinel.sqlite')),
  );
  const dataDir = path.dirname(dbPath);
  const pidFile = getPidFilePath(dataDir, port);
  const jsonOut = Boolean(flags.json);

  const info = readPidFile(pidFile);
  if (!info) {
    const health = await probeSentinelHealth(host, port);
    if (jsonOut) {
      console.log(
        JSON.stringify({
          action: 'not_managed',
          port,
          runningWithoutPidFile: Boolean(health.running && health.isSentinel),
        }),
      );
    } else if (health.running && health.isSentinel) {
      console.warn(`[sentinel] Sentinel responds on ${host}:${port}, but no PID file was found at ${pidFile}. Stop the terminal running it directly.`);
    } else {
      console.log(`[sentinel] No running Sentinel instance found for port ${port}.`);
    }
    return;
  }

  if (!isPidAlive(info.pid)) {
    fs.unlinkSync(pidFile);
    if (jsonOut) {
      console.log(JSON.stringify({ action: 'cleaned_stale_pid', pid: info.pid, port }));
    } else {
      console.log(`[sentinel] Cleaned stale PID file (PID ${info.pid} already exited).`);
    }
    return;
  }

  // Never signal a detached PID from a file: an OS PID can be reused by an
  // unrelated process. Only an authenticated, matching local server may stop itself.
  const refuseStop = (reason) => {
    if (jsonOut) console.log(JSON.stringify({ action: 'stop_refused', pid: info.pid, port, reason }));
    else console.error(`[sentinel] Stop refused: ${reason}. No OS termination signal was sent.`);
    process.exitCode = 1;
  };
  if (!['127.0.0.1', 'localhost'].includes(host)) {
    return refuseStop('Local shutdown requires a loopback address');
  }
  const diag = await fetchDiagnostics(host, port);
  const samePath = (a, b) => {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const normalize = (v) => process.platform === 'win32' ? path.resolve(v).toLowerCase() : path.resolve(v);
    return normalize(a) === normalize(b);
  };
  if (diag?.service !== 'sentinel' || diag.runtime?.pid !== info.pid ||
      !samePath(diag.storage?.databasePath, dbPath)) {
    return refuseStop('Stored process identity could not be verified against local Sentinel diagnostics');
  }
  let gracefulRequested = false;
  const localSecret = (() => {
    const envSecret = process.env.SENTINEL_SESSION_SECRET?.trim();
    if (envSecret && envSecret.length >= 32) return envSecret;
    const secretPath = path.join(dataDir, '.local-session-secret');
    if (fs.existsSync(secretPath)) {
      const s = fs.readFileSync(secretPath, 'utf8').trim();
      if (s.length >= 32) return s;
    }
    return '';
  })();

  if (localSecret) {
    try {
      const sig = crypto
        .createHmac('sha256', localSecret)
        .update('sentinel-local-shutdown-v1')
        .digest('hex');
      const resp = await fetch(`http://${host}:${port}/api/local/shutdown`, {
        method: 'POST',
        headers: { 'X-Sentinel-Local-Control': sig },
        redirect: 'error',
        signal: AbortSignal.timeout(2500),
      });
      gracefulRequested = resp.status === 202;
    } catch {
      // No OS signal fallback: only the authenticated server may stop itself.
    }
  }

  if (!gracefulRequested) {
    return refuseStop('Authenticated shutdown was not acknowledged');
  }
  const gracefulDeadline = Date.now() + 10000;
  while (Date.now() < gracefulDeadline && isPidAlive(info.pid)) {
    await new Promise((r) => setTimeout(r, 150));
  }
  if (isPidAlive(info.pid)) {
    return refuseStop('Server did not exit before the graceful shutdown deadline');
  }
  const forced = false;

  try {
    if (fs.existsSync(pidFile)) fs.unlinkSync(pidFile);
  } catch {
    // Ignore
  }

  if (jsonOut) {
    console.log(JSON.stringify({ action: 'stopped', pid: info.pid, port, gracefulRequested, forced }));
  } else {
    console.log(
      `[sentinel] Stopped Sentinel (PID ${info.pid}) cleanly${forced ? ' (forced after timeout)' : ''}.`,
    );
  }
}

async function handleStatus(flags) {
  const host = String(flags.host || process.env.HOST || '127.0.0.1');
  const port = Number(flags.port || process.env.PORT || 3000);
  const url = `http://${host}:${port}`;
  const jsonOut = Boolean(flags.json);

  const health = await probeSentinelHealth(host, port);
  if (!health.running || !health.isSentinel) {
    if (jsonOut) {
      console.log(JSON.stringify({ running: false, url }));
    } else {
      console.log(`[sentinel] Not running at ${url}.`);
    }
    process.exitCode = 1;
    return;
  }
  const diag = await fetchDiagnostics(host, port);
  if (jsonOut) {
    console.log(JSON.stringify({ running: true, url, health: health.data, diagnostics: diag }, null, 2));
  } else {
    printBanner(url, diag, diag?.environment || 'unknown');
  }
}

async function handleBackupOrList(command, args, flags) {
  const tsxCli = resolveTsxCliPath();
  const dbPath = path.resolve(
    String(flags.db || process.env.SENTINEL_DB_PATH || path.join(REPO_ROOT, 'data', 'sentinel.sqlite')),
  );
  const inlineCode =
    command === 'backup'
      ? `import { createValidatedBackup, resolveDefaultBackupDir } from './server/storage/sqliteBackupManager.ts';
         const dbPath = process.env.TARGET_DB;
         const meta = createValidatedBackup(dbPath, { backupDir: resolveDefaultBackupDir(dbPath) });
         console.log(JSON.stringify(meta, null, 2));`
      : command === 'backups'
        ? `import { listBackups, resolveDefaultBackupDir } from './server/storage/sqliteBackupManager.ts';
           const dbPath = process.env.TARGET_DB;
           console.log(JSON.stringify(listBackups(resolveDefaultBackupDir(dbPath)), null, 2));`
        : `import { resolveDefaultBackupDir, resolveSafeBackupPath, restoreValidatedBackup } from './server/storage/sqliteBackupManager.ts';
           const dbPath = process.env.TARGET_DB;
           const backupDir = resolveDefaultBackupDir(dbPath);
           const safePath = resolveSafeBackupPath(backupDir, process.env.TARGET_BACKUP);
           const res = await restoreValidatedBackup(safePath, dbPath, { backupDir });
           console.log(JSON.stringify(res, null, 2));`;

  if (command === 'restore' && !args[0]) {
    console.error('[sentinel] Usage: node scripts/sentinel-ctl.mjs restore <backup-filename.sqlite>');
    process.exit(1);
  }

  // Always invoke Node directly (avoids tsx.cmd EINVAL on Windows Node 22)
  const cmd = process.execPath;
  const cmdArgs = tsxCli ? [tsxCli, '-e', inlineCode] : ['--import', 'tsx', '-e', inlineCode];
  execFileSync(cmd, cmdArgs, {
    cwd: REPO_ROOT,
    stdio: 'inherit',
    env: { ...process.env, TARGET_DB: dbPath, TARGET_BACKUP: args[0] || '' },
    windowsHide: true,
  });
}

async function main() {
  const { command, args, flags } = parseArgs(process.argv.slice(2));
  switch (command) {
    case 'start':
    case 'prod':
      await handleStart('prod', flags);
      break;
    case 'dev':
      await handleStart('dev', flags);
      break;
    case 'stop':
      await handleStop(flags);
      break;
    case 'restart':
      await handleStop(flags);
      if (process.exitCode) break;
      await handleStart(flags.dev ? 'dev' : 'prod', flags);
      break;
    case 'status':
    case 'health':
      await handleStatus(flags);
      break;
    case 'backup':
    case 'backups':
    case 'restore':
      await handleBackupOrList(command, args, flags);
      break;
    default:
      console.log('Usage: node scripts/sentinel-ctl.mjs <start|prod|dev|stop|restart|status|backup|backups|restore> [options]');
      console.log('Options: --port <3000> --host <127.0.0.1> --db <path> --offline --foreground --json --startup-timeout-ms <25000>');
      process.exit(1);
  }
}

main().catch((err) => {
  console.error(`[sentinel] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
