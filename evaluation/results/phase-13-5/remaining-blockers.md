# Sentinel Phase 13.5 — Remaining Blockers

Generated: 2026-11-30  
Current Release Verdict: **CONDITIONAL RELEASE**

---

## 1. Primary Environment Blocker

### BLOCKER-ENV-01 — Execution Environment Is a Linux x64 Container, Not the User's Windows Machine
- **Observed Host**: `Linux localhost 4.19.0-gvisor #1 SMP x86_64 GNU/Linux` (`process.platform === "linux"`).
- **Unavailable Capabilities**:
  - Windows OS kernel, Windows PowerShell (`powershell.exe` / `pwsh`), and `Win32_OperatingSystem` / `Get-NetTCPConnection` cmdlets.
  - User's local Windows filesystem (`C:\...`).
  - Real Windows OS reboot cycle.
- **Why Phase 13.5 Cannot Be Marked `RELEASE READY` Here**: Per Phase 13.5 acceptance rules, a Linux test is never substituted for Windows PowerShell verification, a process restart is never substituted for a Windows reboot, and local project directories under `C:\` cannot be fabricated or guessed.

---

## 2. Genuine Windows Deployment Bugs Caught & Fixed During Phase 13.5 Audit

While auditing the codebase for Windows execution, four real Windows-only defects were identified and fixed **before** your Windows run:

1. **Node.js 22 Windows `.cmd` Spawn `EINVAL` (`scripts/sentinel-ctl.mjs`)**: Spawning `npm.cmd` or `tsx.cmd` via `execFileSync`/`spawn` without `shell: true` throws `EINVAL` on Node.js 22 on Windows (CVE-2024-27980). Fixed by invoking `process.execPath` (`node.exe`) directly with `node_modules/tsx/dist/cli.mjs` and `npm-cli.js` (or `vite/bin/vite.js` + `esbuild`).
2. **Hard Termination Instead of Graceful SQLite WAL Shutdown on Windows (`scripts/sentinel-ctl.mjs` + `server.ts`)**: On Windows, `process.kill(pid, 'SIGTERM')` calls Win32 `TerminateProcess()`, bypassing `handleShutdown()` and skipping SQLite WAL close. Fixed by adding a loopback-only, no-`Origin`, HMAC-SHA256-authenticated `POST /api/local/shutdown` control endpoint invoked first by `sentinel-ctl.mjs stop` (verified `gracefulRequested: true, forced: false`, plus unit tests).
3. **Transient NTFS File-Handle Locks During Restore (`server/storage/sqliteBackupManager.ts`)**: Added bounded retry (6 attempts with backoff on `EBUSY`/`EPERM`/`EACCES`) around WAL/SHM cleanup and staged file rename to handle Windows NTFS / Defender handle release timing.
4. **Orphaned `python.exe` Under `py -3` Launcher on Windows Cancel (`server/engine/python/pythonAstParser.ts`)**: Added `taskkill /PID <pid> /T /F` child-tree termination on `win32` alongside `SIGKILL` when aborting or timing out Python AST batches.

---

## 3. Exact Commands to Clear All Remaining Blockers on Your Windows Machine

Clone or download this updated repository onto your Windows machine (e.g., `C:\Users\<you>\sentinel`), install dependencies (`npm install`), and run:

### Stage 1 — Native Windows Audit, Startup, Loopback Security, Pre-Reboot Backup, Explicit Project Pilot, Drills & Regression
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 `
  -ProjectDirs "C:\path\to\js-project-1","C:\path\to\js-project-2","C:\path\to\py-project-1","C:\path\to\py-project-2"
```

### Stage 2 — Real Windows Reboot Verification
1. Manually reboot Windows.
2. After Windows boots back up, run:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows-phase13-5-acceptance.ps1 -PostReboot
```

All JSON evidence files under `evaluation\results\phase-13-5\` will be populated automatically with real Windows-host evidence.
